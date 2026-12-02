// Package keystore picks the encryption key at startup, rotates it, and re-seals stored values. See DETAILS.md §Key rotation.
package keystore

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/specnet-io/specnet-account-manager/internal/secret"
	"github.com/specnet-io/specnet-account-manager/internal/settings"
	"github.com/specnet-io/specnet-account-manager/internal/store"
)

// FileName is the rotated key, kept in SAM_DATA_DIR; it wins over SAM_ENCRYPTION_KEY once it exists.
const FileName = "encryption.key"

const (
	checkKey  = "key_check" // meta row: a known value sealed with the current key
	checkAAD  = "key-check"
	checkText = "sam-key-check"
)

// Source says where the active key came from.
const (
	SourceEnv     = "environment (SAM_ENCRYPTION_KEY)"
	SourceDataDir = "data directory (" + FileName + ", rotated on the admin page)"
)

// Key is the active encryption key.
type Key struct {
	Sealer *secret.Sealer
	Source string
}

type candidate struct {
	name, path string // path is "" for the environment key
	raw        []byte
	sealer     *secret.Sealer
}

func readKeyFile(path string) ([]byte, bool, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	raw, err := secret.ParseKey(string(b))
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	return raw, true, nil
}

// Resolve chooses the key that opens this database's key check: the rotated key file, an unfinished
// rotation's new key, or SAM_ENCRYPTION_KEY (envKey, nil when unset). See DETAILS.md §Key rotation.
func Resolve(ctx context.Context, st *store.Store, dataDir string, envKey []byte, log *slog.Logger) (*Key, error) {
	var cands []candidate
	file := filepath.Join(dataDir, FileName)
	for _, p := range []string{file, file + ".new"} {
		raw, ok, err := readKeyFile(p)
		if err != nil {
			return nil, err
		}
		if ok {
			cands = append(cands, candidate{name: p, path: p, raw: raw})
		}
	}
	if envKey != nil {
		cands = append(cands, candidate{name: "SAM_ENCRYPTION_KEY", raw: envKey})
	}
	if len(cands) == 0 {
		return nil, errors.New("SAM_ENCRYPTION_KEY (or SAM_ENCRYPTION_KEY_FILE) is required; create one with: sam gen-key")
	}
	for i := range cands {
		s, err := secret.NewSealer(cands[i].raw)
		if err != nil {
			return nil, err
		}
		cands[i].sealer = s
	}
	check, err := st.GetMeta(ctx, checkKey)
	if err != nil {
		return nil, err
	}
	var chosen *candidate
	if check == "" {
		// First start with key checks (new database, or one from before them): trust the preferred key.
		chosen = &cands[0]
		if err := st.PutMeta(ctx, checkKey, chosen.sealer.SealString(checkText, checkAAD)); err != nil {
			return nil, err
		}
	} else {
		for i := range cands {
			if pt, err := cands[i].sealer.OpenString(check, checkAAD); err == nil && pt == checkText {
				chosen = &cands[i]
				break
			}
		}
		if chosen == nil {
			var names []string
			for _, c := range cands {
				names = append(names, c.name)
			}
			return nil, fmt.Errorf("no available key opens this database (tried %s): restore the key it was sealed with", strings.Join(names, ", "))
		}
	}
	// Finish or undo an interrupted rotation.
	switch chosen.path {
	case file + ".new":
		if err := os.Rename(chosen.path, file); err != nil {
			return nil, fmt.Errorf("finish key rotation: %w", err)
		}
		log.Warn("finished an interrupted encryption key rotation")
		chosen.path = file
	default:
		if err := os.Remove(file + ".new"); err == nil {
			log.Warn("discarded the new key of an interrupted encryption key rotation")
		}
	}
	k := &Key{Sealer: chosen.sealer, Source: SourceEnv}
	if chosen.path != "" {
		k.Source = SourceDataDir
		if envKey != nil && secret.Fingerprint(envKey) != chosen.sealer.Fingerprint() {
			log.Warn("SAM_ENCRYPTION_KEY is out of date: the key was rotated on the admin page and is read from the data directory; update the deployment's secret to the new key", "fingerprint", chosen.sealer.Fingerprint())
		}
	}
	return k, nil
}

// Rotate re-seals everything with newKey and makes it the key used from the next start.
// The new key is written next to the database first, so a crash at any point leaves a key that opens it.
func Rotate(ctx context.Context, st *store.Store, dataDir string, cur *secret.Sealer, newKey []byte) (cleared int, err error) {
	next, err := secret.NewSealer(newKey)
	if err != nil {
		return 0, err
	}
	if next.Fingerprint() == cur.Fingerprint() {
		return 0, errors.New("that is the key in use now")
	}
	file := filepath.Join(dataDir, FileName)
	if err := writeKeyFile(file+".new", newKey); err != nil {
		return 0, fmt.Errorf("cannot write the new key to the data directory: %w", err)
	}
	err = st.Replace(ctx, store.SealedTables, func(t map[string]*store.Table) (map[string]*store.Table, error) {
		n, err := Reseal(t, cur, next)
		cleared = n
		return t, err
	})
	if err != nil {
		os.Remove(file + ".new")
		return 0, err
	}
	if err := os.Rename(file+".new", file); err != nil {
		return cleared, fmt.Errorf("database re-sealed, but renaming the key file failed (it is picked up from %s.new on start): %w", file, err)
	}
	return cleared, nil
}

func writeKeyFile(path string, key []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(secret.EncodeKey(key) + "\n"); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Reseal re-encrypts every sealed value in a dump from one key to another and refreshes the key check.
// Values the old key cannot open (left over from a lost key) are cleared and counted.
func Reseal(tables map[string]*store.Table, from, to *secret.Sealer) (cleared int, err error) {
	for _, c := range sealedColumns {
		t := tables[c.table]
		if t == nil {
			continue
		}
		idx := t.Col(c.column)
		if idx < 0 {
			return cleared, fmt.Errorf("table %s has no column %s", c.table, c.column)
		}
		for _, row := range t.Rows {
			v, ok := row[idx].(string)
			if !ok || !secret.IsSealed(v) {
				continue
			}
			aad, ok := c.aad(t, row)
			if !ok {
				continue
			}
			pt, err := from.Open(v, aad)
			if err != nil {
				row[idx] = ""
				cleared++
				continue
			}
			row[idx] = to.Seal(pt, aad)
		}
	}
	SetCheck(tables, to)
	return cleared, nil
}

// SetCheck writes the key check for sealer into a dump's meta table.
func SetCheck(tables map[string]*store.Table, sealer *secret.Sealer) {
	t := tables["meta"]
	if t == nil {
		t = &store.Table{Columns: []string{"key", "value"}}
		tables["meta"] = t
	}
	k, v := t.Col("key"), t.Col("value")
	val := sealer.SealString(checkText, checkAAD)
	for _, row := range t.Rows {
		if row[k] == checkKey {
			row[v] = val
			return
		}
	}
	row := make([]any, len(t.Columns))
	row[k], row[v] = checkKey, val
	t.Rows = append(t.Rows, row)
}

// BackupKeyAAD binds a sealed backup private key to its id.
func BackupKeyAAD(id string) string { return "backup-key:" + id }

// sealedColumns lists every column that can hold a sealed value and the additional data it was sealed with.
// A new sealed column must be added here, or rotation and backups would leave it unreadable.
var sealedColumns = []struct {
	table, column string
	aad           func(t *store.Table, row []any) (string, bool)
}{
	{"settings", "value", func(t *store.Table, row []any) (string, bool) {
		key, _ := row[t.Col("key")].(string)
		d, ok := settings.Lookup(key)
		return "setting:" + key, ok && d.Kind == settings.Secret
	}},
	{"meta", "value", func(t *store.Table, row []any) (string, bool) {
		return checkAAD, row[t.Col("key")] == checkKey
	}},
	{"outbox", "payload", func(*store.Table, []any) (string, bool) { return "outbox", true }},
	{"backup_keys", "private_key", func(t *store.Table, row []any) (string, bool) {
		id, _ := row[t.Col("id")].(string)
		return BackupKeyAAD(id), true
	}},
	{"tokens", "data", func(t *store.Table, row []any) (string, bool) {
		subject, _ := row[t.Col("subject")].(string)
		return "email-change:" + subject, row[t.Col("purpose")] == store.PurposeEmailChange
	}},
}

// Package backup writes and reads encrypted backup files: the database, the data directory's files and a
// key unique to the backup. See DETAILS.md §Backups.
package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/specnet-io/specnet-account-manager/internal/keystore"
	"github.com/specnet-io/specnet-account-manager/internal/secret"
	"github.com/specnet-io/specnet-account-manager/internal/store"
)

// Ext is the backup file extension.
const Ext = ".sambak"

// MaxSize bounds a backup file (upload limit for restores).
const MaxSize = 30 << 20

const (
	magic        = "SAMBAK1\n"
	formatV      = 1
	keyFileName  = "encryption-key.txt"
	manifestName = "manifest.json"
	databaseName = "database.json"
	filesPrefix  = "files/"
)

// Manifest describes a backup.
type Manifest struct {
	Format         int       `json:"format"`
	Name           string    `json:"name"`
	CreatedAt      time.Time `json:"created_at"`
	CreatedBy      string    `json:"created_by"`
	AppVersion     string    `json:"app_version"`
	Database       string    `json:"database"`
	SchemaVersion  int       `json:"schema_version"`
	KeyFingerprint string    `json:"key_fingerprint"`
	Rows           int       `json:"rows"`
	Files          []string  `json:"files"`
}

// Archive is an opened backup.
type Archive struct {
	Manifest Manifest
	Tables   map[string]*store.Table
	Key      []byte
	Files    map[string][]byte
}

// ValidPIN checks the PIN is exactly four digits.
func ValidPIN(pin string) error {
	if len(pin) != 4 || strings.Trim(pin, "0123456789") != "" {
		return errors.New("the backup PIN must be exactly 4 digits")
	}
	return nil
}

// DeriveKey is the file key: HMAC-SHA256 keyed with the PIN over the file name without extension.
func DeriveKey(stem, pin string) []byte {
	m := hmac.New(sha256.New, []byte(pin))
	m.Write([]byte(stem))
	return m.Sum(nil)
}

// NewName returns a fresh backup name (without extension); the random tail keeps names unique.
func NewName(now time.Time) string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return "sam-backup-" + now.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

// Options for Create.
type Options struct {
	Name       string // from NewName
	PIN        string
	CreatedBy  string
	AppVersion string
	Database   string
	DataDir    string
	Now        time.Time
}

// skipFile reports data-directory files that are never part of a backup: the live database and the live key.
func skipFile(rel string) bool {
	base := path.Base(rel)
	return strings.HasPrefix(base, "sam.db") || strings.HasPrefix(base, keystore.FileName)
}

// Create builds an encrypted backup. Its database copy is re-sealed with a new key that only this backup holds.
func Create(ctx context.Context, st *store.Store, live *secret.Sealer, o Options) ([]byte, *Manifest, error) {
	if err := ValidPIN(o.PIN); err != nil {
		return nil, nil, err
	}
	tables, schema, err := st.Export(ctx)
	if err != nil {
		return nil, nil, err
	}
	key := secret.NewRawKey()
	bs, err := secret.NewSealer(key)
	if err != nil {
		return nil, nil, err
	}
	if _, err := keystore.Reseal(tables, live, bs); err != nil {
		return nil, nil, err
	}
	m := &Manifest{Format: formatV, Name: o.Name, CreatedAt: o.Now.UTC(), CreatedBy: o.CreatedBy, AppVersion: o.AppVersion,
		Database: o.Database, SchemaVersion: schema, KeyFingerprint: bs.Fingerprint(), Files: []string{}}
	for _, t := range tables {
		m.Rows += len(t.Rows)
	}

	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	put := func(name string, b []byte) error {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: m.CreatedAt})
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	}
	if o.DataDir != "" {
		err := filepath.WalkDir(o.DataDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.Type().IsRegular() {
				return nil
			}
			rel, err := filepath.Rel(o.DataDir, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if skipFile(rel) {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			m.Files = append(m.Files, rel)
			return put(filesPrefix+rel, b)
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, nil, fmt.Errorf("data directory: %w", err)
		}
	}
	db, err := json.Marshal(tables)
	if err != nil {
		return nil, nil, err
	}
	mj, _ := json.MarshalIndent(m, "", "  ")
	if err := put(manifestName, mj); err != nil {
		return nil, nil, err
	}
	if err := put(databaseName, db); err != nil {
		return nil, nil, err
	}
	if err := put(keyFileName, []byte(keyText(m, key))); err != nil {
		return nil, nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	out, err := seal(o.Name, o.PIN, zbuf.Bytes())
	return out, m, err
}

func keyText(m *Manifest, key []byte) string {
	return "SAM encryption key for backup " + m.Name + "\n\n" +
		"SAM_ENCRYPTION_KEY=" + secret.EncodeKey(key) + "\n" +
		"fingerprint: " + m.KeyFingerprint + "\n\n" +
		"Every sealed value in database.json (secret settings, queued mail, pending email changes) is encrypted\n" +
		"with this key, and with no other: it was made for this backup and is not the key of the running site.\n" +
		"Restoring on the admin page re-seals the data with the running site's key, so you don't type it anywhere.\n"
}

// header is the clear part of the file; it is authenticated as GCM additional data.
func header(stem string) []byte {
	h := []byte(magic)
	h = binary.BigEndian.AppendUint16(h, uint16(len(stem)))
	return append(h, stem...)
}

func aead(stem, pin string) (cipher.AEAD, error) {
	block, err := aes.NewCipher(DeriveKey(stem, pin))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(stem, pin string, plain []byte) ([]byte, error) {
	if len(stem) == 0 || len(stem) > 255 {
		return nil, errors.New("bad backup name")
	}
	g, err := aead(stem, pin)
	if err != nil {
		return nil, err
	}
	h := header(stem)
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(h, nonce...)
	return g.Seal(out, nonce, plain, header(stem)), nil
}

// ErrUnlock means the PIN (or the file) is wrong.
var ErrUnlock = errors.New("cannot unlock the backup: wrong PIN, or the file is damaged")

// Open decrypts and reads a backup. The key is derived from the name the file was created with, which its
// header also records, so a renamed download (e.g. "name (1).sambak") still opens.
func Open(data []byte, pin string) (*Archive, error) {
	if err := ValidPIN(pin); err != nil {
		return nil, err
	}
	if len(data) < len(magic)+2 || string(data[:len(magic)]) != magic {
		return nil, errors.New("not a SAM backup file")
	}
	n := int(binary.BigEndian.Uint16(data[len(magic):]))
	hl := len(magic) + 2 + n
	if n == 0 || len(data) < hl+12+16 {
		return nil, errors.New("backup file is truncated")
	}
	stem := string(data[len(magic)+2 : hl])
	g, err := aead(stem, pin)
	if err != nil {
		return nil, err
	}
	ns := g.NonceSize()
	plain, err := g.Open(nil, data[hl:hl+ns], data[hl+ns:], header(stem))
	if err != nil {
		return nil, ErrUnlock
	}
	a, err := readZip(plain)
	if err != nil {
		return nil, err
	}
	if a.Manifest.Name != stem {
		return nil, errors.New("backup manifest does not match its file name")
	}
	return a, nil
}

func readZip(plain []byte) (*Archive, error) {
	zr, err := zip.NewReader(bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		return nil, fmt.Errorf("backup contents: %w", err)
	}
	a := &Archive{Files: map[string][]byte{}}
	var keyTxt string
	var total int64
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, MaxSize*4-total+1))
		rc.Close()
		if err != nil {
			return nil, err
		}
		if total += int64(len(b)); total > MaxSize*4 {
			return nil, errors.New("backup contents are too large")
		}
		switch {
		case f.Name == manifestName:
			if err := json.Unmarshal(b, &a.Manifest); err != nil {
				return nil, fmt.Errorf("manifest: %w", err)
			}
		case f.Name == databaseName:
			if a.Tables, err = decodeTables(b); err != nil {
				return nil, err
			}
		case f.Name == keyFileName:
			keyTxt = string(b)
		case strings.HasPrefix(f.Name, filesPrefix):
			rel := strings.TrimPrefix(f.Name, filesPrefix)
			if !fs.ValidPath(rel) || skipFile(rel) {
				return nil, fmt.Errorf("backup holds an unsafe file name %q", f.Name)
			}
			a.Files[rel] = b
		}
	}
	if a.Manifest.Format != formatV {
		return nil, fmt.Errorf("unsupported backup format %d", a.Manifest.Format)
	}
	if a.Tables == nil {
		return nil, errors.New("backup has no database")
	}
	for _, line := range strings.Split(keyTxt, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "SAM_ENCRYPTION_KEY="); ok {
			if a.Key, err = secret.ParseKey(v); err != nil {
				return nil, fmt.Errorf("%s: %w", keyFileName, err)
			}
		}
	}
	if a.Key == nil {
		return nil, fmt.Errorf("backup has no %s", keyFileName)
	}
	if secret.Fingerprint(a.Key) != a.Manifest.KeyFingerprint {
		return nil, fmt.Errorf("%s does not match the manifest", keyFileName)
	}
	return a, nil
}

// decodeTables reads database.json, turning JSON numbers back into int64.
func decodeTables(b []byte) (map[string]*store.Table, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var t map[string]*store.Table
	if err := d.Decode(&t); err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	for name, tb := range t {
		if tb == nil {
			return nil, fmt.Errorf("database: table %s is empty", name)
		}
		for _, row := range tb.Rows {
			for i, v := range row {
				switch x := v.(type) {
				case json.Number:
					n, err := x.Int64()
					if err != nil {
						return nil, fmt.Errorf("database: table %s: %w", name, err)
					}
					row[i] = n
				case string, nil:
				default:
					return nil, fmt.Errorf("database: table %s holds an unexpected %T", name, v)
				}
			}
		}
	}
	return t, nil
}

// Restore replaces the database's contents (sessions excepted) with the backup's, re-sealed with the live key,
// and writes the backup's files into the data directory. The caller restarts SAM afterwards.
func Restore(ctx context.Context, st *store.Store, live *secret.Sealer, dataDir string, a *Archive) (cleared int, err error) {
	if a.Manifest.SchemaVersion > store.SchemaLatest() {
		return 0, fmt.Errorf("the backup is from a newer SAM (schema %d, this build has %d); upgrade first", a.Manifest.SchemaVersion, store.SchemaLatest())
	}
	from, err := secret.NewSealer(a.Key)
	if err != nil {
		return 0, err
	}
	err = st.Replace(ctx, func(map[string]*store.Table) (map[string]*store.Table, error) {
		n, err := keystore.Reseal(a.Tables, from, live)
		cleared = n
		return a.Tables, err
	})
	if err != nil {
		return 0, err
	}
	for rel, b := range a.Files {
		p := filepath.Join(dataDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return cleared, err
		}
		if err := os.WriteFile(p, b, 0o600); err != nil {
			return cleared, err
		}
	}
	return cleared, nil
}

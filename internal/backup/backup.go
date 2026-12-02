// Package backup writes and reads encrypted backup files: the database, the data directory's files and a
// data key unique to the backup, encrypted to a rotating RSA key pair. See DETAILS.md §Backups.
package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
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
	magic        = "SAMBAK2\n"
	formatV      = 2
	oaepLabel    = "sam-backup"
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
	Automatic      bool      `json:"automatic"`
	AppVersion     string    `json:"app_version"`
	Database       string    `json:"database"`
	SchemaVersion  int       `json:"schema_version"`
	RSAKey         string    `json:"rsa_key"`         // id of the backup key pair the file is encrypted to
	KeyFingerprint string    `json:"key_fingerprint"` // of the data key in encryption-key.txt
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

// NewName returns a fresh backup name (without extension); the random tail keeps names unique.
// Automatic backups get their own prefix so pruning never touches manual ones.
func NewName(now time.Time, auto bool) string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	p := "sam-backup-"
	if auto {
		p = AutoPrefix
	}
	return p + now.UTC().Format("20060102-150405") + "-" + hex.EncodeToString(b)
}

// AutoPrefix starts the names of automatic backups.
const AutoPrefix = "sam-backup-auto-"

// Options for Create.
type Options struct {
	Name       string // from NewName
	Automatic  bool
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

// Create builds a backup encrypted to pub (key pair id keyID). Its database copy is re-sealed with a new data
// key that only this backup holds, so the production key never leaves the server.
func Create(ctx context.Context, st *store.Store, live *secret.Sealer, pub *rsa.PublicKey, keyID string, o Options) ([]byte, *Manifest, error) {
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
	m := &Manifest{Format: formatV, Name: o.Name, CreatedAt: o.Now.UTC(), CreatedBy: o.CreatedBy, Automatic: o.Automatic,
		AppVersion: o.AppVersion, Database: o.Database, SchemaVersion: schema, RSAKey: keyID, KeyFingerprint: bs.Fingerprint(), Files: []string{}}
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
	for _, f := range []struct {
		name string
		b    []byte
	}{{manifestName, mj}, {databaseName, db}, {keyFileName, []byte(keyText(m, key))}} {
		if err := put(f.name, f.b); err != nil {
			return nil, nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	out, err := seal(pub, keyID, zbuf.Bytes())
	return out, m, err
}

func keyText(m *Manifest, key []byte) string {
	return "SAM data key for backup " + m.Name + "\n\n" +
		"SAM_ENCRYPTION_KEY=" + secret.EncodeKey(key) + "\n" +
		"fingerprint: " + m.KeyFingerprint + "\n\n" +
		"Every sealed value in database.json (secret settings, queued mail, pending email changes) is encrypted\n" +
		"with this key and no other: it was made for this backup and is not the key of the running site.\n" +
		"Restoring on the admin page re-seals the data with the running site's key, so you don't type it anywhere.\n"
}

// File layout: magic | u16 len | key id | u16 len | RSA-OAEP-SHA256(file key) | 12-byte nonce | AES-256-GCM
// ciphertext+tag. Everything before the nonce is the GCM additional data.
func header(keyID string, wrapped []byte) []byte {
	h := []byte(magic)
	h = binary.BigEndian.AppendUint16(h, uint16(len(keyID)))
	h = append(h, keyID...)
	h = binary.BigEndian.AppendUint16(h, uint16(len(wrapped)))
	return append(h, wrapped...)
}

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func seal(pub *rsa.PublicKey, keyID string, plain []byte) ([]byte, error) {
	fileKey := secret.NewRawKey()
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, fileKey, []byte(oaepLabel))
	if err != nil {
		return nil, err
	}
	g, err := gcm(fileKey)
	if err != nil {
		return nil, err
	}
	h := header(keyID, wrapped)
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := append(bytes.Clone(h), nonce...)
	return g.Seal(out, nonce, plain, h), nil
}

// ErrUnlock means the file and the private key don't belong together, or the file is damaged.
var ErrUnlock = errors.New("cannot decrypt the backup: the private key doesn't match or the file is damaged")

// NoKeyError means the private key the backup was encrypted to is not available.
type NoKeyError struct{ ID string }

func (e NoKeyError) Error() string {
	return "this backup was encrypted to backup key " + ShortID(e.ID) + ", which this installation doesn't have: upload that private key with it"
}

// KeyID reads which backup key pair a file is encrypted to.
func KeyID(data []byte) (string, error) {
	id, _, _, err := parseHeader(data)
	return id, err
}

func parseHeader(data []byte) (id string, wrapped []byte, hl int, err error) {
	if len(data) < len(magic)+4 || string(data[:len(magic)]) != magic {
		return "", nil, 0, errors.New("not a SAM backup file")
	}
	p := len(magic)
	n := int(binary.BigEndian.Uint16(data[p:]))
	p += 2
	if n == 0 || len(data) < p+n+2 {
		return "", nil, 0, errors.New("backup file is truncated")
	}
	id = string(data[p : p+n])
	p += n
	w := int(binary.BigEndian.Uint16(data[p:]))
	p += 2
	if w == 0 || len(data) < p+w+12+16 {
		return "", nil, 0, errors.New("backup file is truncated")
	}
	return id, data[p : p+w], p + w, nil
}

// Open decrypts and reads a backup with the private key of the pair it was encrypted to.
func Open(data []byte, priv func(id string) (*rsa.PrivateKey, error)) (*Archive, error) {
	id, wrapped, hl, err := parseHeader(data)
	if err != nil {
		return nil, err
	}
	pk, err := priv(id)
	if err != nil {
		return nil, err
	}
	fileKey, err := rsa.DecryptOAEP(sha256.New(), nil, pk, wrapped, []byte(oaepLabel))
	if err != nil || len(fileKey) != 32 {
		return nil, ErrUnlock
	}
	g, err := gcm(fileKey)
	if err != nil {
		return nil, err
	}
	ns := g.NonceSize()
	plain, err := g.Open(nil, data[hl:hl+ns], data[hl+ns:], data[:hl])
	if err != nil {
		return nil, ErrUnlock
	}
	a, err := readZip(plain)
	if err != nil {
		return nil, err
	}
	if a.Manifest.RSAKey != id {
		return nil, errors.New("backup manifest does not match its header")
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

// Restore replaces the database's contents (sessions and backup keys excepted) with the backup's, re-sealed with
// the live key, and writes the backup's files into the data directory. The caller restarts SAM afterwards.
func Restore(ctx context.Context, st *store.Store, live *secret.Sealer, dataDir string, a *Archive) (cleared int, err error) {
	if a.Manifest.SchemaVersion > store.SchemaLatest() {
		return 0, fmt.Errorf("the backup is from a newer SAM (schema %d, this build has %d); upgrade first", a.Manifest.SchemaVersion, store.SchemaLatest())
	}
	from, err := secret.NewSealer(a.Key)
	if err != nil {
		return 0, err
	}
	err = st.Replace(ctx, store.DataTables, func(map[string]*store.Table) (map[string]*store.Table, error) {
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

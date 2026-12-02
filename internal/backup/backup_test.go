package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/specnet-io/specnet-account-manager/internal/keystore"
	"github.com/specnet-io/specnet-account-manager/internal/secret"
	"github.com/specnet-io/specnet-account-manager/internal/settings"
	"github.com/specnet-io/specnet-account-manager/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type site struct {
	dir    string
	st     *store.Store
	sealer *secret.Sealer
	envKey []byte
	s      *settings.Settings
}

func newSite(t *testing.T) *site {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	st, err := store.Open(ctx, filepath.Join(dir, "sam.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	envKey := secret.NewRawKey()
	k, err := keystore.Resolve(ctx, st, dir, envKey, quiet)
	if err != nil {
		t.Fatal(err)
	}
	s, err := settings.Load(ctx, st, k.Sealer)
	if err != nil {
		t.Fatal(err)
	}
	return &site{dir: dir, st: st, sealer: k.Sealer, envKey: envKey, s: s}
}

func (x *site) create(t *testing.T, pin string) ([]byte, *Manifest) {
	t.Helper()
	now := time.Now()
	b, m, err := Create(context.Background(), x.st, x.sealer, Options{Name: NewName(now), PIN: pin, CreatedBy: "root", AppVersion: "test", Database: "SQLite", DataDir: x.dir, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return b, m
}

func TestBackupRoundTrip(t *testing.T) {
	ctx := context.Background()
	a := newSite(t)
	if err := a.s.Set(ctx, "ldap_bind_password", "bind-pw", "root"); err != nil {
		t.Fatal(err)
	}
	if err := a.s.Set(ctx, "site_name", "Site A", "root"); err != nil {
		t.Fatal(err)
	}
	if err := a.st.AddManagedGroup(ctx, "devs", "root", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := a.st.Enqueue(ctx, a.sealer.SealString("queued mail", "outbox")); err != nil {
		t.Fatal(err)
	}
	if err := a.st.CreateSession(ctx, &store.Session{IDHash: "sess-a", Username: "alice", Roles: []string{"user"}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(a.dir, "extra"), 0o700)
	os.WriteFile(filepath.Join(a.dir, "extra", "note.txt"), []byte("hello"), 0o600)

	data, m := a.create(t, "4821")
	if m.Files == nil || len(m.Files) != 1 || m.Files[0] != "extra/note.txt" {
		t.Fatalf("files: %v (the live database and key must not be included)", m.Files)
	}
	if m.KeyFingerprint == a.sealer.Fingerprint() {
		t.Fatal("backup uses the live key")
	}
	if _, m2 := a.create(t, "4821"); m2.KeyFingerprint == m.KeyFingerprint || m2.Name == m.Name {
		t.Fatal("two backups share a key or name")
	}
	if bytes.Contains(data, []byte("bind-pw")) || bytes.Contains(data, []byte("Site A")) {
		t.Fatal("backup is not encrypted")
	}

	// The key is exactly HMAC-SHA256(key = PIN, message = file name without extension).
	mac := hmac.New(sha256.New, []byte("4821"))
	mac.Write([]byte(m.Name))
	if !bytes.Equal(DeriveKey(m.Name, "4821"), mac.Sum(nil)) {
		t.Fatal("DeriveKey is not HMAC-SHA256(PIN, name)")
	}
	plain := decryptBySpec(t, data, m.Name, "4821")
	zr, err := zip.NewReader(bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	for _, want := range []string{"manifest.json", "database.json", "encryption-key.txt", "files/extra/note.txt"} {
		if !strings.Contains(strings.Join(names, " "), want) {
			t.Fatalf("archive lacks %s: %v", want, names)
		}
	}

	if _, err := Open(data, "0000"); !errors.Is(err, ErrUnlock) {
		t.Fatalf("wrong PIN: %v", err)
	}
	if _, err := Open(data, "12"); err == nil {
		t.Fatal("short PIN accepted")
	}
	tampered := bytes.Clone(data)
	tampered[len(tampered)-1] ^= 1
	if _, err := Open(tampered, "4821"); !errors.Is(err, ErrUnlock) {
		t.Fatalf("tampered file: %v", err)
	}
	arc, err := Open(data, "4821")
	if err != nil {
		t.Fatal(err)
	}
	if secret.Fingerprint(arc.Key) != m.KeyFingerprint {
		t.Fatal("archive key mismatch")
	}

	// Restore into another site with its own key and its own data.
	b := newSite(t)
	if err := b.s.Set(ctx, "site_name", "Site B", "root"); err != nil {
		t.Fatal(err)
	}
	if err := b.st.AddManagedGroup(ctx, "other", "root", "bob"); err != nil {
		t.Fatal(err)
	}
	if err := b.st.CreateSession(ctx, &store.Session{IDHash: "sess-b", Username: "bob", Roles: []string{"admin"}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(ctx, b.st, b.sealer, b.dir, arc); err != nil {
		t.Fatal(err)
	}
	if err := b.s.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if b.s.Get("ldap_bind_password") != "bind-pw" || b.s.Get("site_name") != "Site A" {
		t.Fatalf("settings not restored: %q %q", b.s.Get("ldap_bind_password"), b.s.Get("site_name"))
	}
	if _, err := b.st.GetManagedGroup(ctx, "devs"); err != nil {
		t.Fatal("managed group not restored")
	}
	if _, err := b.st.GetManagedGroup(ctx, "other"); err == nil {
		t.Fatal("old data survived the restore")
	}
	items, _ := b.st.DueOutbox(ctx, 10)
	if len(items) != 1 {
		t.Fatalf("outbox: %d", len(items))
	}
	if pt, err := b.sealer.OpenString(items[0].Payload, "outbox"); err != nil || pt != "queued mail" {
		t.Fatalf("outbox not re-sealed with the live key: %v", err)
	}
	if _, err := b.st.GetSession(ctx, "sess-b"); err != nil {
		t.Fatal("restore signed out the current sessions")
	}
	if _, err := b.st.GetSession(ctx, "sess-a"); err == nil {
		t.Fatal("restore revived the backup's sessions")
	}
	if got, _ := os.ReadFile(filepath.Join(b.dir, "extra", "note.txt")); string(got) != "hello" {
		t.Fatal("files not restored")
	}
	// Site B still starts with its own key.
	if _, err := keystore.Resolve(ctx, b.st, b.dir, b.envKey, quiet); err != nil {
		t.Fatalf("restart after restore: %v", err)
	}
}

// decryptBySpec opens a backup the way the documentation describes, without this package's code.
func decryptBySpec(t *testing.T, data []byte, stem, pin string) []byte {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(pin))
	mac.Write([]byte(stem))
	block, _ := aes.NewCipher(mac.Sum(nil))
	g, _ := cipher.NewGCM(block)
	hl := 8 + 2 + int(binary.BigEndian.Uint16(data[8:10]))
	plain, err := g.Open(nil, data[hl:hl+12], data[hl+12:], data[:hl])
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func TestRestoreRefusesNewerSchema(t *testing.T) {
	a := newSite(t)
	data, _ := a.create(t, "1111")
	arc, err := Open(data, "1111")
	if err != nil {
		t.Fatal(err)
	}
	arc.Manifest.SchemaVersion = store.SchemaLatest() + 1
	if _, err := Restore(context.Background(), a.st, a.sealer, a.dir, arc); err == nil {
		t.Fatal("newer schema accepted")
	}
}

func TestValidPIN(t *testing.T) {
	for pin, ok := range map[string]bool{"0000": true, "9876": true, "123": false, "12345": false, "12a4": false, "": false, "１２３４": false} {
		if (ValidPIN(pin) == nil) != ok {
			t.Errorf("ValidPIN(%q)", pin)
		}
	}
	if _, _, err := Create(context.Background(), nil, nil, Options{PIN: "12"}); err == nil {
		t.Fatal("Create accepted a bad PIN")
	}
}

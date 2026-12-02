package backup

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rsa"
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
	"github.com/specnet-io/specnet-account-manager/internal/s3"
	"github.com/specnet-io/specnet-account-manager/internal/s3/s3test"
	"github.com/specnet-io/specnet-account-manager/internal/secret"
	"github.com/specnet-io/specnet-account-manager/internal/settings"
	"github.com/specnet-io/specnet-account-manager/internal/store"
)

func init() { KeyBits = 2048 } // fast keys in tests

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

type site struct {
	dir    string
	st     *store.Store
	sealer *secret.Sealer
	envKey []byte
	s      *settings.Settings
	svc    *Service
	mails  []map[string]any
	to     [][]string
	now    time.Time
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
	x := &site{dir: dir, st: st, sealer: k.Sealer, envKey: envKey, s: s, now: time.Now()}
	x.svc = &Service{Store: st, Sealer: k.Sealer, Settings: s, Log: quiet, Version: "test", Database: "SQLite", DataDir: dir,
		Recipients: func(context.Context) []string { return []string{"m1@example.test", "m2@example.test"} },
		Notify: func(_ context.Context, to []string, d map[string]any) {
			x.to = append(x.to, to)
			x.mails = append(x.mails, d)
		},
		Now: func() time.Time { return x.now },
	}
	return x
}

func (x *site) withS3(t *testing.T) (*s3test.Fake, *s3.Client) {
	f, c := s3test.New(t, "bk")
	x.svc.S3Override = c
	if err := x.s.Set(context.Background(), "backup_s3_enabled", "true", "t"); err != nil {
		t.Fatal(err)
	}
	return f, c
}

func (x *site) open(t *testing.T, data []byte) (*Archive, error) {
	return Open(data, func(id string) (*rsa.PrivateKey, error) { return x.svc.PrivateKey(context.Background(), id) })
}

func TestBackupRoundTrip(t *testing.T) {
	ctx := context.Background()
	a := newSite(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(a.s.Set(ctx, "ldap_bind_password", "bind-pw", "root"))
	must(a.s.Set(ctx, "site_name", "Site A", "root"))
	must(a.st.AddManagedGroup(ctx, "devs", "root", "alice"))
	must(a.st.Enqueue(ctx, a.sealer.SealString("queued mail", "outbox")))
	must(a.st.CreateSession(ctx, &store.Session{IDHash: "sess-a", Username: "alice", Roles: []string{"user"}, ExpiresAt: time.Now().Add(time.Hour)}))
	os.MkdirAll(filepath.Join(a.dir, "extra"), 0o700)
	os.WriteFile(filepath.Join(a.dir, "extra", "note.txt"), []byte("hello"), 0o600)

	out, err := a.svc.Backup(ctx, false, "root")
	must(err)
	m := out.Manifest
	if out.Location != "" || !strings.HasPrefix(out.Name, "sam-backup-") || strings.HasPrefix(out.Name, AutoPrefix) || !strings.HasSuffix(out.Name, Ext) {
		t.Fatalf("output: %+v", out)
	}
	if len(m.Files) != 1 || m.Files[0] != "extra/note.txt" {
		t.Fatalf("files: %v (the live database and key must not be included)", m.Files)
	}
	if m.KeyFingerprint == a.sealer.Fingerprint() {
		t.Fatal("backup carries the production key")
	}
	out2, _ := a.svc.Backup(ctx, false, "root")
	if out2.Manifest.KeyFingerprint == m.KeyFingerprint || out2.Name == out.Name {
		t.Fatal("two backups share a data key or name")
	}
	if out2.Manifest.RSAKey != m.RSAKey {
		t.Fatal("a valid key pair was replaced")
	}
	if bytes.Contains(out.Data, []byte("bind-pw")) || bytes.Contains(out.Data, []byte("Site A")) {
		t.Fatal("backup is not encrypted")
	}
	if len(a.mails) != 1 || len(a.to[0]) != 2 || !strings.Contains(a.mails[0]["PublicKey"].(string), "BEGIN PUBLIC KEY") {
		t.Fatalf("first key pair not emailed once to the managers: %v", a.to)
	}

	// Decrypt by the documented format with only the exported private key.
	priv, err := a.svc.ExportKey(ctx, true, "root")
	must(err)
	kp, err := ParsePrivateKey(priv.Data)
	must(err)
	if kp.ID != m.RSAKey || !strings.HasSuffix(priv.Name, ".key.pem") {
		t.Fatalf("exported private key %s / %s", kp.ID, priv.Name)
	}
	pub, err := a.svc.ExportKey(ctx, false, "root")
	must(err)
	if _, id, err := ParsePublicKey(pub.Data); err != nil || id != kp.ID {
		t.Fatalf("exported public key: %v", err)
	}
	names := zipNames(t, decryptBySpec(t, out.Data, kp.Private))
	for _, want := range []string{"manifest.json", "database.json", "encryption-key.txt", "files/extra/note.txt"} {
		if !strings.Contains(names, want) {
			t.Fatalf("archive lacks %s: %s", want, names)
		}
	}
	tampered := bytes.Clone(out.Data)
	tampered[len(tampered)-1] ^= 1
	if _, err := a.open(t, tampered); !errors.Is(err, ErrUnlock) {
		t.Fatalf("tampered file: %v", err)
	}

	// Restore into a fresh installation that has never seen the key pair: only the uploaded private key opens it.
	b := newSite(t)
	must(b.s.Set(ctx, "site_name", "Site B", "root"))
	must(b.st.CreateSession(ctx, &store.Session{IDHash: "sess-b", Username: "bob", Roles: []string{"admin"}, ExpiresAt: time.Now().Add(time.Hour)}))
	if _, err := b.open(t, out.Data); !errors.As(err, &NoKeyError{}) {
		t.Fatalf("opened without the key: %v", err)
	}
	other, _ := GenerateKey()
	if _, err := Open(out.Data, func(string) (*rsa.PrivateKey, error) { return other.Private, nil }); !errors.Is(err, ErrUnlock) {
		t.Fatalf("wrong private key: %v", err)
	}
	arc, err := Open(out.Data, func(id string) (*rsa.PrivateKey, error) { return kp.Private, nil })
	must(err)
	_, err = Restore(ctx, b.st, b.sealer, b.dir, arc)
	must(err)
	must(b.svc.Import(ctx, kp, "root"))
	must(b.s.Reload(ctx))
	if b.s.Get("ldap_bind_password") != "bind-pw" || b.s.Get("site_name") != "Site A" {
		t.Fatalf("settings not restored: %q %q", b.s.Get("ldap_bind_password"), b.s.Get("site_name"))
	}
	if _, err := b.st.GetManagedGroup(ctx, "devs"); err != nil {
		t.Fatal("managed group not restored")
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
	// The imported key now opens the backup on b, but is never used for new backups.
	if _, err := b.open(t, out.Data); err != nil {
		t.Fatalf("imported key: %v", err)
	}
	if cur, _ := b.st.CurrentBackupKey(ctx); cur != nil && cur.ID == kp.ID {
		t.Fatal("imported key became current")
	}
	if _, err := keystore.Resolve(ctx, b.st, b.dir, b.envKey, quiet); err != nil {
		t.Fatalf("restart after restore: %v", err)
	}
}

func zipNames(t *testing.T, plain []byte) string {
	zr, err := zip.NewReader(bytes.NewReader(plain), int64(len(plain)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	return strings.Join(names, " ")
}

// decryptBySpec opens a backup the way DETAILS.md describes, without this package's code.
func decryptBySpec(t *testing.T, data []byte, priv *rsa.PrivateKey) []byte {
	t.Helper()
	p := 8
	n := int(binary.BigEndian.Uint16(data[p:]))
	p += 2 + n
	w := int(binary.BigEndian.Uint16(data[p:]))
	p += 2
	fileKey, err := rsa.DecryptOAEP(sha256.New(), nil, priv, data[p:p+w], []byte("sam-backup"))
	if err != nil {
		t.Fatal(err)
	}
	p += w
	block, _ := aes.NewCipher(fileKey)
	g, _ := cipher.NewGCM(block)
	plain, err := g.Open(nil, data[p:p+12], data[p+12:], data[:p])
	if err != nil {
		t.Fatal(err)
	}
	return plain
}

func TestKeyRotationAndRetention(t *testing.T) {
	ctx := context.Background()
	x := newSite(t)
	f, _ := x.withS3(t)
	old, _ := x.svc.Backup(ctx, false, "root")
	k1 := old.Manifest.RSAKey
	if old.Location != "s3://bk/backups/"+old.Name {
		t.Fatalf("location %q", old.Location)
	}
	keys := strings.Join(f.Keys(), " ")
	if !strings.Contains(keys, "keys/sam-backup-key-") || !strings.Contains(keys, ".pub.pem") || !strings.Contains(keys, ".key.pem") {
		t.Fatalf("key pair not written to keys/: %s", keys)
	}

	// Not expired: no new key. Expired (about 6 months later): a new one, emailed again.
	x.svc.Tick(ctx)
	if n, _ := x.st.CountBackupKeys(ctx); n != 1 {
		t.Fatalf("keys: %d", n)
	}
	x.st.SetClock(func() time.Time { return time.Now().Add(183 * 24 * time.Hour) })
	x.now = time.Now().Add(183 * 24 * time.Hour)
	x.svc.Tick(ctx)
	cur, err := x.st.CurrentBackupKey(ctx)
	if err != nil || cur.ID == k1 {
		t.Fatalf("expired key not replaced: %v", err)
	}
	if len(x.mails) != 2 {
		t.Fatalf("emails: %d", len(x.mails))
	}
	// Forced early, with the email switched off.
	x.s.Set(ctx, "backup_key_email", "false", "t")
	k3, err := (func() (*store.BackupKey, error) { x.now = x.now.Add(time.Minute); return x.svc.RotateKey(ctx, "root") })()
	if err != nil || k3.ID == cur.ID || len(x.mails) != 2 {
		t.Fatalf("forced rotation: %v, %d emails", err, len(x.mails))
	}
	// Old backups still restore with the kept key.
	if _, err := x.open(t, f.Get(BackupsDir+old.Name)); err != nil {
		t.Fatalf("old backup after rotation: %v", err)
	}
	// A production key rotation re-seals the stored private keys too.
	newKey := secret.NewRawKey()
	if _, err := keystore.Rotate(ctx, x.st, x.dir, x.sealer, newKey); err != nil {
		t.Fatal(err)
	}
	x.svc.Sealer, _ = secret.NewSealer(newKey)
	if _, err := x.open(t, f.Get(BackupsDir+old.Name)); err != nil {
		t.Fatalf("backup key after production key rotation: %v", err)
	}
}

func TestAutomaticBackups(t *testing.T) {
	ctx := context.Background()
	x := newSite(t)
	x.s.Set(ctx, "backup_auto_enabled", "true", "t")
	x.svc.Tick(ctx) // S3 off: nothing
	f, _ := x.withS3(t)
	x.s.Set(ctx, "backup_interval", "6h", "t")
	x.s.Set(ctx, "backup_keep", "3", "t")
	manual, _ := x.svc.Backup(ctx, false, "root")

	autos := func() []string {
		var out []string
		for _, k := range f.Keys() {
			if strings.HasPrefix(k, BackupsDir+AutoPrefix) {
				out = append(out, k)
			}
		}
		return out
	}
	start := time.Now()
	for i := 0; i < 20; i++ { // 20 ticks an hour apart: one backup every 6 hours
		x.now = start.Add(time.Duration(i) * time.Hour)
		x.svc.Tick(ctx)
	}
	if got := autos(); len(got) != 3 {
		t.Fatalf("kept %d automatic backups: %v", len(got), got)
	}
	if f.Get(BackupsDir+manual.Name) == nil {
		t.Fatal("pruning deleted a manual backup")
	}
	st := x.svc.Status(ctx)
	if !st.Auto || st.LastError != "" || st.Last.IsZero() {
		t.Fatalf("status: %+v", st)
	}

	// Failures are recorded and retried after an hour, not a whole interval.
	f.Fail = true
	x.now = x.now.Add(7 * time.Hour)
	x.svc.Tick(ctx)
	if st := x.svc.Status(ctx); !strings.Contains(st.LastError, "fake failure") {
		t.Fatalf("failure not recorded: %+v", st)
	}
	f.Fail = false
	x.now = x.now.Add(30 * time.Minute)
	x.svc.Tick(ctx)
	if st := x.svc.Status(ctx); st.LastError == "" {
		t.Fatal("retried too soon")
	}
	x.now = x.now.Add(31 * time.Minute)
	x.svc.Tick(ctx)
	if st := x.svc.Status(ctx); st.LastError != "" {
		t.Fatalf("not retried: %+v", st)
	}
}

func TestRestoreRefusesNewerSchema(t *testing.T) {
	x := newSite(t)
	out, err := x.svc.Backup(context.Background(), false, "root")
	if err != nil {
		t.Fatal(err)
	}
	arc, err := x.open(t, out.Data)
	if err != nil {
		t.Fatal(err)
	}
	arc.Manifest.SchemaVersion = store.SchemaLatest() + 1
	if _, err := Restore(context.Background(), x.st, x.sealer, x.dir, arc); err == nil {
		t.Fatal("newer schema accepted")
	}
}

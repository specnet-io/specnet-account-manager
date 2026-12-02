package web

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/specnet-io/specnet-account-manager/internal/backup"
	"github.com/specnet-io/specnet-account-manager/internal/keystore"
	"github.com/specnet-io/specnet-account-manager/internal/s3/s3test"
	"github.com/specnet-io/specnet-account-manager/internal/secret"
	"github.com/specnet-io/specnet-account-manager/internal/settings"
	"github.com/specnet-io/specnet-account-manager/internal/store"
)

func (b *browser) upload(path string, fields map[string]string, files map[string][]byte) (int, string, http.Header) {
	b.h.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("csrf", b.csrf)
	for k, v := range fields {
		mw.WriteField(k, v)
	}
	for field, data := range files {
		fw, _ := mw.CreateFormFile(field, field+".bin")
		fw.Write(data)
	}
	mw.Close()
	resp, err := b.c.Post(b.h.base+path, mw.FormDataContentType(), &body)
	if err != nil {
		b.h.t.Fatal(err)
	}
	hdr := resp.Header
	st, s := b.read(resp, nil)
	return st, s, hdr
}

func TestRotateEncryptionKey(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	mod := h.browser()
	mod.login("mod", "mod@example.test")
	if st, _ := mod.post("/admin/key", url.Values{"new_key": {secret.NewKey()}}); st != 403 {
		t.Fatalf("moderator rotated the key: %d", st)
	}

	root := h.browser()
	root.login("root", "root@example.test")
	st, body := root.get("/admin")
	must(t, st, body, 200, "Encryption key", h.sealer.Fingerprint())

	newKey := secret.NewKey()
	st, body = root.post("/admin/key", url.Values{"new_key": {newKey}, "confirm_key": {secret.NewKey()}})
	must(t, st, body, 200, "don&#39;t match")
	root.get("/admin")
	st, body = root.post("/admin/key", url.Values{"new_key": {"short"}, "confirm_key": {"short"}})
	must(t, st, body, 200, "32 bytes")
	if h.restarts.Load() != 0 {
		t.Fatal("restarted on a rejected key")
	}

	root.get("/admin")
	st, body = root.post("/admin/key", url.Values{"new_key": {newKey}, "confirm_key": {newKey}})
	raw, _ := secret.ParseKey(newKey)
	must(t, st, body, 200, "Restarting", secret.Fingerprint(raw))
	if h.restarts.Load() != 1 {
		t.Fatal("no restart requested")
	}
	// Until the restart, everything else is turned away.
	if st, _ := root.get("/home"); st != http.StatusServiceUnavailable {
		t.Fatalf("served during maintenance: %d", st)
	}

	// "Restart": the old key is still in the environment, but the rotated key is picked and opens the secrets.
	zero := make([]byte, 32)
	k, err := keystore.Resolve(ctx, h.st, h.dataDir, zero, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	if k.Source != keystore.SourceDataDir || k.Sealer.Fingerprint() != secret.Fingerprint(raw) {
		t.Fatalf("restart picked %s %s", k.Source, k.Sealer.Fingerprint())
	}
	s, _ := settings.Load(ctx, h.st, k.Sealer)
	if s.Get("oidc_client_secret") != "s3cret" {
		t.Fatal("secret setting unreadable with the new key")
	}
	entries, _ := h.st.ListAudit(ctx, "key.rotated", 5)
	if len(entries) != 1 || strings.Contains(entries[0].Detail, newKey) {
		t.Fatalf("audit: %+v", entries)
	}
}

func init() { backup.KeyBits = 2048 } // fast keys in tests

// download posts a form and returns the attachment's name and body ("" name: not a download).
func (b *browser) download(path string) (string, []byte, string) {
	b.h.t.Helper()
	resp, err := b.c.PostForm(b.h.base+path, url.Values{"csrf": {b.csrf}})
	if err != nil {
		b.h.t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	cd := resp.Header.Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="`) {
		return "", nil, string(body)
	}
	return strings.TrimSuffix(strings.TrimPrefix(cd, `attachment; filename="`), `"`), body, ""
}

func TestBackupAndRestore(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.dir.addUser("keeper", "keeper@example.test", "keeper-password-1", "sam-backup-manager")
	root := h.browser()
	root.login("root", "root@example.test")
	st, body := root.get("/admin")
	must(t, st, body, 200, "Backup key pair", "Download a backup", "Download private key")
	h.st.AddManagedGroup(ctx, "devs", "root", "alice")

	name, file, _ := root.download("/admin/backup")
	if !strings.HasPrefix(name, "sam-backup-") || !strings.HasSuffix(name, backup.Ext) {
		t.Fatalf("backup download: %q", name)
	}
	// The first key pair was made and its public key emailed, alone, to the backup manager.
	h.notifier.Flush(ctx)
	m := h.mail.find("backup_key", "keeper@example.test")
	if m == nil || !strings.Contains(m.Text, "BEGIN PUBLIC KEY") || strings.Contains(m.Text, "PRIVATE") || strings.Contains(m.Text, "Specnet") || len(m.To) != 1 {
		t.Fatalf("public key email: %+v", m)
	}
	root.get("/admin")
	pubName, pub, _ := root.download("/admin/backup-key/public")
	root.get("/admin")
	privName, priv, _ := root.download("/admin/backup-key/private")
	if !strings.HasSuffix(pubName, ".pub.pem") || !strings.HasSuffix(privName, ".key.pem") || !bytes.Contains(priv, []byte("PRIVATE KEY")) {
		t.Fatalf("key downloads: %s %s", pubName, privName)
	}
	if entries, _ := h.st.ListAudit(ctx, "backup_key.exported", 5); len(entries) != 2 {
		t.Fatalf("key exports not audited: %d", len(entries))
	}

	// Change things after the backup.
	h.st.RemoveManagedGroup(ctx, "devs")
	h.settings.Set(ctx, "site_name", "Changed", "root")

	moder := h.browser()
	moder.login("mod", "mod@example.test")
	if st, _, _ := moder.upload("/admin/restore", map[string]string{"confirm": "1"}, map[string][]byte{"file": file}); st != 403 {
		t.Fatalf("moderator restored: %d", st)
	}
	root.get("/admin")
	st, body, _ = root.upload("/admin/restore", nil, map[string][]byte{"file": file})
	must(t, st, body, 200, "tick the box")
	root.get("/admin")
	other, _ := backup.GenerateKey()
	st, body, _ = root.upload("/admin/restore", map[string]string{"confirm": "1"}, map[string][]byte{"file": file, "public_key": []byte(other.PublicPEM())})
	must(t, st, body, 200, "not to the uploaded public key")
	if h.restarts.Load() != 0 {
		t.Fatal("restarted on a failed restore")
	}

	// The keyring is local: no key upload needed.
	root.get("/admin")
	st, body, _ = root.upload("/admin/restore", map[string]string{"confirm": "1"}, map[string][]byte{"file": file})
	must(t, st, body, 200, "Restarting", "was restored")
	if _, err := h.st.GetManagedGroup(ctx, "devs"); err != nil {
		t.Fatal("managed group not restored")
	}
	h.settings.Reload(ctx)
	if h.settings.Get("site_name") == "Changed" || h.settings.Get("oidc_client_secret") != "s3cret" {
		t.Fatalf("settings not restored: %q", h.settings.Get("site_name"))
	}

	// A rebuilt installation, signed in with the setup link: needs the private key (and checks the public one).
	h2 := newHarness(t)
	tok := secret.Token()
	h2.st.PutToken(ctx, &store.Token{Hash: secret.Hash(tok), Purpose: store.PurposeAdminLink, Subject: "bootstrap", ExpiresAt: time.Now().Add(time.Hour)}, false)
	setup := h2.browser()
	setup.get("/admin-link?t=" + tok)
	setup.post("/admin-link", url.Values{"t": {tok}})
	setup.get("/admin")
	st, body, _ = setup.upload("/admin/restore", map[string]string{"confirm": "1"}, map[string][]byte{"file": file})
	must(t, st, body, 200, "upload that private key")
	setup.get("/admin")
	st, body, _ = setup.upload("/admin/restore", map[string]string{"confirm": "1"}, map[string][]byte{"file": file, "private_key": []byte(other.PrivatePEM()), "public_key": pub})
	must(t, st, body, 200, "not a pair")
	setup.get("/admin")
	st, body, _ = setup.upload("/admin/restore", map[string]string{"confirm": "1"}, map[string][]byte{"file": file, "private_key": priv, "public_key": pub})
	must(t, st, body, 200, "Restarting", "was restored")
	if _, err := h2.st.GetManagedGroup(ctx, "devs"); err != nil {
		t.Fatal("managed group not restored on the rebuilt installation")
	}
	kp, _ := backup.ParsePrivateKey(priv)
	if _, err := h2.st.GetBackupKey(ctx, kp.ID); err != nil {
		t.Fatal("uploaded key not kept for later restores")
	}
}

func TestBackupsToS3(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	f, c := s3test.New(t, "bk")
	h.server.Backups().S3Override = c
	root := h.browser()
	root.login("root", "root@example.test")
	root.get("/admin")
	st, body := root.post("/admin/settings", url.Values{"section": {"Backups"}, "backup_s3_enabled": {"true"}, "backup_interval": {"2w"},
		"backup_manager_group": {"sam-backup-manager"}, "backup_key_days": {"182"}, "backup_s3_region": {"us-east-1"}, "backup_keep": {"14"}})
	must(t, st, body, 200, "hours or days")
	root.get("/admin")
	st, body = root.post("/admin/settings", url.Values{"section": {"Backups"}, "backup_s3_enabled": {"true"}, "backup_interval": {"12h"},
		"backup_manager_group": {"sam-backup-manager"}, "backup_key_days": {"182"}, "backup_s3_region": {"us-east-1"}, "backup_keep": {"14"}})
	must(t, st, body, 200, "Backups saved", "Write a backup to S3", "Write private key to S3")
	st, body = root.post("/admin/test/s3", nil)
	must(t, st, body, 200, "Wrote and deleted a test object in s3://bk/")

	root.get("/admin")
	name, _, page := root.download("/admin/backup")
	if name != "" || !strings.Contains(page, "Backup written to s3://bk/backups/sam-backup-") {
		t.Fatalf("backup with S3 on was downloaded (%q) or not reported:\n%s", name, excerpt(page))
	}
	root.get("/admin")
	name, _, page = root.download("/admin/backup-key/private")
	if name != "" || !strings.Contains(page, "Private key written to s3://bk/keys/sam-backup-key-") {
		t.Fatalf("private key with S3 on: %q\n%s", name, excerpt(page))
	}
	var backups, pubs, privs int
	for _, k := range f.Keys() {
		switch {
		case strings.HasPrefix(k, "backups/"):
			backups++
		case strings.HasSuffix(k, ".pub.pem"):
			pubs++
		case strings.HasSuffix(k, ".key.pem"):
			privs++
		}
	}
	if backups != 1 || pubs != 1 || privs != 1 {
		t.Fatalf("bucket: %v", f.Keys())
	}
	root.get("/admin")
	st, body = root.post("/admin/backup-key/new", nil)
	must(t, st, body, 200, "New backup key pair")
	if n, _ := h.st.CountBackupKeys(ctx); n != 2 {
		t.Fatalf("keys after replacing: %d", n)
	}
	// The manager group is SAM's own: never manageable.
	if !h.server.reserved("sam-backup-manager") {
		t.Fatal("backup manager group not reserved")
	}
}

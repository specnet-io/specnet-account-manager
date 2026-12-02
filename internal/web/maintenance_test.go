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

	"github.com/specnet-io/specnet-account-manager/internal/backup"
	"github.com/specnet-io/specnet-account-manager/internal/keystore"
	"github.com/specnet-io/specnet-account-manager/internal/secret"
	"github.com/specnet-io/specnet-account-manager/internal/settings"
)

func (b *browser) upload(path string, fields map[string]string, fileName string, file []byte) (int, string, http.Header) {
	b.h.t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("csrf", b.csrf)
	for k, v := range fields {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("file", fileName)
	fw.Write(file)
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

func TestBackupAndRestore(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	root := h.browser()
	root.login("root", "root@example.test")
	root.get("/admin")
	st, body := root.post("/admin/backup", nil)
	must(t, st, body, 200, "Set a backup PIN first")

	root.get("/admin")
	st, body = root.post("/admin/settings", url.Values{"section": {"Backups"}, "backup_pin": {"12x4"}})
	must(t, st, body, 200, "4 digits")
	root.get("/admin")
	st, body = root.post("/admin/settings", url.Values{"section": {"Backups"}, "backup_pin": {"2468"}})
	must(t, st, body, 200, "Backups saved")
	h.st.AddManagedGroup(ctx, "devs", "root", "alice")

	resp, err := root.c.PostForm(h.base+"/admin/backup", url.Values{"csrf": {root.csrf}})
	if err != nil {
		t.Fatal(err)
	}
	file, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	cd := resp.Header.Get("Content-Disposition")
	if resp.StatusCode != 200 || !strings.HasPrefix(cd, `attachment; filename="sam-backup-`) || !strings.HasSuffix(cd, `.sambak"`) {
		t.Fatalf("backup download: %d %q", resp.StatusCode, cd)
	}
	name := strings.TrimSuffix(strings.TrimPrefix(cd, `attachment; filename="`), `"`)

	// Change things after the backup.
	h.st.RemoveManagedGroup(ctx, "devs")
	h.settings.Set(ctx, "site_name", "Changed", "root")

	moder := h.browser()
	moder.login("mod", "mod@example.test")
	if st, _, _ := moder.upload("/admin/restore", map[string]string{"pin": "2468", "confirm": "1"}, name, file); st != 403 {
		t.Fatalf("moderator restored: %d", st)
	}

	root.get("/admin")
	st, body, _ = root.upload("/admin/restore", map[string]string{"pin": "1357", "confirm": "1"}, name, file)
	must(t, st, body, 200, "wrong PIN")
	root.get("/admin")
	st, body, _ = root.upload("/admin/restore", map[string]string{"pin": "2468"}, name, file)
	must(t, st, body, 200, "tick the box")
	if h.restarts.Load() != 0 {
		t.Fatal("restarted on a failed restore")
	}

	// A browser-renamed download, and a blank PIN (uses the saved one).
	root.get("/admin")
	st, body, _ = root.upload("/admin/restore", map[string]string{"confirm": "1"}, strings.TrimSuffix(name, backup.Ext)+" (1)"+backup.Ext, file)
	must(t, st, body, 200, "Restarting", "was restored")
	if h.restarts.Load() != 1 {
		t.Fatal("no restart requested")
	}
	if _, err := h.st.GetManagedGroup(ctx, "devs"); err != nil {
		t.Fatal("managed group not restored")
	}
	h.settings.Reload(ctx)
	if h.settings.Get("site_name") == "Changed" || h.settings.Get("oidc_client_secret") != "s3cret" {
		t.Fatalf("settings not restored: %q", h.settings.Get("site_name"))
	}
	entries, _ := h.st.ListAudit(ctx, "backup.restored", 5)
	if len(entries) != 1 {
		t.Fatalf("restore not audited: %+v", entries)
	}
}

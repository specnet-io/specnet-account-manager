package web

import (
	"bytes"
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/specnet-io/specnet-account-manager/internal/backup"
	"github.com/specnet-io/specnet-account-manager/internal/keystore"
	"github.com/specnet-io/specnet-account-manager/internal/secret"
)

// gate counts requests in flight and turns new ones away while a key rotation or restore runs. See DETAILS.md §Key rotation.
func (s *Server) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		s.inflight.Add(1)
		defer s.inflight.Add(-1)
		if s.maint.Load() {
			w.Header().Set("Retry-After", "5")
			http.Error(w, "SAM is restarting. Try again in a few seconds.", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// exclusive runs fn once every other request has finished, with new ones held off. On success SAM stays
// closed until the restart that must follow; on failure it reopens.
func (s *Server) exclusive(fn func() error) error {
	if !s.maint.CompareAndSwap(false, true) {
		return errors.New("another key rotation or restore is already running")
	}
	deadline := time.Now().Add(15 * time.Second)
	for s.inflight.Load() > 1 {
		if time.Now().After(deadline) {
			s.maint.Store(false)
			return errors.New("other requests did not finish in time; try again")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := fn(); err != nil {
		s.maint.Store(false)
		return err
	}
	return nil
}

// restarting tells the browser to come back to the admin page and asks main to restart SAM.
func (s *Server) restarting(w http.ResponseWriter, r *http.Request, msg string) {
	p := s.page(w, r, "Restarting", "admin")
	p.Data["Message"] = msg + " SAM is restarting; this page returns to the administration page in a few seconds."
	w.Header().Set("Refresh", "5; url=/admin")
	s.render(w, r, http.StatusOK, "message", p)
	if s.cfg.Restart != nil {
		s.cfg.Restart()
	}
}

func actorName(r *http.Request) string {
	if se := sessionFrom(r); se != nil && se.Username != "" {
		return se.Username
	}
	return "(setup admin)"
}

func (s *Server) rotateKey(w http.ResponseWriter, r *http.Request) {
	const to = "/admin#encryption-key"
	in, confirm := strings.TrimSpace(r.PostFormValue("new_key")), strings.TrimSpace(r.PostFormValue("confirm_key"))
	key, err := secret.ParseKey(in)
	if err != nil {
		s.back(w, r, to, "Key not changed: "+err.Error(), true)
		return
	}
	if again, err := secret.ParseKey(confirm); err != nil || !bytes.Equal(again, key) {
		s.back(w, r, to, "Key not changed: the two keys don't match.", true)
		return
	}
	if s.cfg.DataDir == "" {
		s.back(w, r, to, "Key not changed: SAM has no data directory to keep the new key in.", true)
		return
	}
	old := s.sealer.Fingerprint()
	var cleared int
	err = s.exclusive(func() error {
		var err error
		cleared, err = keystore.Rotate(r.Context(), s.store, s.cfg.DataDir, s.sealer, key)
		return err
	})
	if err != nil {
		s.back(w, r, to, "Key not changed: "+err.Error(), true)
		return
	}
	detail := old + " -> " + secret.Fingerprint(key)
	if cleared > 0 {
		detail += fmt.Sprintf("; %d unreadable values cleared", cleared)
	}
	s.audit(r, "key.rotated", "encryption key", detail)
	s.log.Warn("encryption key rotated; restarting", "fingerprint", secret.Fingerprint(key))
	s.restarting(w, r, "The encryption key was changed (new fingerprint "+secret.Fingerprint(key)+"). Every stored secret is now sealed with it. Save the new key and update SAM_ENCRYPTION_KEY in your deployment when convenient; until then SAM reads it from its data directory.")
}

// RunBackups replaces expired backup keys and runs automatic backups, checking every minute. It counts as a
// request in flight, so a key rotation or restore waits for it. See DETAILS.md §Backups.
func (s *Server) RunBackups(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.inflight.Add(1)
		if !s.maint.Load() {
			s.backups.Tick(ctx)
		}
		s.inflight.Add(-1)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Backups is the backup service (tests).
func (s *Server) Backups() *backup.Service { return s.backups }

// deliver sends a backup or key file: a flash naming the S3 object, or the file itself.
func (s *Server) deliver(w http.ResponseWriter, r *http.Request, out *backup.Output, what string) {
	if out.Location != "" {
		s.back(w, r, "/admin#backups", what+" written to "+out.Location+".", false)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+out.Name+`"`)
	w.Header().Set("Content-Length", fmt.Sprint(len(out.Data)))
	w.Write(out.Data)
}

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	out, err := s.backups.Backup(r.Context(), false, actorName(r))
	if err != nil {
		s.log.Error("backup failed", "err", err)
		s.back(w, r, "/admin#backups", "Backup failed: "+err.Error(), true)
		return
	}
	s.deliver(w, r, out, "Backup")
}

func (s *Server) exportBackupKey(w http.ResponseWriter, r *http.Request) {
	half := r.PathValue("half")
	if half != "public" && half != "private" {
		s.fail(w, r, http.StatusNotFound, "Unknown key.")
		return
	}
	out, err := s.backups.ExportKey(r.Context(), half == "private", actorName(r))
	if err != nil {
		s.back(w, r, "/admin#backups", "Key not exported: "+err.Error(), true)
		return
	}
	s.deliver(w, r, out, strings.ToUpper(half[:1])+half[1:]+" key")
}

func (s *Server) newBackupKey(w http.ResponseWriter, r *http.Request) {
	bk, err := s.backups.RotateKey(r.Context(), actorName(r))
	if err != nil {
		s.back(w, r, "/admin#backups", "No new key: "+err.Error(), true)
		return
	}
	s.back(w, r, "/admin#backups", "New backup key pair "+backup.ShortID(bk.ID)+", valid until "+bk.ExpiresAt.UTC().Format("2006-01-02")+". Older key pairs are kept for restores.", false)
}

// formFile reads an optional uploaded file (empty name: none given).
func formFile(r *http.Request, field string, max int64) ([]byte, string, error) {
	f, fh, err := r.FormFile(field)
	if err != nil {
		return nil, "", nil
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, "", fmt.Errorf("%s is too large or could not be read", fh.Filename)
	}
	return b, fh.Filename, nil
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	const to = "/admin#backups"
	fail := func(msg string) { s.back(w, r, to, "Not restored: "+msg, true) }
	if r.PostFormValue("confirm") == "" {
		fail("tick the box to confirm that all current data will be replaced.")
		return
	}
	data, fileName, err := formFile(r, "file", backup.MaxSize)
	if err != nil || fileName == "" {
		fail("choose a backup file.")
		return
	}
	privPEM, _, err := formFile(r, "private_key", 64<<10)
	if err != nil {
		fail(err.Error())
		return
	}
	pubPEM, _, err := formFile(r, "public_key", 64<<10)
	if err != nil {
		fail(err.Error())
		return
	}
	if !s.limiter.allow("restore:"+s.clientIP(r), 10, 10*time.Minute) {
		fail("too many attempts, wait a few minutes.")
		return
	}
	fileKey, err := backup.KeyID(data)
	if err != nil {
		fail(err.Error())
		return
	}
	var uploaded *backup.KeyPair
	if len(privPEM) > 0 {
		if uploaded, err = backup.ParsePrivateKey(privPEM); err != nil {
			fail(err.Error())
			return
		}
	}
	if len(pubPEM) > 0 {
		_, pubID, err := backup.ParsePublicKey(pubPEM)
		switch {
		case err != nil:
			fail(err.Error())
			return
		case uploaded != nil && pubID != uploaded.ID:
			fail("the public and private keys are not a pair.")
			return
		case pubID != fileKey:
			fail("the backup was encrypted to key " + backup.ShortID(fileKey) + ", not to the uploaded public key " + backup.ShortID(pubID) + ".")
			return
		}
	}
	a, err := backup.Open(data, func(id string) (*rsa.PrivateKey, error) {
		if uploaded != nil && uploaded.ID == id {
			return uploaded.Private, nil
		}
		return s.backups.PrivateKey(r.Context(), id)
	})
	if err != nil {
		s.audit(r, "backup.restore_failed", fileName, err.Error())
		fail(err.Error())
		return
	}
	var cleared int
	err = s.exclusive(func() error {
		var err error
		if cleared, err = backup.Restore(r.Context(), s.store, s.sealer, s.cfg.DataDir, a); err != nil {
			return err
		}
		if uploaded != nil && uploaded.ID == fileKey {
			if err := s.backups.Import(r.Context(), uploaded, actorName(r)); err != nil {
				s.log.Warn("keeping the uploaded backup key failed", "err", err)
			}
		}
		return nil
	})
	if err != nil {
		fail(err.Error())
		return
	}
	detail := fmt.Sprintf("backup of %s by %s, %d rows, %d files, key %s", a.Manifest.CreatedAt.Format(time.RFC3339), a.Manifest.CreatedBy, a.Manifest.Rows, len(a.Files), backup.ShortID(fileKey))
	if cleared > 0 {
		detail += fmt.Sprintf("; %d unreadable values cleared", cleared)
	}
	s.audit(r, "backup.restored", a.Manifest.Name+backup.Ext, detail)
	s.log.Warn("backup restored; restarting", "backup", a.Manifest.Name)
	s.restarting(w, r, "Backup "+a.Manifest.Name+" (made "+a.Manifest.CreatedAt.Format("2006-01-02 15:04 MST")+") was restored and re-sealed with this site's encryption key.")
}

package web

import (
	"bytes"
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

func (s *Server) createBackup(w http.ResponseWriter, r *http.Request) {
	pin := s.settings.Get("backup_pin")
	if pin == "" {
		s.back(w, r, "/admin#backups", "Set a backup PIN first.", true)
		return
	}
	now := time.Now()
	name := backup.NewName(now)
	data, m, err := backup.Create(r.Context(), s.store, s.sealer, backup.Options{
		Name: name, PIN: pin, CreatedBy: actorName(r), AppVersion: s.cfg.Version, Database: s.cfg.DatabaseKind, DataDir: s.cfg.DataDir, Now: now,
	})
	if err != nil {
		s.log.Error("backup failed", "err", err)
		s.back(w, r, "/admin#backups", "Backup failed: "+err.Error(), true)
		return
	}
	s.audit(r, "backup.created", name+backup.Ext, fmt.Sprintf("%d rows, %d files, key %s", m.Rows, len(m.Files), m.KeyFingerprint))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+backup.Ext+`"`)
	w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	w.Write(data)
}

func (s *Server) restoreBackup(w http.ResponseWriter, r *http.Request) {
	const to = "/admin#backups"
	if r.PostFormValue("confirm") == "" {
		s.back(w, r, to, "Not restored: tick the box to confirm that all current data will be replaced.", true)
		return
	}
	f, fh, err := r.FormFile("file")
	if err != nil {
		s.back(w, r, to, "Not restored: choose a backup file.", true)
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, backup.MaxSize+1))
	f.Close()
	if err != nil || len(data) > backup.MaxSize {
		s.back(w, r, to, "Not restored: the file is too large or could not be read.", true)
		return
	}
	pin := strings.TrimSpace(r.PostFormValue("pin"))
	if pin == "" {
		pin = s.settings.Get("backup_pin")
	}
	if !s.limiter.allow("restore:"+s.clientIP(r), 10, 10*time.Minute) {
		s.back(w, r, to, "Not restored: too many attempts, wait a few minutes.", true)
		return
	}
	a, err := backup.Open(data, pin)
	if err != nil {
		s.audit(r, "backup.restore_failed", fh.Filename, err.Error())
		s.back(w, r, to, "Not restored: "+err.Error(), true)
		return
	}
	var cleared int
	err = s.exclusive(func() error {
		var err error
		cleared, err = backup.Restore(r.Context(), s.store, s.sealer, s.cfg.DataDir, a)
		return err
	})
	if err != nil {
		s.back(w, r, to, "Not restored: "+err.Error(), true)
		return
	}
	detail := fmt.Sprintf("backup of %s by %s, %d rows, %d files", a.Manifest.CreatedAt.Format(time.RFC3339), a.Manifest.CreatedBy, a.Manifest.Rows, len(a.Files))
	if cleared > 0 {
		detail += fmt.Sprintf("; %d unreadable values cleared", cleared)
	}
	s.audit(r, "backup.restored", a.Manifest.Name+backup.Ext, detail)
	s.log.Warn("backup restored; restarting", "backup", a.Manifest.Name)
	s.restarting(w, r, "Backup "+a.Manifest.Name+" (made "+a.Manifest.CreatedAt.Format("2006-01-02 15:04 MST")+") was restored and re-sealed with this site's encryption key.")
}

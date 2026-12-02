package backup

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/specnet-io/specnet-account-manager/internal/keystore"
	"github.com/specnet-io/specnet-account-manager/internal/s3"
	"github.com/specnet-io/specnet-account-manager/internal/secret"
	"github.com/specnet-io/specnet-account-manager/internal/settings"
	"github.com/specnet-io/specnet-account-manager/internal/store"
)

// Bucket folders.
const (
	BackupsDir = "backups/"
	KeysDir    = "keys/"
)

// meta rows for the automatic backup schedule.
const (
	metaAutoLast    = "backup_auto_last"    // unix time of the last successful automatic backup
	metaAutoAttempt = "backup_auto_attempt" // unix time of the last attempt
	metaAutoError   = "backup_auto_error"   // last failure ("" after a success)
)

// Service makes backups and manages the backup key pairs. See DETAILS.md §Backups.
type Service struct {
	Store      *store.Store
	Sealer     *secret.Sealer
	Settings   *settings.Settings
	Log        *slog.Logger
	Version    string
	Database   string
	DataDir    string
	Recipients func(ctx context.Context) []string                          // backup managers' addresses
	Notify     func(ctx context.Context, to []string, data map[string]any) // queues the public key email
	S3Override *s3.Client                                                  // tests
	Now        func() time.Time

	mu sync.Mutex // one backup or key operation at a time
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) audit(ctx context.Context, actor, action, target, detail string) {
	if err := s.Store.Audit(ctx, actor, action, target, detail, "server"); err != nil {
		s.Log.Warn("audit write failed", "err", err)
	}
}

// S3 returns the bucket client, or nil when S3 is turned off.
func (s *Service) S3() (*s3.Client, error) {
	if !s.Settings.Bool("backup_s3_enabled") {
		return nil, nil
	}
	if s.S3Override != nil {
		return s.S3Override, nil
	}
	return s3.New(s3.Config{
		Endpoint:  s.Settings.Get("backup_s3_endpoint"),
		Region:    s.Settings.Get("backup_s3_region"),
		Bucket:    s.Settings.Get("backup_s3_bucket"),
		AccessKey: s.Settings.Get("backup_s3_access_key"),
		SecretKey: s.Settings.Get("backup_s3_secret_key"),
		PathStyle: s.Settings.Bool("backup_s3_path_style"),
	})
}

// TestS3 writes and deletes a small object in keys/ to prove the bucket is writable.
func (s *Service) TestS3(ctx context.Context) (string, error) {
	c, err := s.S3()
	if err != nil {
		return "", err
	}
	if c == nil {
		return "", errors.New("S3 is turned off")
	}
	key := KeysDir + ".sam-write-test"
	if err := c.Put(ctx, key, []byte("ok\n"), "text/plain"); err != nil {
		return "", err
	}
	if err := c.Delete(ctx, key); err != nil {
		return "", err
	}
	if _, err := c.List(ctx, BackupsDir); err != nil {
		return "", err
	}
	return c.Location(""), nil
}

// CurrentKey returns the key pair in use, making the first one or a replacement for an expired one.
func (s *Service) CurrentKey(ctx context.Context) (*store.BackupKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ensureKey(ctx, false, "(scheduler)")
}

// RotateKey replaces the current key pair now, before it expires.
func (s *Service) RotateKey(ctx context.Context, by string) (*store.BackupKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ensureKey(ctx, true, by)
}

func (s *Service) ensureKey(ctx context.Context, force bool, by string) (*store.BackupKey, error) {
	cur, err := s.Store.CurrentBackupKey(ctx)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if cur != nil && !force {
		return cur, nil
	}
	kp, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	now := s.now()
	bk := &store.BackupKey{
		ID: kp.ID, PublicPEM: kp.PublicPEM(), PrivateKey: s.Sealer.SealString(kp.PrivatePEM(), keystore.BackupKeyAAD(kp.ID)),
		CreatedAt: now, ExpiresAt: now.Add(time.Duration(s.Settings.Int("backup_key_days")) * 24 * time.Hour), CreatedBy: by,
	}
	if err := s.Store.PutBackupKey(ctx, bk); err != nil {
		return nil, err
	}
	reason := "first key"
	switch {
	case force:
		reason = "replaced early"
	case func() bool { n, _ := s.Store.CountBackupKeys(ctx); return n > 1 }():
		reason = "previous key expired"
	}
	s.audit(ctx, by, "backup_key.created", ShortID(bk.ID), reason+"; valid until "+bk.ExpiresAt.UTC().Format("2006-01-02"))
	s.Log.Info("new backup key pair", "id", ShortID(bk.ID), "reason", reason)

	// External copies: both halves to the bucket, the public half to the backup managers.
	if c, err := s.S3(); err != nil || c != nil {
		if err == nil {
			for _, private := range []bool{false, true} {
				body := []byte(bk.PublicPEM)
				if private {
					body = []byte(kp.PrivatePEM())
				}
				if err = c.Put(ctx, KeysDir+KeyFileName(bk.ID, bk.CreatedAt, private), body, "application/x-pem-file"); err != nil {
					break
				}
			}
		}
		if err != nil {
			s.Log.Error("writing the new backup key pair to S3 failed", "err", err)
			s.audit(ctx, by, "backup_key.s3_failed", ShortID(bk.ID), err.Error())
		}
	}
	if s.Settings.Bool("backup_key_email") && s.Recipients != nil && s.Notify != nil {
		if to := s.Recipients(ctx); len(to) > 0 {
			s.Notify(ctx, to, map[string]any{"Fingerprint": ShortID(bk.ID), "Expires": bk.ExpiresAt.UTC().Format("2006-01-02"), "PublicKey": strings.TrimSpace(bk.PublicPEM)})
		} else {
			s.Log.Warn("no backup managers to email the new public key to", "group", s.Settings.Get("backup_manager_group"))
		}
	}
	return bk, nil
}

// PrivateKey opens a stored private key.
func (s *Service) PrivateKey(ctx context.Context, id string) (*rsa.PrivateKey, error) {
	bk, err := s.Store.GetBackupKey(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, NoKeyError{ID: id}
	}
	if err != nil {
		return nil, err
	}
	p, err := s.Sealer.OpenString(bk.PrivateKey, keystore.BackupKeyAAD(id))
	if err != nil {
		return nil, fmt.Errorf("backup key %s: %w", ShortID(id), err)
	}
	kp, err := ParsePrivateKey([]byte(p))
	if err != nil {
		return nil, err
	}
	return kp.Private, nil
}

// Output is a backup or key file: written to Location in S3, or Data to download when S3 is off.
type Output struct {
	Name     string
	Data     []byte
	Location string
	Manifest *Manifest
}

// Backup makes a backup with the current key pair and writes it to S3 when S3 is on.
func (s *Service) Backup(ctx context.Context, auto bool, by string) (*Output, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.backup(ctx, auto, by)
}

func (s *Service) backup(ctx context.Context, auto bool, by string) (*Output, error) {
	c, err := s.S3()
	if err != nil {
		return nil, err
	}
	if auto && c == nil {
		return nil, errors.New("automatic backups need S3")
	}
	bk, err := s.ensureKey(ctx, false, by)
	if err != nil {
		return nil, err
	}
	pub, _, err := ParsePublicKey([]byte(bk.PublicPEM))
	if err != nil {
		return nil, err
	}
	now := s.now()
	name := NewName(now, auto)
	data, m, err := Create(ctx, s.Store, s.Sealer, pub, bk.ID, Options{Name: name, Automatic: auto, CreatedBy: by,
		AppVersion: s.Version, Database: s.Database, DataDir: s.DataDir, Now: now})
	if err != nil {
		return nil, err
	}
	out := &Output{Name: name + Ext, Data: data, Manifest: m}
	if c != nil {
		key := BackupsDir + out.Name
		if err := c.Put(ctx, key, data, "application/octet-stream"); err != nil {
			return nil, err
		}
		out.Location, out.Data = c.Location(key), nil
	}
	where := "downloaded"
	if out.Location != "" {
		where = out.Location
	}
	s.audit(ctx, by, "backup.created", out.Name, fmt.Sprintf("%s; %d rows, %d files, key %s", where, m.Rows, len(m.Files), ShortID(bk.ID)))
	return out, nil
}

// ExportKey hands out the current key pair's public or private half: to S3 when on, else for download.
func (s *Service) ExportKey(ctx context.Context, private bool, by string) (*Output, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	bk, err := s.ensureKey(ctx, false, by)
	if err != nil {
		return nil, err
	}
	body := []byte(bk.PublicPEM)
	if private {
		p, err := s.Sealer.OpenString(bk.PrivateKey, keystore.BackupKeyAAD(bk.ID))
		if err != nil {
			return nil, err
		}
		body = []byte(p)
	}
	out := &Output{Name: KeyFileName(bk.ID, bk.CreatedAt, private), Data: body}
	c, err := s.S3()
	if err != nil {
		return nil, err
	}
	if c != nil {
		key := KeysDir + out.Name
		if err := c.Put(ctx, key, body, "application/x-pem-file"); err != nil {
			return nil, err
		}
		out.Location, out.Data = c.Location(key), nil
	}
	half := "public"
	if private {
		half = "private"
	}
	where := "downloaded"
	if out.Location != "" {
		where = out.Location
	}
	s.audit(ctx, by, "backup_key.exported", ShortID(bk.ID), half+" key "+where)
	return out, nil
}

// Import keeps an uploaded private key (used for a restore) so its backups restore again later. It is stored
// as already expired: it never becomes the key new backups are encrypted to.
func (s *Service) Import(ctx context.Context, kp *KeyPair, by string) error {
	if _, err := s.Store.GetBackupKey(ctx, kp.ID); err == nil {
		return nil
	}
	now := s.now()
	err := s.Store.PutBackupKey(ctx, &store.BackupKey{ID: kp.ID, PublicPEM: kp.PublicPEM(),
		PrivateKey: s.Sealer.SealString(kp.PrivatePEM(), keystore.BackupKeyAAD(kp.ID)), CreatedAt: now, ExpiresAt: now, CreatedBy: by})
	if err == nil {
		s.audit(ctx, by, "backup_key.imported", ShortID(kp.ID), "uploaded with a restore")
	}
	return err
}

// Status is shown on the admin page.
type Status struct {
	Key       *store.BackupKey
	KeyCount  int
	S3        string // bucket location, "" when off
	S3Error   string
	Auto      bool
	Interval  string
	Last      time.Time
	LastError string
	Next      time.Time
}

// Status reports the key pair and the schedule.
func (s *Service) Status(ctx context.Context) Status {
	st := Status{}
	st.Key, _ = s.Store.CurrentBackupKey(ctx)
	st.KeyCount, _ = s.Store.CountBackupKeys(ctx)
	if c, err := s.S3(); err != nil {
		st.S3Error = err.Error()
	} else if c != nil {
		st.S3 = c.Location("")
	}
	st.Auto = s.Settings.Bool("backup_auto_enabled") && st.S3 != ""
	st.Interval = s.Settings.Get("backup_interval")
	every, _ := settings.ParseInterval(st.Interval)
	st.Last = s.metaTime(ctx, metaAutoLast)
	st.LastError, _ = s.Store.GetMeta(ctx, metaAutoError)
	if st.Auto {
		st.Next = st.Last.Add(every)
		if st.Last.IsZero() || st.Next.Before(s.now()) {
			st.Next = s.now()
		}
	}
	return st
}

func (s *Service) metaTime(ctx context.Context, key string) time.Time {
	v, _ := s.Store.GetMeta(ctx, key)
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n == 0 {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

// Tick replaces an expired key pair and runs an automatic backup when one is due. The caller runs it every minute.
func (s *Service) Tick(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.ensureKey(ctx, false, "(scheduler)"); err != nil {
		s.Log.Error("backup key check failed", "err", err)
	}
	if !s.Settings.Bool("backup_auto_enabled") || !s.Settings.Bool("backup_s3_enabled") {
		return
	}
	interval, err := settings.ParseInterval(s.Settings.Get("backup_interval"))
	if err != nil {
		return
	}
	now := s.now()
	retry := min(interval, time.Hour) // after a failure, try again sooner than a whole interval
	if last := s.metaTime(ctx, metaAutoLast); !last.IsZero() && now.Sub(last) < interval {
		return
	}
	if att := s.metaTime(ctx, metaAutoAttempt); !att.IsZero() && now.Sub(att) < retry {
		return
	}
	_ = s.Store.PutMeta(ctx, metaAutoAttempt, strconv.FormatInt(now.Unix(), 10))
	out, err := s.backup(ctx, true, "(scheduler)")
	if err == nil {
		err = s.prune(ctx)
	}
	if err != nil {
		s.Log.Error("automatic backup failed", "err", err)
		_ = s.Store.PutMeta(ctx, metaAutoError, now.UTC().Format(time.RFC3339)+": "+err.Error())
		s.audit(ctx, "(scheduler)", "backup.failed", "automatic", err.Error())
		return
	}
	_ = s.Store.PutMeta(ctx, metaAutoLast, strconv.FormatInt(now.Unix(), 10))
	_ = s.Store.PutMeta(ctx, metaAutoError, "")
	s.Log.Info("automatic backup written", "location", out.Location)
}

// prune deletes automatic backups beyond backup_keep, oldest first (names sort by time).
func (s *Service) prune(ctx context.Context) error {
	c, err := s.S3()
	if err != nil || c == nil {
		return err
	}
	objs, err := c.List(ctx, BackupsDir+AutoPrefix)
	if err != nil {
		return err
	}
	keep := s.Settings.Int("backup_keep")
	for i := 0; i < len(objs)-keep; i++ {
		if err := c.Delete(ctx, objs[i].Key); err != nil {
			return err
		}
		s.audit(ctx, "(scheduler)", "backup.pruned", objs[i].Key, "")
	}
	return nil
}

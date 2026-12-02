package keystore

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/specnet-io/specnet-account-manager/internal/secret"
	"github.com/specnet-io/specnet-account-manager/internal/settings"
	"github.com/specnet-io/specnet-account-manager/internal/store"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func open(t *testing.T, dir string) *store.Store {
	t.Helper()
	st, err := store.Open(context.Background(), filepath.Join(dir, "sam.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// seed stores one value in every kind of sealed column.
func seed(t *testing.T, st *store.Store, sealer *secret.Sealer) {
	t.Helper()
	ctx := context.Background()
	s, err := settings.Load(ctx, st, sealer)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ctx, "ldap_bind_password", "bind-pw", "test"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set(ctx, "site_name", "enc:v1:not-a-secret", "test"); err != nil {
		t.Fatal(err)
	}
	if err := st.Enqueue(ctx, sealer.SealString(`{"event":"x"}`, "outbox")); err != nil {
		t.Fatal(err)
	}
	if err := st.PutToken(ctx, &store.Token{Hash: "h1", Purpose: store.PurposeEmailChange, Subject: "alice",
		Data: sealer.SealString("new@example.test", "email-change:alice"), ExpiresAt: time.Now().Add(time.Hour)}, false); err != nil {
		t.Fatal(err)
	}
}

// check asserts every seeded value opens with sealer.
func check(t *testing.T, st *store.Store, sealer *secret.Sealer) {
	t.Helper()
	ctx := context.Background()
	s, err := settings.Load(ctx, st, sealer)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.Get("ldap_bind_password"); got != "bind-pw" {
		t.Fatalf("bind password = %q", got)
	}
	if got := s.Get("site_name"); got != "enc:v1:not-a-secret" {
		t.Fatalf("plain setting changed: %q", got)
	}
	items, err := st.DueOutbox(ctx, 10)
	if err != nil || len(items) != 1 {
		t.Fatalf("outbox: %v %d", err, len(items))
	}
	if pt, err := sealer.OpenString(items[0].Payload, "outbox"); err != nil || pt != `{"event":"x"}` {
		t.Fatalf("outbox payload: %q %v", pt, err)
	}
	tok, err := st.PeekToken(ctx, "h1", store.PurposeEmailChange)
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := sealer.OpenString(tok.Data, "email-change:alice"); err != nil || pt != "new@example.test" {
		t.Fatalf("token data: %q %v", pt, err)
	}
}

func TestResolveAndRotate(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := open(t, dir)
	envKey := secret.NewRawKey()

	k, err := Resolve(ctx, st, dir, envKey, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if k.Source != SourceEnv || k.Sealer.Fingerprint() != secret.Fingerprint(envKey) {
		t.Fatalf("first start: %+v", k)
	}
	seed(t, st, k.Sealer)

	// A different env key no longer opens the database.
	if _, err := Resolve(ctx, st, dir, secret.NewRawKey(), quiet); err == nil || !strings.Contains(err.Error(), "no available key") {
		t.Fatalf("wrong key accepted: %v", err)
	}

	newKey := secret.NewRawKey()
	if _, err := Rotate(ctx, st, dir, k.Sealer, envKey); err == nil {
		t.Fatal("rotating to the same key accepted")
	}
	cleared, err := Rotate(ctx, st, dir, k.Sealer, newKey)
	if err != nil || cleared != 0 {
		t.Fatalf("rotate: %d %v", cleared, err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName+".new")); !os.IsNotExist(err) {
		t.Fatal("rotation left the .new file")
	}

	// Restart with the old env key still set: the rotated key from the data directory wins.
	k2, err := Resolve(ctx, st, dir, envKey, quiet)
	if err != nil {
		t.Fatal(err)
	}
	if k2.Source != SourceDataDir || k2.Sealer.Fingerprint() != secret.Fingerprint(newKey) {
		t.Fatalf("after rotation: %s %s", k2.Source, k2.Sealer.Fingerprint())
	}
	check(t, st, k2.Sealer)
	old, _ := secret.NewSealer(envKey)
	s, _ := settings.Load(ctx, st, old)
	if s.Get("ldap_bind_password") != "" {
		t.Fatal("old key still opens the secrets")
	}

	// With no env key at all, the data directory key is enough.
	if _, err := Resolve(ctx, st, dir, nil, quiet); err != nil {
		t.Fatal(err)
	}
	// Deleting the key file and setting the env to the new key also works.
	os.Remove(filepath.Join(dir, FileName))
	k3, err := Resolve(ctx, st, dir, newKey, quiet)
	if err != nil || k3.Source != SourceEnv {
		t.Fatalf("env = new key: %v", err)
	}
}

func TestResolveInterruptedRotation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := open(t, dir)
	envKey := secret.NewRawKey()
	k, err := Resolve(ctx, st, dir, envKey, quiet)
	if err != nil {
		t.Fatal(err)
	}
	seed(t, st, k.Sealer)
	newKey := secret.NewRawKey()
	newFile := filepath.Join(dir, FileName+".new")

	// Crash after writing the new key, before the database was re-sealed: the new key is discarded.
	if err := writeKeyFile(newFile, newKey); err != nil {
		t.Fatal(err)
	}
	k2, err := Resolve(ctx, st, dir, envKey, quiet)
	if err != nil || k2.Sealer.Fingerprint() != k.Sealer.Fingerprint() {
		t.Fatalf("unsealed rotation: %v", err)
	}
	if _, err := os.Stat(newFile); !os.IsNotExist(err) {
		t.Fatal(".new not discarded")
	}

	// Crash after the database was re-sealed, before the rename: the new key is adopted.
	if err := writeKeyFile(newFile, newKey); err != nil {
		t.Fatal(err)
	}
	next, _ := secret.NewSealer(newKey)
	if err := st.Replace(ctx, store.SealedTables, func(tb map[string]*store.Table) (map[string]*store.Table, error) {
		_, err := Reseal(tb, k.Sealer, next)
		return tb, err
	}); err != nil {
		t.Fatal(err)
	}
	k3, err := Resolve(ctx, st, dir, envKey, quiet)
	if err != nil || k3.Sealer.Fingerprint() != next.Fingerprint() || k3.Source != SourceDataDir {
		t.Fatalf("sealed rotation: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); err != nil {
		t.Fatal("key file not renamed into place")
	}
	check(t, st, k3.Sealer)
}

func TestResealClearsUnreadable(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := open(t, dir)
	k, err := Resolve(ctx, st, dir, secret.NewRawKey(), quiet)
	if err != nil {
		t.Fatal(err)
	}
	lost, _ := secret.NewSealer(secret.NewRawKey())
	if err := st.Enqueue(ctx, lost.SealString("from a lost key", "outbox")); err != nil {
		t.Fatal(err)
	}
	cleared, err := Rotate(ctx, st, dir, k.Sealer, secret.NewRawKey())
	if err != nil || cleared != 1 {
		t.Fatalf("cleared %d, %v", cleared, err)
	}
}

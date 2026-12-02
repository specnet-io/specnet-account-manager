package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// DataTables are the tables a backup carries and a restore replaces, in insert order.
// Sessions are left out on purpose: restoring must not revive old sign-ins. See DETAILS.md §Backups.
var DataTables = []string{
	"settings", "meta", "tokens", "account_requests", "group_requests", "join_requests",
	"managed_groups", "group_owners", "delete_requests", "infra_requests", "ownership_offers", "audit", "outbox",
}

// SealedTables are all tables holding sealed values: what a key rotation rewrites.
var SealedTables = append(append([]string{}, DataTables...), "backup_keys")

// Table is a logical dump of one table: column names and rows of string, int64 or nil values.
type Table struct {
	Columns []string `json:"columns"`
	Rows    [][]any  `json:"rows"`
}

// Col returns the index of column name, or -1.
func (t *Table) Col(name string) int {
	for i, c := range t.Columns {
		if c == name {
			return i
		}
	}
	return -1
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// SchemaVersion is the number of migrations applied.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	err := s.queryRow(ctx, `SELECT version FROM schema_version`).Scan(&v)
	return v, err
}

// SchemaLatest is the schema version this build migrates to.
func SchemaLatest() int { return len(migrations) }

// GetMeta reads a meta value ("" when missing).
func (s *Store) GetMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := s.queryRow(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// PutMeta upserts a meta value.
func (s *Store) PutMeta(ctx context.Context, key, value string) error {
	_, err := s.exec(ctx, `INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// Export returns a consistent snapshot of DataTables and the schema version.
func (s *Store) Export(ctx context.Context) (map[string]*Table, int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback()
	var v int
	if err := tx.QueryRowContext(ctx, `SELECT version FROM schema_version`).Scan(&v); err != nil {
		return nil, 0, err
	}
	out, err := s.dump(ctx, tx, DataTables)
	return out, v, err
}

func (s *Store) dump(ctx context.Context, q querier, tables []string) (map[string]*Table, error) {
	out := map[string]*Table{}
	for _, name := range tables {
		rows, err := q.QueryContext(ctx, `SELECT * FROM `+name)
		if err != nil {
			return nil, fmt.Errorf("dump %s: %w", name, err)
		}
		t := &Table{Rows: [][]any{}}
		if t.Columns, err = rows.Columns(); err != nil {
			rows.Close()
			return nil, err
		}
		for rows.Next() {
			vals := make([]any, len(t.Columns))
			ptrs := make([]any, len(vals))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				rows.Close()
				return nil, fmt.Errorf("dump %s: %w", name, err)
			}
			for i, v := range vals {
				switch x := v.(type) {
				case []byte:
					vals[i] = string(x)
				case int32:
					vals[i] = int64(x)
				case int:
					vals[i] = int64(x)
				}
			}
			t.Rows = append(t.Rows, vals)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return nil, err
		}
		out[name] = t
	}
	return out, nil
}

// Replace rewrites the named tables in one transaction: fn gets their current contents and returns the new ones
// (a table left out is emptied). Writers are blocked meanwhile (SQLite: one connection; Postgres: table locks).
// See DETAILS.md §Key rotation.
func (s *Store) Replace(ctx context.Context, tables []string, fn func(cur map[string]*Table) (map[string]*Table, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if s.postgres {
		if _, err := tx.ExecContext(ctx, `LOCK TABLE `+strings.Join(tables, ", ")+` IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return err
		}
	}
	cur, err := s.dump(ctx, tx, tables)
	if err != nil {
		return err
	}
	next, err := fn(cur)
	if err != nil {
		return err
	}
	for name := range next {
		if _, ok := cur[name]; !ok {
			return fmt.Errorf("unknown table %q", name)
		}
	}
	for _, name := range tables {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+name); err != nil {
			return err
		}
		t := next[name]
		if t == nil || len(t.Rows) == 0 {
			continue
		}
		// Column names come from the dump; only accept ones the live table really has.
		known := map[string]bool{}
		for _, c := range cur[name].Columns {
			known[c] = true
		}
		for _, c := range t.Columns {
			if !known[c] {
				return fmt.Errorf("table %s has no column %q (backup from a newer version?)", name, c)
			}
		}
		marks := strings.TrimSuffix(strings.Repeat("?, ", len(t.Columns)), ", ")
		stmt, err := tx.PrepareContext(ctx, s.q(`INSERT INTO `+name+` (`+strings.Join(t.Columns, ", ")+`) VALUES (`+marks+`)`))
		if err != nil {
			return err
		}
		for i, row := range t.Rows {
			if len(row) != len(t.Columns) {
				stmt.Close()
				return fmt.Errorf("table %s row %d: %d values for %d columns", name, i+1, len(row), len(t.Columns))
			}
			if _, err := stmt.ExecContext(ctx, row...); err != nil {
				stmt.Close()
				return fmt.Errorf("table %s row %d: %w", name, i+1, err)
			}
		}
		stmt.Close()
	}
	return tx.Commit()
}

// BackupKey is an RSA key pair for encrypting backups; PrivateKey is sealed.
type BackupKey struct {
	ID         string // fingerprint of the public key
	PublicPEM  string
	PrivateKey string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	CreatedBy  string
}

const backupKeyCols = `id, public_pem, private_key, created_at, expires_at, created_by`

func scanBackupKey(sc interface{ Scan(...any) error }) (*BackupKey, error) {
	k := &BackupKey{}
	var c, e int64
	if err := sc.Scan(&k.ID, &k.PublicPEM, &k.PrivateKey, &c, &e, &k.CreatedBy); err != nil {
		return nil, notFound(err)
	}
	k.CreatedAt, k.ExpiresAt = time.Unix(c, 0), time.Unix(e, 0)
	return k, nil
}

// PutBackupKey stores a key pair (an existing id is left as it is).
func (s *Store) PutBackupKey(ctx context.Context, k *BackupKey) error {
	_, err := s.exec(ctx, `INSERT INTO backup_keys (`+backupKeyCols+`) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING`,
		k.ID, k.PublicPEM, k.PrivateKey, k.CreatedAt.Unix(), k.ExpiresAt.Unix(), k.CreatedBy)
	return err
}

// GetBackupKey loads a key pair by id.
func (s *Store) GetBackupKey(ctx context.Context, id string) (*BackupKey, error) {
	return scanBackupKey(s.queryRow(ctx, `SELECT `+backupKeyCols+` FROM backup_keys WHERE id = ?`, id))
}

// CurrentBackupKey is the newest key pair that has not expired.
func (s *Store) CurrentBackupKey(ctx context.Context) (*BackupKey, error) {
	return scanBackupKey(s.queryRow(ctx, `SELECT `+backupKeyCols+` FROM backup_keys WHERE expires_at > ? ORDER BY created_at DESC LIMIT 1`, s.unix()))
}

// CountBackupKeys counts stored key pairs (current and retired).
func (s *Store) CountBackupKeys(ctx context.Context) (int, error) {
	var n int
	err := s.queryRow(ctx, `SELECT COUNT(*) FROM backup_keys`).Scan(&n)
	return n, err
}

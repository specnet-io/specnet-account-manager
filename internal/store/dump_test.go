package store

import (
	"context"
	"regexp"
	"testing"
	"time"
)

func TestStoreDumpReplace(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(s.PutSetting(ctx, "site_name", "Dump", "t"))
			must(s.PutMeta(ctx, "key_check", "x"))
			must(s.AddManagedGroup(ctx, "devs", "t", "alice"))
			must(s.AddManagedGroup(ctx, "ops", "t", ""))
			must(s.SetInfra(ctx, "ops", true, ""))
			must(s.CreateInfraRequest(ctx, &InfraRequest{GroupName: "devs", Requester: "alice", Status: StatusPending}))
			must(s.CreateOwnershipOffer(ctx, &OwnershipOffer{GroupName: "devs", From: "alice", To: "bob", Status: StatusPending}))
			must(s.Audit(ctx, "alice", "a.b", "devs", "", "127.0.0.1"))
			must(s.Enqueue(ctx, "enc:v1:abc"))
			must(s.CreateSession(ctx, &Session{IDHash: "keep", Username: "alice", ExpiresAt: time.Now().Add(time.Hour)}))

			tables, v, err := s.Export(ctx)
			must(err)
			if v != SchemaLatest() {
				t.Fatalf("schema %d, want %d", v, SchemaLatest())
			}
			if _, ok := tables["sessions"]; ok {
				t.Fatal("sessions exported")
			}
			mg := tables["managed_groups"]
			if len(mg.Rows) != 2 {
				t.Fatalf("managed_groups rows: %v", mg.Rows)
			}
			if _, ok := mg.Rows[0][mg.Col("admin_owned")].(int64); !ok {
				t.Fatalf("integer column scanned as %T", mg.Rows[0][mg.Col("admin_owned")])
			}
			if _, ok := mg.Rows[0][mg.Col("name")].(string); !ok {
				t.Fatalf("text column scanned as %T", mg.Rows[0][mg.Col("name")])
			}

			// A rewrite that fails leaves everything as it was.
			err = s.Replace(ctx, DataTables, func(cur map[string]*Table) (map[string]*Table, error) {
				cur["settings"].Columns = append(cur["settings"].Columns, "nope")
				for i := range cur["settings"].Rows {
					cur["settings"].Rows[i] = append(cur["settings"].Rows[i], "x")
				}
				return cur, nil
			})
			if err == nil {
				t.Fatal("unknown column accepted")
			}
			if all, _ := s.AllSettings(ctx); all["site_name"] != "Dump" {
				t.Fatal("failed replace was not rolled back")
			}

			// Replace with the export taken earlier plus a change.
			c := tables["settings"]
			c.Rows[0][c.Col("value")] = "Replaced"
			must(s.Replace(ctx, DataTables, func(map[string]*Table) (map[string]*Table, error) { return tables, nil }))
			if all, _ := s.AllSettings(ctx); all["site_name"] != "Replaced" {
				t.Fatalf("settings after replace: %v", all)
			}
			g, err := s.GetManagedGroup(ctx, "ops")
			if err != nil || !g.Infra {
				t.Fatalf("managed group after replace: %+v %v", g, err)
			}
			if reqs, _ := s.ListInfraRequests(ctx, "devs", "", StatusPending, 10); len(reqs) != 1 {
				t.Fatalf("infra requests after replace: %v", reqs)
			}
			if offers, _ := s.ListOwnershipOffers(ctx, "devs", "bob", StatusPending, 10); len(offers) != 1 {
				t.Fatalf("ownership offers after replace: %v", offers)
			}
			if owners, _ := s.Owners(ctx, "devs"); len(owners) != 1 {
				t.Fatalf("owners after replace: %v", owners)
			}
			if m, _ := s.GetMeta(ctx, "key_check"); m != "x" {
				t.Fatal("meta lost")
			}
			if _, err := s.GetSession(ctx, "keep"); err != nil {
				t.Fatal("replace touched sessions")
			}
			// Missing tables in the new contents are emptied.
			must(s.Replace(ctx, DataTables, func(map[string]*Table) (map[string]*Table, error) { return map[string]*Table{}, nil }))
			if all, _ := s.AllSettings(ctx); len(all) != 0 {
				t.Fatal("settings not emptied")
			}
		})
	}
}

// Every table a migration creates must be in a backup (DataTables, or SealedTables for backup_keys), except
// sessions, which a restore must not revive. Catches new tables left out of backups.
func TestBackupsCoverEveryTable(t *testing.T) {
	covered := map[string]bool{"sessions": true}
	for _, n := range SealedTables {
		covered[n] = true
	}
	re := regexp.MustCompile(`(?i)CREATE TABLE\s+(?:IF NOT EXISTS\s+)?([a-z_]+)`)
	for _, m := range migrations {
		for _, g := range re.FindAllStringSubmatch(m, -1) {
			if !covered[g[1]] {
				t.Errorf("table %s is not in DataTables, so backups would leave it out", g[1])
			}
		}
	}
}

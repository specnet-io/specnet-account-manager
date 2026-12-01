package web

import (
	"context"
	"net/url"
	"strings"
	"testing"

	"github.com/specnet-io/specnet-account-manager/internal/store"
)

// Admin-owned groups belong to group_admin_group (idm-admins); deletion approval sends deletes to its members first.
func TestGroupOwnershipOptions(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.dir.addUser("ida", "ida@example.test", "ida-password-123", "idm-admins")
	h.dir.addUser("idb", "idb@example.test", "idb-password-123", "idm-admins")
	alice, bob, mod, ida, idb := h.browser(), h.browser(), h.browser(), h.browser(), h.browser()
	alice.login("alice", "alice@example.test")
	bob.login("bob", "bob@example.test")
	mod.login("mod", "mod@example.test")
	ida.login("ida", "ida@example.test")
	idb.login("idb", "idb@example.test")
	approveLatest := func() {
		t.Helper()
		reqs, _ := h.st.ListGroupRequests(ctx, store.StatusPending, "", 10)
		if len(reqs) == 0 {
			t.Fatal("no pending group request")
		}
		mod.get("/mod/group-requests")
		st, body := mod.post("/mod/group-requests/"+reqs[0].ID, url.Values{"decision": {"approve"}})
		must(t, st, body, 200, "created, owned by")
	}

	// the group admin group itself is reserved
	alice.get("/groups/new")
	st, body := alice.post("/groups/new", url.Values{"name": {"idm-admins"}, "description": {"x"}, "justification": {"x"}})
	must(t, st, body, 422, "reserved")

	// requested as admin-owned + deletion approval: idm-admins owns it, the requester is only its first member
	st, body = alice.post("/groups/new", url.Values{"name": {"ops-core"}, "description": {"ops"}, "justification": {"x"}, "admin_owned": {"on"}, "delete_approval": {"on"}})
	must(t, st, body, 200, "sent to the moderators")
	st, body = mod.get("/mod/group-requests")
	must(t, st, body, 200, "admin-owned", "deletion needs approval")
	reqs, _ := h.st.ListGroupRequests(ctx, store.StatusPending, "", 10)
	st, body = mod.post("/mod/group-requests/"+reqs[0].ID, url.Values{"decision": {"approve"}})
	must(t, st, body, 200, "Group ops-core created, owned by idm-admins")
	if mg, _ := h.st.GetManagedGroup(ctx, "ops-core"); !mg.AdminOwned || !mg.DeleteApproval || len(mg.Owners) != 0 {
		t.Fatalf("flags not applied: %+v", mg)
	}
	if !h.dir.isMember("ops-core", "alice") {
		t.Fatal("requester not the first member")
	}
	h.notifier.Flush(ctx)
	if m := h.mail.find("group_request_approved", "alice@example.test"); m == nil || !strings.Contains(m.Text, "belongs to the idm-admins group") {
		t.Fatal("approval email does not mention admin ownership")
	}

	// legend and colours: the unmanaged "staff" is native (red); ops-core is admin-owned and protected
	st, body = alice.get("/groups")
	must(t, st, body, 200, `class="g-native">staff`, `class="g-admin g-protected"><a href="/groups/ops-core">`, "admin-owned: managed only by idm-admins")

	// only idm-admins manage it: not the member who asked for it, not a moderator
	st1, _ := alice.post("/groups/ops-core/members", url.Values{"action": {"add"}, "username": {"bob"}})
	st2, _ := mod.post("/groups/ops-core/members", url.Values{"action": {"add"}, "username": {"bob"}})
	st3, _ := mod.post("/groups/ops-core/delete", url.Values{"confirm": {"ops-core"}})
	if st1 != 403 || st2 != 403 || st3 != 403 {
		t.Fatalf("admin-owned group changed by a non-admin: %d %d %d", st1, st2, st3)
	}
	st, body = ida.get("/groups/ops-core")
	must(t, st, body, 200, "Members (1)", "idm-admins controls", "Request deletion")
	st, body = ida.post("/groups/ops-core/members", url.Values{"action": {"add"}, "username": {"bob"}})
	must(t, st, body, 200, "bob added")
	st, body = ida.post("/groups/ops-core/owners", url.Values{"action": {"add"}, "username": {"bob"}})
	must(t, st, body, 200, "Turn off admin-owned")

	// join requests go to idm-admins
	carol := h.browser()
	carol.login("carol", "carol@example.test")
	carol.get("/groups/ops-core")
	carol.post("/groups/ops-core/join", nil)
	h.notifier.Flush(ctx)
	if m := h.mail.find("join_request", "ida@example.test"); m == nil || !strings.Contains(m.Text, "the idm-admins group owns") {
		t.Fatal("idm-admins not told about the join request")
	}

	// a user-owned group: the owner turns on deletion approval but cannot turn it off
	alice.get("/groups/new")
	alice.post("/groups/new", url.Values{"name": {"team-blue"}, "description": {"blue"}, "justification": {"x"}})
	approveLatest()
	alice.get("/groups/team-blue")
	st, body = alice.post("/groups/team-blue/settings", url.Values{"delete_approval": {"on"}})
	must(t, st, body, 200, "Settings saved")
	st, body = alice.post("/groups/team-blue/settings", nil)
	must(t, st, body, 200, "Only members of idm-admins can turn off deletion approval")
	if ok, _ := h.st.IsOwner(ctx, "team-blue", "alice"); !ok {
		t.Fatal("deletion approval changed ownership")
	}

	// a moderator's delete becomes a request, and releasing the group can't side-step it
	mod.get("/groups/team-blue")
	st, body = mod.post("/groups/team-blue/delete", url.Values{"confirm": {"team-blue"}, "reason": {"no longer used"}})
	must(t, st, body, 200, "needs approval: the request was sent to idm-admins")
	if _, err := h.dir.GetGroup(ctx, "team-blue"); err != nil {
		t.Fatal("deleted without approval")
	}
	st, body = mod.post("/groups/team-blue/release", nil)
	must(t, st, body, 200, "only members of idm-admins can stop managing it")
	h.notifier.Flush(ctx)
	if m := h.mail.find("group_delete_request", "ida@example.test"); m == nil || !strings.Contains(m.Text, "no longer used") {
		t.Fatal("idm-admins not asked to approve")
	}
	st, body = ida.get("/groups")
	must(t, st, body, 200, "Deletions waiting for approval", "team-blue", "no longer used")
	drs, _ := h.st.ListDeleteRequests(ctx, "team-blue", store.StatusPending, 1)
	if st, _ = mod.post("/groups/team-blue/delete-requests/"+drs[0].ID, url.Values{"decision": {"approve"}}); st != 403 {
		t.Fatalf("moderator approved a protected deletion: %d", st)
	}
	st, body = ida.get("/groups/team-blue")
	must(t, st, body, 200, "Deletion requested", "Approve and delete")
	st, body = ida.post("/groups/team-blue/delete-requests/"+drs[0].ID, url.Values{"decision": {"approve"}})
	must(t, st, body, 200, "Group team-blue deleted")
	if _, err := h.dir.GetGroup(ctx, "team-blue"); err == nil {
		t.Fatal("approved deletion did not delete")
	}
	h.notifier.Flush(ctx)
	if m := h.mail.find("group_delete_decided", "mod@example.test"); m == nil || !strings.Contains(m.Text, "approved") {
		t.Fatal("requester not told")
	}

	// an idm-admin cannot approve their own request; another one denies it
	ida.get("/groups/ops-core")
	st, body = ida.post("/groups/ops-core/delete", url.Values{"confirm": {"ops-core"}})
	must(t, st, body, 200, "needs approval")
	drs, _ = h.st.ListDeleteRequests(ctx, "ops-core", store.StatusPending, 1)
	st, body = ida.post("/groups/ops-core/delete-requests/"+drs[0].ID, url.Values{"decision": {"approve"}})
	must(t, st, body, 200, "Another member of idm-admins must decide your own request")
	idb.get("/groups/ops-core")
	st, body = idb.post("/groups/ops-core/delete-requests/"+drs[0].ID, url.Values{"decision": {"deny"}, "note": {"still needed"}})
	must(t, st, body, 200, "Request denied")
	if _, err := h.dir.GetGroup(ctx, "ops-core"); err != nil {
		t.Fatal("denied deletion deleted the group")
	}

	// giving a user-owned group to idm-admins drops its owners; idm-admins hand it back with a new owner
	alice.get("/groups/new")
	alice.post("/groups/new", url.Values{"name": {"team-green"}, "description": {"green"}, "justification": {"x"}})
	approveLatest()
	alice.get("/groups/team-green")
	st, body = alice.post("/groups/team-green/settings", url.Values{"admin_owned": {"on"}})
	must(t, st, body, 200, "team-green now belongs to idm-admins")
	if ok, _ := h.st.IsOwner(ctx, "team-green", "alice"); ok {
		t.Fatal("old owner kept after giving the group away")
	}
	if st, _ = alice.post("/groups/team-green/description", url.Values{"description": {"mine"}}); st != 403 {
		t.Fatalf("former owner still manages an admin-owned group: %d", st)
	}
	h.notifier.Flush(ctx)
	if h.mail.find("ownership_changed", "alice@example.test") == nil {
		t.Fatal("former owner not told")
	}
	ida.get("/groups/team-green")
	st, body = ida.post("/groups/team-green/settings", url.Values{"owner": {"bob"}})
	must(t, st, body, 200, "user-owned again, owned by bob")
	st, body = bob.get("/groups/team-green")
	must(t, st, body, 200, "Members (")

	// a moderator adopts a group as admin-owned; the owner field is ignored
	mod.get("/mod/groups?q=staff")
	st, body = mod.post("/mod/groups/adopt", url.Values{"name": {"staff"}, "owner": {"carol"}, "admin_owned": {"on"}})
	must(t, st, body, 200, "staff is now managed here")
	if mg, _ := h.st.GetManagedGroup(ctx, "staff"); !mg.AdminOwned || len(mg.Owners) != 0 {
		t.Fatalf("adopt flags: %+v", mg)
	}
	st, body = mod.get("/mod/groups")
	must(t, st, body, 200, `class="g-admin" href="/groups/staff"`)
}

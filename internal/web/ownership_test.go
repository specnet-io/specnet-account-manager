package web

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/specnet-io/specnet-account-manager/internal/store"
)

// Infra-groups belong to admin_group (sam-admins): moderators manage their members but not their ownership; owners
// delete their own groups; owners ask for conversion to infra and moderators or admins decide.
func TestInfraGroups(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	alice, bob, carol, mod, root := h.browser(), h.browser(), h.browser(), h.browser(), h.browser()
	alice.login("alice", "alice@example.test")
	bob.login("bob", "bob@example.test")
	carol.login("carol", "carol@example.test")
	mod.login("mod", "mod@example.test")
	root.login("root", "root@example.test") // sam-admins, not a moderator
	approveLatest := func(want string) {
		t.Helper()
		reqs, _ := h.st.ListGroupRequests(ctx, store.StatusPending, "", 10)
		if len(reqs) == 0 {
			t.Fatal("no pending group request")
		}
		mod.get("/mod/requests")
		st, body := mod.post("/mod/group-requests/"+reqs[0].ID, url.Values{"decision": {"approve"}})
		must(t, st, body, 200, want)
	}
	pendingInfra := func(group string) *store.InfraRequest {
		t.Helper()
		l, _ := h.st.ListInfraRequests(ctx, group, "", store.StatusPending, 1)
		if len(l) == 0 {
			t.Fatalf("no pending infra request for %s", group)
		}
		return l[0]
	}

	// the group library group is reserved like the role groups
	alice.get("/groups/new")
	st, body := alice.post("/groups/new", url.Values{"name": {"sam-published-groups"}, "description": {"x"}, "justification": {"x"}})
	must(t, st, body, 422, "reserved")

	// requested as an infra-group: sam-admins owns it, the requester is only its first member
	st, body = alice.get("/groups/new")
	must(t, st, body, 200, "> Make infrastructure-group</label>", `title="The group belongs to the organisation`)
	st, body = alice.post("/groups/new", url.Values{"name": {"ops-core"}, "description": {"ops"}, "justification": {"x"}, "infra": {"on"}})
	must(t, st, body, 200, "sent to the moderators")
	st, body = mod.get("/mod/requests")
	must(t, st, body, 200, ">new group<", ">infrastructure-group<", "ops-core")
	approveLatest("Group ops-core created, owned by sam-admins")
	if mg, _ := h.st.GetManagedGroup(ctx, "ops-core"); !mg.Infra || len(mg.Owners) != 0 {
		t.Fatalf("not an infra-group: %+v", mg)
	}
	if !h.dir.isMember("ops-core", "alice") {
		t.Fatal("requester not the first member")
	}
	h.notifier.Flush(ctx)
	if m := h.mail.find("group_request_approved", "alice@example.test"); m == nil || !strings.Contains(m.Text, "infrastructure-group") {
		t.Fatal("approval email does not mention the infra-group")
	}

	// members: moderators and admins, not the member who asked for it; ownership and deletion: admins only
	if st, _ = alice.post("/groups/ops-core/members", url.Values{"action": {"add"}, "username": {"bob"}}); st != 403 {
		t.Fatalf("member changed an infra-group: %d", st)
	}
	st, body = mod.get("/groups/ops-core")
	must(t, st, body, 200, "Members (1)", "infrastructure-group")
	if strings.Contains(body, "Convert to managed-group") || strings.Contains(body, "Delete group") {
		t.Fatal("moderator offered ownership controls on an infra-group")
	}
	st, body = mod.post("/groups/ops-core/members", url.Values{"action": {"add"}, "username": {"bob"}})
	must(t, st, body, 200, "bob added")
	st1, _ := mod.post("/groups/ops-core/owners", url.Values{"action": {"add"}, "username": {"bob"}})
	st2, _ := mod.post("/groups/ops-core/hand-back", url.Values{"owner": {"bob"}})
	st3, _ := mod.post("/groups/ops-core/delete", url.Values{"confirm": {"ops-core"}})
	st4, _ := mod.post("/groups/ops-core/release", nil)
	if st1 != 403 || st2 != 403 || st3 != 403 || st4 != 403 {
		t.Fatalf("moderator changed an infra-group's ownership: %d %d %d %d", st1, st2, st3, st4)
	}
	st, body = root.get("/groups/ops-core")
	must(t, st, body, 200, "owned by you", "Members (2)", "Convert to managed-group", "Delete group")

	// join requests for infra-groups go to moderators and admins, and show in pending-requests
	carol.get("/groups/ops-core")
	st, body = carol.post("/groups/ops-core/join", nil)
	must(t, st, body, 200, "Request sent to the moderators")
	h.notifier.Flush(ctx)
	if m := h.mail.find("join_request", "root@example.test"); m == nil || !strings.Contains(m.Text, "infrastructure-group owned by sam-admins") {
		t.Fatal("sam-admins not told about the join request")
	}
	if h.mail.find("join_request", "mod@example.test") == nil {
		t.Fatal("moderators not told about the join request")
	}
	st, body = root.get("/mod/requests")
	must(t, st, body, 200, "carol wants to join", "pending-requests")
	if strings.Contains(body, `href="/mod/users"`) {
		t.Fatal("admin (not a moderator) offered the moderator sub-tabs")
	}
	jr, _ := h.st.ListJoinRequests(ctx, "ops-core", "carol", store.StatusPending)
	st, body = mod.post("/groups/ops-core/join-requests/"+jr[0].ID, url.Values{"decision": {"approve"}, "back": {"/mod/requests"}})
	must(t, st, body, 200, "Request approved", "Pending requests")
	if !h.dir.isMember("ops-core", "carol") {
		t.Fatal("carol not added")
	}

	// a managed-group: only its owner deletes it
	alice.get("/groups/new")
	alice.post("/groups/new", url.Values{"name": {"team-blue"}, "description": {"blue"}, "justification": {"x"}})
	approveLatest("owned by alice")
	if st, _ = mod.post("/groups/team-blue/delete", url.Values{"confirm": {"team-blue"}}); st != 403 {
		t.Fatalf("moderator deleted someone else's group: %d", st)
	}
	st, body = alice.get("/groups/team-blue")
	must(t, st, body, 200, "managed-group", "owned by you", "Request infrastructure-group", "Delete group")
	if strings.Contains(body, "approval") {
		t.Fatal("deletion approval still offered")
	}

	// the owner asks for infra; non-owners can't, and one request at a time
	if st, _ = bob.post("/groups/team-blue/infra-request", nil); st != 403 {
		t.Fatalf("non-owner asked for infra: %d", st)
	}
	st, body = alice.post("/groups/team-blue/infra-request", url.Values{"reason": {"the whole org uses it"}})
	must(t, st, body, 200, "Request sent")
	st, body = alice.post("/groups/team-blue/infra-request", nil)
	must(t, st, body, 200, "already waiting")
	h.notifier.Flush(ctx)
	if m := h.mail.find("infra_request", "root@example.test"); m == nil || !strings.Contains(m.Text, "the whole org uses it") {
		t.Fatal("sam-admins not asked")
	}
	if ok, _ := h.st.IsOwner(ctx, "team-blue", "alice"); !ok {
		t.Fatal("the request alone changed ownership")
	}
	// admins decide it (moderators may too)
	st, body = root.get("/mod/requests")
	must(t, st, body, 200, ">make infrastructure-group<", "team-blue", "the whole org uses it")
	st, body = root.post("/mod/infra-requests/"+pendingInfra("team-blue").ID, url.Values{"decision": {"approve"}})
	must(t, st, body, 200, "team-blue is now an infrastructure-group, owned by sam-admins")
	if mg, _ := h.st.GetManagedGroup(ctx, "team-blue"); !mg.Infra || len(mg.Owners) != 0 {
		t.Fatalf("not converted: %+v", mg)
	}
	if st, _ = alice.post("/groups/team-blue/description", url.Values{"description": {"mine"}}); st != 403 {
		t.Fatalf("former owner still manages it: %d", st)
	}
	h.notifier.Flush(ctx)
	if m := h.mail.find("infra_decided", "alice@example.test"); m == nil || !strings.Contains(m.Text, "approved") {
		t.Fatal("requester not told")
	}

	// sam-admins hand it back to a user, who can then delete it
	st, body = root.post("/groups/team-blue/hand-back", nil)
	must(t, st, body, 200, "Name the user who will own it")
	st, body = root.post("/groups/team-blue/hand-back", url.Values{"owner": {"bob"}})
	must(t, st, body, 200, "managed-group again, owned by bob")
	bob.get("/groups/team-blue")
	st, body = bob.post("/groups/team-blue/delete", url.Values{"confirm": {"team-blue"}})
	must(t, st, body, 200, "Group team-blue deleted")
	if _, err := h.dir.GetGroup(ctx, "team-blue"); err == nil {
		t.Fatal("owner's delete did not delete")
	}

	// a request from someone who no longer owns the group can't be approved; deny and cancel work
	alice.get("/groups/new")
	alice.post("/groups/new", url.Values{"name": {"team-green"}, "description": {"green"}, "justification": {"x"}})
	approveLatest("owned by alice")
	alice.get("/groups/team-green")
	alice.post("/groups/team-green/infra-request", nil)
	mod.get("/groups/team-green")
	mod.post("/groups/team-green/owners", url.Values{"action": {"transfer"}, "username": {"carol"}})
	ir := pendingInfra("team-green")
	st, body = mod.post("/mod/infra-requests/"+ir.ID, url.Values{"decision": {"approve"}})
	must(t, st, body, 200, "alice no longer owns team-green")
	st, body = mod.post("/mod/infra-requests/"+ir.ID, url.Values{"decision": {"deny"}, "note": {"ask carol"}})
	must(t, st, body, 200, "Request denied")
	if mg, _ := h.st.GetManagedGroup(ctx, "team-green"); mg.Infra {
		t.Fatal("denied request converted the group")
	}
	carol.get("/groups/team-green")
	carol.post("/groups/team-green/infra-request", nil)
	ir = pendingInfra("team-green")
	if st, _ = alice.post("/groups/team-green/infra-requests/"+ir.ID+"/cancel", nil); st != 403 {
		t.Fatalf("someone else cancelled the request: %d", st)
	}
	st, body = carol.post("/groups/team-green/infra-requests/"+ir.ID+"/cancel", nil)
	must(t, st, body, 200, "Request cancelled")

	// moderators adopt a group as an infra-group; the owner field is ignored
	mod.get("/mod/groups?q=staff")
	st, body = mod.post("/mod/groups/adopt", url.Values{"name": {"staff"}, "owner": {"carol"}, "infra": {"on"}})
	must(t, st, body, 200, "staff is now managed here")
	if mg, _ := h.st.GetManagedGroup(ctx, "staff"); !mg.Infra || len(mg.Owners) != 0 {
		t.Fatalf("adopt: %+v", mg)
	}
	st, body = mod.get("/mod/groups")
	must(t, st, body, 200, `class="g-infra" href="/groups/staff"`)

	// sam-admins stop managing an infra-group
	st, body = root.post("/groups/ops-core/release", nil)
	must(t, st, body, 200, "no longer managed here")
}

// The my-access tab: memberships coloured and filterable by kind, owned groups, and the group library (published
// groups listed, the rest found by search).
func TestAccessPage(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	mk := func(name, owner, firstMember string, infra bool) {
		t.Helper()
		if err := h.dir.CreateGroup(ctx, name, name+" group", firstMember); err != nil {
			t.Fatal(err)
		}
		if err := h.st.AddManagedGroup(ctx, name, "test", owner); err != nil {
			t.Fatal(err)
		}
		if infra {
			if err := h.st.SetInfra(ctx, name, true, ""); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("team-red", "alice", "alice", false)
	mk("infra-net", "", "alice", true)
	mk("public-lib", "bob", "bob", false)
	mk("hidden-lib", "bob", "bob", false)
	h.dir.nest("sam-published-groups", "public-lib")
	h.dir.nest("sam-published-groups", "infra-net")

	alice := h.browser()
	alice.login("alice", "alice@example.test")
	st, body := alice.get("/access")
	must(t, st, body, 200, "Access management", "Current memberships",
		`<li class="g-native" title="native-group: not managed here">staff</li>`,
		`<li class="g-managed g-owned" title="managed-group, owned by you"><a href="/groups/team-red">`,
		`<li class="g-infra" title="infrastructure-group"><a href="/groups/infra-net">`,
		`id="show-native"`, `id="show-infra"`, `id="show-managed"`, `id="show-owned"`,
		">native-group</li>", ">infrastructure-group</li>", ">managed-group</li>", ">owned</li>",
		"Owned groups", `<a class="g-owned" href="/groups/team-red">`, "Group library", "Published groups")
	owned := between(body, "Owned groups", "Group library")
	if strings.Contains(owned, "infra-net") {
		t.Fatal("a plain member sees an infra-group as owned")
	}
	lib := between(body, "Group library", "</section>")
	if !strings.Contains(lib, "public-lib") || !strings.Contains(lib, "infra-net") || strings.Contains(lib, "hidden-lib") {
		t.Fatalf("library should list published groups only:\n%s", lib)
	}
	// unpublished groups are found by search
	st, body = alice.get("/access?q=lib")
	lib = between(body, "Group library", "</section>")
	must(t, st, lib, 200, "hidden-lib", "public-lib", "Every managed group whose name matches")
	// a join request shows in your requests
	alice.get("/groups/public-lib")
	alice.post("/groups/public-lib/join", nil)
	_, body = alice.get("/access")
	must(t, 200, body, 200, "Your requests", "Join <a href=\"/groups/public-lib\">")

	// sam-admins own every infra-group: it is yellow for them and in their owned groups
	root := h.browser()
	root.login("root", "root@example.test")
	_, body = root.get("/access")
	owned = between(body, "Owned groups", "Group library")
	if !strings.Contains(owned, `href="/groups/infra-net"`) {
		t.Fatalf("admin does not own the infra-group:\n%s", owned)
	}

	// the owner sees open join requests in owned-group management
	bob := h.browser()
	bob.login("bob", "bob@example.test")
	_, body = bob.get("/access")
	must(t, 200, between(body, "Owned groups", "Group library"), 200, "public-lib", "1 waiting")

	// the library group itself can't be managed here
	mod := h.browser()
	mod.login("mod", "mod@example.test")
	mod.get("/mod/groups?q=sam")
	st, body = mod.post("/mod/groups/adopt", url.Values{"name": {"sam-published-groups"}})
	must(t, st, body, 200, "cannot be managed here")
}

// between returns the part of s from the first from to the next to after it ("" if from is missing).
func between(s, from, to string) string {
	i := strings.Index(s, from)
	if i < 0 {
		return ""
	}
	s = s[i:]
	if j := strings.Index(s, to); j >= 0 {
		return s[:j]
	}
	return s
}

// Owners transfer a managed-group to another user without moderators or admins; nothing changes until the new
// owner accepts. Not offered on infra-groups.
func TestOwnershipOffers(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	alice, bob, carol, mod := h.browser(), h.browser(), h.browser(), h.browser()
	alice.login("alice", "alice@example.test")
	bob.login("bob", "bob@example.test")
	carol.login("carol", "carol@example.test")
	mod.login("mod", "mod@example.test")
	if err := h.dir.CreateGroup(ctx, "team-x", "x", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := h.st.AddManagedGroup(ctx, "team-x", "test", "alice"); err != nil {
		t.Fatal(err)
	}
	h.st.AddOwner(ctx, "team-x", "carol")
	offer := func(to string) *store.OwnershipOffer {
		t.Helper()
		l, _ := h.st.ListOwnershipOffers(ctx, "team-x", to, store.StatusPending, 1)
		if len(l) == 0 {
			t.Fatalf("no pending offer to %s", to)
		}
		return l[0]
	}
	owners := func() []string { o, _ := h.st.Owners(ctx, "team-x"); return o }

	st, body := alice.get("/groups/team-x")
	must(t, st, body, 200, ">Transfer ownership</button>", `title="They must accept before anything changes.`)
	if st, _ = bob.post("/groups/team-x/ownership-offer", url.Values{"username": {"bob"}}); st != 403 {
		t.Fatalf("non-owner offered the group: %d", st)
	}
	st, body = alice.post("/groups/team-x/ownership-offer", url.Values{"username": {"carol"}})
	must(t, st, body, 200, "carol already owns this group")
	st, body = alice.post("/groups/team-x/ownership-offer", url.Values{"username": {"nobody"}})
	must(t, st, body, 200, "No account named nobody")

	// offer: nothing changes yet, bob is asked
	st, body = alice.post("/groups/team-x/ownership-offer", url.Values{"username": {"bob"}})
	must(t, st, body, 200, "Offer sent to bob. You stay an owner until they accept.", "Cancel offer")
	if o := owners(); !has(o, "alice") || has(o, "bob") {
		t.Fatalf("offer alone changed owners: %v", o)
	}
	st, body = alice.post("/groups/team-x/ownership-offer", url.Values{"username": {"root"}})
	must(t, st, body, 200, "You already offered this group to bob")
	h.notifier.Flush(ctx)
	if h.mail.find("ownership_offer", "bob@example.test") == nil {
		t.Fatal("bob not told about the offer")
	}
	st, body = bob.get("/access")
	must(t, st, body, 200, "Ownership offers", "alice wants to transfer ownership of", "team-x", "Accept ownership")
	o := offer("bob")
	if st, _ = carol.post("/groups/team-x/ownership-offers/"+o.ID, url.Values{"decision": {"accept"}}); st != 403 {
		t.Fatalf("someone else accepted the offer: %d", st)
	}
	if st, _ = carol.post("/groups/team-x/ownership-offers/"+o.ID, url.Values{"decision": {"cancel"}}); st != 403 {
		t.Fatalf("someone else cancelled the offer: %d", st)
	}

	// accept: bob replaces alice; carol stays
	st, body = bob.post("/groups/team-x/ownership-offers/"+o.ID, url.Values{"decision": {"accept"}, "back": {"/access"}})
	must(t, st, body, 200, "You now own team-x", "Members (")
	if ow := owners(); !has(ow, "bob") || !has(ow, "carol") || has(ow, "alice") || len(ow) != 2 {
		t.Fatalf("after accept: %v", ow)
	}
	h.notifier.Flush(ctx)
	if m := h.mail.find("ownership_offer_decided", "alice@example.test"); m == nil || !strings.Contains(m.Text, "accepted") {
		t.Fatal("alice not told it was accepted")
	}
	if h.mail.find("ownership_changed", "carol@example.test") == nil {
		t.Fatal("co-owner not told")
	}

	// decline keeps everything; cancel withdraws
	bob.post("/groups/team-x/ownership-offer", url.Values{"username": {"alice"}})
	st, body = alice.post("/groups/team-x/ownership-offers/"+offer("alice").ID, url.Values{"decision": {"decline"}, "back": {"/access"}})
	must(t, st, body, 200, "Offer declined", "Access management")
	if ow := owners(); !has(ow, "bob") || has(ow, "alice") {
		t.Fatalf("decline changed owners: %v", ow)
	}
	bob.post("/groups/team-x/ownership-offer", url.Values{"username": {"root"}})
	st, body = bob.post("/groups/team-x/ownership-offers/"+offer("root").ID, url.Values{"decision": {"cancel"}})
	must(t, st, body, 200, "Offer cancelled")

	// an offer from someone who has since lost ownership can't be accepted
	carol.post("/groups/team-x/ownership-offer", url.Values{"username": {"alice"}})
	stale := offer("alice")
	mod.get("/groups/team-x")
	mod.post("/groups/team-x/owners", url.Values{"action": {"remove"}, "username": {"carol"}})
	st, body = alice.post("/groups/team-x/ownership-offers/"+stale.ID, url.Values{"decision": {"accept"}})
	must(t, st, body, 200, "no longer valid: carol no longer owns team-x")
	if has(owners(), "alice") {
		t.Fatal("stale offer made alice an owner")
	}

	// infra-groups: open offers are voided and no new ones can be made
	bob.post("/groups/team-x/ownership-offer", url.Values{"username": {"alice"}})
	pending := offer("alice")
	if err := h.st.SetInfra(ctx, "team-x", true, ""); err != nil {
		t.Fatal(err)
	}
	st, body = alice.post("/groups/team-x/ownership-offers/"+pending.ID, url.Values{"decision": {"accept"}})
	must(t, st, body, 200, "That offer is no longer open")
	if st, _ = bob.post("/groups/team-x/ownership-offer", url.Values{"username": {"alice"}}); st != 403 {
		t.Fatalf("offer on an infra-group: %d", st)
	}
	root := h.browser()
	root.login("root", "root@example.test")
	if _, body = root.get("/groups/team-x"); strings.Contains(body, ">Transfer ownership</button>") {
		t.Fatal("transfer offered on an infra-group")
	}
}

// Moderators publish managed- and infra-groups in the group library from the published-groups tab: publishing
// nests the group in published_group. Native-groups can't be published, and a released group is unpublished.
func TestPublishedGroups(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	for _, n := range []string{"team-blue", "infra-dns", "plain-native"} {
		if err := h.dir.CreateGroup(ctx, n, n, "alice"); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.st.AddManagedGroup(ctx, "team-blue", "test", "alice"); err != nil {
		t.Fatal(err)
	}
	if err := h.st.AddManagedGroup(ctx, "infra-dns", "test", ""); err != nil {
		t.Fatal(err)
	}
	if err := h.st.SetInfra(ctx, "infra-dns", true, ""); err != nil {
		t.Fatal(err)
	}

	// only moderators get the tab
	alice := h.browser()
	alice.login("alice", "alice@example.test")
	if st, _ := alice.get("/mod/published"); st != http.StatusForbidden {
		t.Fatalf("a user reached the published-groups tab: %d", st)
	}

	mod := h.browser()
	mod.login("mod", "mod@example.test")
	// the library group doesn't exist yet
	st, body := mod.get("/mod/published")
	must(t, st, body, 200, "published-groups", "Published groups", "native-groups cannot", "does not exist in the directory")
	st, body = mod.post("/mod/published", url.Values{"name": {"team-blue"}, "publish": {"1"}})
	must(t, st, body, 200, "does not exist in the directory")

	h.dir.nest("sam-published-groups", "plain-native") // nested by hand in the directory
	st, body = mod.get("/mod/published")
	must(t, st, body, 200, "0 published.", "Native-groups in the library", `<td class="g-native">plain-native</td>`)

	// publish a managed-group and an infra-group: they become members of the library group
	for _, n := range []string{"team-blue", "infra-dns"} {
		st, body = mod.post("/mod/published", url.Values{"name": {n}, "publish": {"1"}})
		must(t, st, body, 200, n+" is published")
	}
	lib, _ := h.dir.GetGroup(ctx, "sam-published-groups")
	if !has(lib.Subgroups, "team-blue") || !has(lib.Subgroups, "infra-dns") {
		t.Fatalf("library subgroups: %v", lib.Subgroups)
	}
	_, body = mod.get("/mod/published")
	must(t, 200, body, 200, "2 published.")
	_, body = alice.get("/access")
	must(t, 200, between(body, "Group library", "</section>"), 200, "team-blue", "infra-dns")

	// native-groups and SAM's own groups can't be published
	st, body = mod.post("/mod/published", url.Values{"name": {"staff"}, "publish": {"1"}})
	must(t, st, body, 200, "staff is a native-group")
	st, body = mod.post("/mod/published", url.Values{"name": {"sam-moderators"}, "publish": {"1"}})
	must(t, st, body, 200, "cannot be published")

	// a stray native-group can be removed
	st, body = mod.post("/mod/published", url.Values{"name": {"plain-native"}, "publish": {"0"}})
	must(t, st, body, 200, "plain-native is no longer published")

	// unpublish
	st, body = mod.post("/mod/published", url.Values{"name": {"infra-dns"}, "publish": {"0"}})
	must(t, st, body, 200, "infra-dns is no longer published")
	lib, _ = h.dir.GetGroup(ctx, "sam-published-groups")
	if has(lib.Subgroups, "infra-dns") || has(lib.Subgroups, "plain-native") {
		t.Fatalf("library subgroups after unpublishing: %v", lib.Subgroups)
	}

	// releasing a published group unpublishes it: native-groups are never published
	mod.get("/groups/team-blue")
	st, body = mod.post("/groups/team-blue/release", nil)
	must(t, st, body, 200, "no longer managed here")
	lib, _ = h.dir.GetGroup(ctx, "sam-published-groups")
	if has(lib.Subgroups, "team-blue") {
		t.Fatalf("released group still published: %v", lib.Subgroups)
	}
}

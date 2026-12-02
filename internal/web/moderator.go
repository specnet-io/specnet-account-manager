package web

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/specnet-io/specnet-account-manager/internal/directory"
	"github.com/specnet-io/specnet-account-manager/internal/notify"
	"github.com/specnet-io/specnet-account-manager/internal/store"
)

func (s *Server) modHome(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/mod/requests", http.StatusSeeOther)
}

// pendingItem is one row of access-management's pending requests, whatever its kind.
type pendingItem struct {
	Kind   string // account, group, infra or join
	ID     string
	Title  string // username or group name
	Who    string // requester
	Detail string
	Text   string // justification, reason or note
	Infra  bool   // a group request asking for an infra-group
	At     time.Time
	Action string // where the decision form posts
}

// recentItem is a decided request.
type recentItem struct {
	Kind, Title, Who, Status, DecidedBy string
	At                                  time.Time
}

// modRequests is access-management's pending requests: new accounts first (moderators), then group requests
// (moderators), infra requests (moderators and admins) and join requests nobody else decides (infra-groups;
// ownerless managed-groups for moderators). See DETAILS.md §Group ownership.
func (s *Server) modRequests(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	se := sessionFrom(r)
	isMod, isAdmin := se.HasRole(RoleModerator), se.HasRole(RoleAdmin)
	var accounts, others []pendingItem
	var recent []recentItem
	if isMod {
		pending, err := s.store.ListAccountRequests(ctx, store.StatusPending, 200)
		if err != nil {
			s.fail(w, r, http.StatusInternalServerError, "Requests could not be loaded.")
			return
		}
		for _, a := range pending {
			accounts = append(accounts, pendingItem{Kind: "account", ID: a.ID, Title: a.Username, Detail: strings.TrimSpace(a.GivenName+" "+a.Surname) + " · " + a.Email,
				Text: a.Justification, At: a.CreatedAt, Action: "/mod/accounts/" + a.ID})
		}
		greqs, _ := s.store.ListGroupRequests(ctx, store.StatusPending, "", 200)
		for _, g := range greqs {
			others = append(others, pendingItem{Kind: "group", ID: g.ID, Title: g.Name, Who: g.Requester, Detail: g.Description, Text: g.Justification,
				Infra: g.Infra, At: g.CreatedAt, Action: "/mod/group-requests/" + g.ID})
		}
		done, _ := s.store.ListAccountRequests(ctx, "", 30)
		for _, a := range done {
			if a.Status != store.StatusPending && a.Status != store.StatusUnverified {
				recent = append(recent, recentItem{Kind: "account", Title: a.Username, Who: a.Email, Status: a.Status, DecidedBy: a.DecidedBy, At: a.UpdatedAt})
			}
		}
		gdone, _ := s.store.ListGroupRequests(ctx, "", "", 30)
		for _, g := range gdone {
			if g.Status != store.StatusPending {
				recent = append(recent, recentItem{Kind: "group", Title: g.Name, Who: g.Requester, Status: g.Status, DecidedBy: g.DecidedBy, At: g.UpdatedAt})
			}
		}
	}
	ireqs, _ := s.store.ListInfraRequests(ctx, "", "", store.StatusPending, 200)
	for _, i := range ireqs {
		others = append(others, pendingItem{Kind: "infra", ID: i.ID, Title: i.GroupName, Who: i.Requester, Text: i.Reason, At: i.CreatedAt, Action: "/mod/infra-requests/" + i.ID})
	}
	idone, _ := s.store.ListInfraRequests(ctx, "", "", "", 30)
	for _, i := range idone {
		if i.Status != store.StatusPending {
			recent = append(recent, recentItem{Kind: "infra", Title: i.GroupName, Who: i.Requester, Status: i.Status, DecidedBy: i.DecidedBy, At: i.UpdatedAt})
		}
	}
	if managed, err := s.store.ListManagedGroups(ctx); err == nil {
		byName := map[string]*store.ManagedGroup{}
		for _, g := range managed {
			byName[g.Name] = g
		}
		joins, _ := s.store.ListJoinRequests(ctx, "", "", store.StatusPending)
		for _, j := range joins {
			g := byName[j.GroupName]
			if g == nil || s.reserved(g.Name) || !((g.Infra && (isMod || isAdmin)) || (!g.Infra && len(g.Owners) == 0 && isMod)) {
				continue
			}
			others = append(others, pendingItem{Kind: "join", ID: j.ID, Title: j.GroupName, Who: j.Username, Text: j.Note, Infra: g.Infra,
				At: j.CreatedAt, Action: s.groupPath(j.GroupName) + "/join-requests/" + j.ID})
		}
	}
	sort.SliceStable(others, func(i, j int) bool { return others[i].At.After(others[j].At) })
	sort.SliceStable(recent, func(i, j int) bool { return recent[i].At.After(recent[j].At) })
	if len(recent) > 30 {
		recent = recent[:30]
	}
	p := s.page(w, r, "Pending requests", "mod")
	p.Data["ModTab"] = "requests"
	p.Data["Accounts"] = accounts
	p.Data["Others"] = others
	p.Data["Recent"] = recent
	p.Data["AdminGroup"] = s.settings.Get("admin_group")
	s.render(w, r, http.StatusOK, "mod_requests", p)
}

func (s *Server) decideAccount(w http.ResponseWriter, r *http.Request) {
	const back = "/mod/requests"
	ctx := r.Context()
	se := sessionFrom(r)
	req, err := s.store.GetAccountRequest(ctx, r.PathValue("id"))
	if err != nil || req.Status != store.StatusPending {
		s.back(w, r, back, "That request is no longer pending.", true)
		return
	}
	note := cleanText(r.PostFormValue("note"), 1000)
	dir, err := s.Dir()
	if err != nil {
		s.back(w, r, back, "The directory is not configured.", true)
		return
	}
	if r.PostFormValue("decision") != "approve" {
		if err := s.store.SetAccountRequestStatus(ctx, req.ID, store.StatusPending, store.StatusDenied, se.Username, note); err != nil {
			s.back(w, r, back, "That request is no longer pending.", true)
			return
		}
		s.audit(r, "account_request.denied", req.Username, note)
		s.notifier.Notify(ctx, "account_denied", []string{req.Email}, notify.Data{"Name": req.GivenName, "Username": req.Username, "Note": note})
		s.back(w, r, back, "Request for "+req.Username+" denied.", false)
		return
	}
	// Claim the request first so two moderators can't both create the account.
	if err := s.store.SetAccountRequestStatus(ctx, req.ID, store.StatusPending, store.StatusApproved, se.Username, note); err != nil {
		s.back(w, r, back, "That request is no longer pending.", true)
		return
	}
	err = dir.CreateUser(ctx, directory.NewUser{Username: req.Username, GivenName: req.GivenName, Surname: req.Surname, Email: req.Email})
	if err != nil {
		_ = s.store.SetAccountRequestStatus(ctx, req.ID, store.StatusApproved, store.StatusPending, "", "")
		s.log.Error("create user", "user", req.Username, "err", err)
		msg := "The account could not be created: " + userFacing(err)
		if errors.Is(err, directory.ErrExists) {
			msg = "An account named " + req.Username + " already exists. Deny this request with a note."
		}
		s.back(w, r, back, msg, true)
		return
	}
	s.audit(r, "account_request.approved", req.Username, note)
	u, err := dir.GetUser(ctx, req.Username)
	if err != nil {
		s.back(w, r, back, "The account was created but could not be read back; send the user a reset link from Users.", true)
		return
	}
	s.sendPasswordLink(r, u, "account_approved", setupTTL, nil)
	s.back(w, r, back, "Account "+req.Username+" created. The user was emailed a link to set a password.", false)
}

func (s *Server) decideGroupRequest(w http.ResponseWriter, r *http.Request) {
	const back = "/mod/requests"
	ctx := r.Context()
	se := sessionFrom(r)
	req, err := s.store.GetGroupRequest(ctx, r.PathValue("id"))
	if err != nil || req.Status != store.StatusPending {
		s.back(w, r, back, "That request is no longer pending.", true)
		return
	}
	note := cleanText(r.PostFormValue("note"), 1000)
	dir, err := s.Dir()
	if err != nil {
		s.back(w, r, back, "The directory is not configured.", true)
		return
	}
	requester, rerr := dir.GetUser(ctx, req.Requester)
	if r.PostFormValue("decision") != "approve" {
		if err := s.store.SetGroupRequestStatus(ctx, req.ID, store.StatusPending, store.StatusDenied, se.Username, note); err != nil {
			s.back(w, r, back, "That request is no longer pending.", true)
			return
		}
		s.audit(r, "group_request.denied", req.Name, note)
		if rerr == nil {
			s.notifier.Notify(ctx, "group_request_denied", []string{requester.Email}, notify.Data{"Name": requester.Name(), "Group": req.Name, "Note": note})
		}
		s.back(w, r, back, "Request for "+req.Name+" denied.", false)
		return
	}
	if rerr != nil {
		s.back(w, r, back, "The requester's account no longer exists; deny the request instead.", true)
		return
	}
	if s.reserved(req.Name) {
		s.back(w, r, back, "That group name is reserved.", true)
		return
	}
	if err := s.store.SetGroupRequestStatus(ctx, req.ID, store.StatusPending, store.StatusApproved, se.Username, note); err != nil {
		s.back(w, r, back, "That request is no longer pending.", true)
		return
	}
	if err := dir.CreateGroup(ctx, req.Name, req.Description, req.Requester); err != nil {
		_ = s.store.SetGroupRequestStatus(ctx, req.ID, store.StatusApproved, store.StatusPending, "", "")
		s.log.Error("create group", "group", req.Name, "err", err)
		s.back(w, r, back, "The group could not be created: "+userFacing(err), true)
		return
	}
	ag := s.settings.Get("admin_group")
	owner, ownerName := req.Requester, req.Requester
	if req.Infra {
		owner, ownerName = "", ag
	}
	if err := s.registerGroup(ctx, req.Name, se.Username, owner, req.Infra); err != nil {
		s.back(w, r, back, "The group was created but could not be registered here. Adopt it from Groups.", true)
		return
	}
	s.audit(r, "group_request.approved", req.Name, "owner: "+ownerName+infraDetail(req.Infra))
	s.notifier.Notify(ctx, "group_request_approved", []string{requester.Email}, notify.Data{"Name": requester.Name(), "Group": req.Name, "Link": s.link(s.groupPath(req.Name), nil),
		"Infra": req.Infra, "OwnerGroup": ag})
	s.back(w, r, back, "Group "+req.Name+" created, owned by "+ownerName+".", false)
}

// decideInfraRequest approves or denies turning a managed-group into an infra-group (moderators and admins).
func (s *Server) decideInfraRequest(w http.ResponseWriter, r *http.Request) {
	const back = "/mod/requests"
	ctx := r.Context()
	se := sessionFrom(r)
	ir, err := s.store.GetInfraRequest(ctx, r.PathValue("id"))
	if err != nil || ir.Status != store.StatusPending {
		s.back(w, r, back, "That request is no longer waiting.", true)
		return
	}
	dir, err := s.Dir()
	if err != nil {
		s.back(w, r, back, "The directory is not configured.", true)
		return
	}
	mg, err := s.store.GetManagedGroup(ctx, ir.GroupName)
	if err != nil {
		s.back(w, r, back, ir.GroupName+" is no longer managed here; deny the request.", true)
		return
	}
	note := cleanText(r.PostFormValue("note"), 1000)
	approve := r.PostFormValue("decision") == "approve"
	// Ownership may have moved since: only a current owner's request can give the group away.
	if approve && !mg.Infra && !has(mg.Owners, ir.Requester) {
		s.back(w, r, back, ir.Requester+" no longer owns "+ir.GroupName+"; deny the request.", true)
		return
	}
	status := store.StatusDenied
	if approve {
		status = store.StatusApproved
	}
	if err := s.store.SetInfraRequestStatus(ctx, ir.ID, store.StatusPending, status, se.Username, note); err != nil {
		s.back(w, r, back, "That request is no longer waiting.", true)
		return
	}
	ag := s.settings.Get("admin_group")
	if approve && !mg.Infra {
		if err := s.store.SetInfra(ctx, mg.Name, true, ""); err != nil {
			_ = s.store.SetInfraRequestStatus(ctx, ir.ID, store.StatusApproved, store.StatusPending, "", "")
			s.back(w, r, back, "Something went wrong. Try again.", true)
			return
		}
		var others []string
		for _, o := range mg.Owners {
			if o != ir.Requester {
				others = append(others, o)
			}
		}
		s.notifier.Notify(ctx, "ownership_changed", s.emailsOf(ctx, dir, others), notify.Data{"Group": mg.Name, "By": se.Username, "Owners": "the " + ag + " group (infrastructure-group)"})
	}
	s.audit(r, "group.infra_"+status, mg.Name, ir.Requester+" "+note)
	if u, err := dir.GetUser(ctx, ir.Requester); err == nil {
		s.notifier.Notify(ctx, "infra_decided", []string{u.Email}, notify.Data{"Name": u.Name(), "Group": mg.Name, "By": se.Username, "Approved": approve, "Note": note, "OwnerGroup": ag})
	}
	if approve {
		s.back(w, r, back, mg.Name+" is now an infrastructure-group, owned by "+ag+".", false)
		return
	}
	s.back(w, r, back, "Request denied.", false)
}

func (s *Server) modGroups(w http.ResponseWriter, r *http.Request) {
	managed, err := s.store.ListManagedGroups(r.Context())
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "Groups could not be loaded.")
		return
	}
	p := s.page(w, r, "Managed groups", "mod")
	p.Data["ModTab"] = "groups"
	p.Data["Managed"] = managed
	p.Data["AdminGroup"] = s.settings.Get("admin_group")
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	p.Data["Query"] = q
	if q != "" {
		if dir, err := s.Dir(); err == nil {
			found, err := dir.SearchGroups(r.Context(), q, 50)
			if err != nil {
				p.Error = "Directory search failed."
			}
			isManaged := map[string]bool{}
			for _, g := range managed {
				isManaged[strings.ToLower(g.Name)] = true
			}
			var rows []groupRow
			for _, g := range found {
				rows = append(rows, groupRow{Name: g.Name, Description: g.Description, Managed: isManaged[strings.ToLower(g.Name)] || !s.manageable(g)})
			}
			p.Data["Found"] = rows
		}
	}
	s.render(w, r, http.StatusOK, "mod_groups", p)
}

func (s *Server) adoptGroup(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	owner := strings.ToLower(strings.TrimSpace(r.PostFormValue("owner")))
	dir, err := s.Dir()
	if err != nil {
		s.back(w, r, "/mod/groups", "The directory is not configured.", true)
		return
	}
	g, err := dir.GetGroup(r.Context(), name)
	if err != nil {
		s.back(w, r, "/mod/groups", "No directory group named "+name+".", true)
		return
	}
	if !s.manageable(g) {
		s.back(w, r, "/mod/groups", s.notManageableMsg(g), true)
		return
	}
	infra := r.PostFormValue("infra") != ""
	if infra {
		owner = "" // the admin group owns it
	}
	if owner != "" {
		if _, err := dir.GetUser(r.Context(), owner); err != nil {
			s.back(w, r, "/mod/groups", "No account named "+owner+".", true)
			return
		}
	}
	if err := s.registerGroup(r.Context(), g.Name, sessionFrom(r).Username, owner, infra); err != nil {
		s.back(w, r, "/mod/groups", "Something went wrong. Try again.", true)
		return
	}
	s.audit(r, "group.adopted", g.Name, "owner: "+owner+infraDetail(infra))
	s.back(w, r, s.groupPath(g.Name), g.Name+" is now managed here.", false)
}

// registerGroup records a newly managed group with its first owner, or as an infra-group.
func (s *Server) registerGroup(ctx context.Context, name, by, owner string, infra bool) error {
	if err := s.store.AddManagedGroup(ctx, name, by, owner); err != nil {
		return err
	}
	if infra {
		return s.store.SetInfra(ctx, name, true, "")
	}
	return nil
}

func infraDetail(infra bool) string {
	if infra {
		return " infrastructure-group"
	}
	return ""
}

func (s *Server) modUsers(w http.ResponseWriter, r *http.Request) {
	p := s.page(w, r, "Users", "mod")
	p.Data["ModTab"] = "users"
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	p.Data["Query"] = q
	if q != "" {
		dir, err := s.Dir()
		if err != nil {
			p.Error = "The directory is not configured."
		} else if users, err := dir.SearchUsers(r.Context(), q, 50); err != nil {
			p.Error = "Directory search failed."
		} else {
			p.Data["Users"] = users
		}
	}
	s.render(w, r, http.StatusOK, "mod_users", p)
}

func (s *Server) modUser(w http.ResponseWriter, r *http.Request) {
	dir, err := s.Dir()
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "The directory is not configured.")
		return
	}
	u, err := dir.GetUser(r.Context(), r.PathValue("username"))
	if err != nil {
		s.fail(w, r, http.StatusNotFound, "No such account.")
		return
	}
	groups, _ := dir.UserGroups(r.Context(), u.Username)
	owned, _ := s.store.OwnedGroups(r.Context(), u.Username)
	var keys []*directory.SSHKey
	for _, k := range u.SSHKeys {
		keys = append(keys, directory.DescribeSSHKey(k))
	}
	p := s.page(w, r, u.Username, "mod")
	p.Data["ModTab"] = "users"
	p.Data["User"] = u
	p.Data["Groups"] = groups
	p.Data["Owned"] = owned
	p.Data["Keys"] = keys
	s.render(w, r, http.StatusOK, "mod_user", p)
}

func (s *Server) forceReset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("username")
	back := "/mod/users/" + name
	dir, err := s.Dir()
	if err != nil {
		s.back(w, r, back, "The directory is not configured.", true)
		return
	}
	u, err := dir.GetUser(r.Context(), name)
	if err != nil {
		s.back(w, r, back, "No such account.", true)
		return
	}
	if err := dir.ExpirePassword(r.Context(), u.Username); err != nil {
		s.log.Error("force reset", "user", u.Username, "err", err)
		s.back(w, r, back, "The password could not be reset: "+userFacing(err), true)
		return
	}
	_ = s.store.DeleteUserSessions(r.Context(), u.Username)
	note := cleanText(r.PostFormValue("note"), 1000)
	if u.Email != "" {
		s.sendPasswordLink(r, u, "password_forced", setupTTL, map[string]any{"Note": note})
	}
	s.audit(r, "password.forced_reset", u.Username, note)
	msg := "Password reset. " + u.Username + " was emailed a link to choose a new one."
	if u.Email == "" {
		msg = "Password reset, but the account has no email address: the user cannot set a new password themselves."
	}
	s.back(w, r, back, msg, u.Email == "")
}

func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	entries, err := s.store.ListAudit(r.Context(), q, 300)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "The activity log could not be loaded.")
		return
	}
	p := s.page(w, r, "Activity", "activity")
	p.Data["Entries"] = entries
	p.Data["Query"] = q
	s.render(w, r, http.StatusOK, "activity", p)
}

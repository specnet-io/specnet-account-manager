package web

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/specnet-io/specnet-account-manager/internal/directory"
	"github.com/specnet-io/specnet-account-manager/internal/notify"
	"github.com/specnet-io/specnet-account-manager/internal/store"
)

type groupRow struct {
	Name           string
	Description    string
	Owners         []string
	Managed        bool
	AdminOwned     bool
	DeleteApproval bool
	Member         bool
	Owner          bool
	Pending        bool
}

// Kind is the colour class in the groups lists: native (directory only), user-owned or admin-owned.
func (g groupRow) Kind() string {
	switch {
	case !g.Managed:
		return "native"
	case g.AdminOwned:
		return "admin"
	}
	return "user"
}

func (s *Server) groups(w http.ResponseWriter, r *http.Request) {
	se := sessionFrom(r)
	dir, err := s.Dir()
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "The directory is not configured.")
		return
	}
	ctx := r.Context()
	mine, err := dir.UserGroups(ctx, se.Username)
	if err != nil {
		s.fail(w, r, http.StatusBadGateway, "Your groups could not be loaded from the directory.")
		return
	}
	member := map[string]bool{}
	for _, g := range mine {
		member[strings.ToLower(g)] = true
	}
	managed, err := s.store.ListManagedGroups(ctx)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "Groups could not be loaded.")
		return
	}
	joins, _ := s.store.ListJoinRequests(ctx, "", se.Username, "")
	pending := map[string]bool{}
	for _, j := range joins {
		if j.Status == store.StatusPending {
			pending[j.GroupName] = true
		}
	}
	// With ldap_fas_groups, a managed group whose FAS object class was removed drops out of the list.
	var fas map[string]bool
	if s.fasOnly() {
		found, err := dir.SearchGroups(ctx, "", 10000)
		if err != nil {
			s.fail(w, r, http.StatusBadGateway, "Groups could not be loaded from the directory.")
			return
		}
		fas = map[string]bool{}
		for _, g := range found {
			fas[strings.ToLower(g.Name)] = true
		}
	}
	isManaged := map[string]*store.ManagedGroup{}
	var browse []groupRow
	for _, g := range managed {
		if s.reserved(g.Name) || (fas != nil && !fas[strings.ToLower(g.Name)]) {
			continue
		}
		isManaged[strings.ToLower(g.Name)] = g
		browse = append(browse, groupRow{Name: g.Name, Owners: g.Owners, Managed: true, AdminOwned: g.AdminOwned, DeleteApproval: g.DeleteApproval,
			Member: member[strings.ToLower(g.Name)], Owner: has(g.Owners, se.Username), Pending: pending[g.Name]})
	}
	var memberOf []groupRow
	for _, g := range mine {
		row := groupRow{Name: g, Member: true}
		if mg := isManaged[strings.ToLower(g)]; mg != nil {
			row.Managed, row.AdminOwned, row.DeleteApproval = true, mg.AdminOwned, mg.DeleteApproval
		}
		memberOf = append(memberOf, row)
	}
	greqs, _ := s.store.ListGroupRequests(ctx, "", se.Username, 50)
	p := s.page(w, r, "Groups", "groups")
	p.Data["GroupAdminGroup"] = s.settings.Get("group_admin_group")
	if se.HasRole(RoleGroupAdmin) {
		p.Data["DeleteRequests"], _ = s.store.ListDeleteRequests(ctx, "", store.StatusPending, 100)
	}
	p.Data["MemberOf"] = memberOf
	p.Data["Browse"] = browse
	p.Data["Joins"] = joins
	p.Data["GroupRequests"] = greqs
	s.render(w, r, http.StatusOK, "groups", p)
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// managedCtx is a managed group as seen by the current user.
type managedCtx struct {
	dir          directory.Directory
	group        *directory.Group // nil if missing from the directory
	mg           *store.ManagedGroup
	isOwner      bool
	isMod        bool
	isGroupAdmin bool // member of group_admin_group
}

// canManage: members, join requests, description and ownership options. Admin-owned groups: group admins only.
func (m *managedCtx) canManage() bool {
	if m.mg.AdminOwned {
		return m.isGroupAdmin
	}
	return m.isOwner || m.isMod
}

// canControl: owners, stop managing and delete. Admin-owned groups: group admins only; otherwise moderators.
func (m *managedCtx) canControl() bool {
	if m.mg.AdminOwned {
		return m.isGroupAdmin
	}
	return m.isMod
}

func (s *Server) loadManaged(w http.ResponseWriter, r *http.Request) (*managedCtx, bool) {
	name := r.PathValue("name")
	dir, err := s.Dir()
	if err != nil {
		s.fail(w, r, http.StatusServiceUnavailable, "The directory is not configured.")
		return nil, false
	}
	mg, err := s.store.GetManagedGroup(r.Context(), name)
	if err != nil || s.reserved(name) {
		s.fail(w, r, http.StatusNotFound, "That group is not managed here.")
		return nil, false
	}
	se := sessionFrom(r)
	m := &managedCtx{dir: dir, mg: mg, isOwner: has(mg.Owners, se.Username), isMod: se.HasRole(RoleModerator), isGroupAdmin: se.HasRole(RoleGroupAdmin)}
	m.group, err = dir.GetGroup(r.Context(), name)
	if err != nil && !errors.Is(err, directory.ErrNotFound) {
		s.fail(w, r, http.StatusBadGateway, "The group could not be loaded from the directory.")
		return nil, false
	}
	if err != nil {
		m.group = nil
	}
	if m.group != nil && !s.manageable(m.group) {
		s.fail(w, r, http.StatusNotFound, "That group is not managed here.")
		return nil, false
	}
	return m, true
}

func (s *Server) group(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	se := sessionFrom(r)
	p := s.page(w, r, "Group "+m.mg.Name, "groups")
	p.Data["Name"] = m.mg.Name
	p.Data["Managed"] = m.mg
	p.Data["Group"] = m.group
	p.Data["CanManage"] = m.canManage()
	p.Data["CanControl"] = m.canControl()
	p.Data["IsMod"] = m.isMod
	p.Data["IsGroupAdmin"] = m.isGroupAdmin
	p.Data["GroupAdminGroup"] = s.settings.Get("group_admin_group")
	if dr, _ := s.store.ListDeleteRequests(r.Context(), m.mg.Name, store.StatusPending, 1); len(dr) > 0 {
		p.Data["DeleteRequest"] = dr[0]
		p.Data["CanDecideDelete"] = m.isGroupAdmin && dr[0].Requester != se.Username
	}
	if m.group != nil {
		p.Data["IsMember"] = has(m.group.Members, se.Username)
	}
	if m.canManage() {
		jr, _ := s.store.ListJoinRequests(r.Context(), m.mg.Name, "", store.StatusPending)
		p.Data["JoinRequests"] = jr
	} else {
		mine, _ := s.store.ListJoinRequests(r.Context(), m.mg.Name, se.Username, store.StatusPending)
		p.Data["Pending"] = len(mine) > 0
	}
	s.render(w, r, http.StatusOK, "group", p)
}

func (s *Server) groupPath(name string) string { return "/groups/" + url.PathEscape(name) }

func (s *Server) joinGroup(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	se := sessionFrom(r)
	back := s.groupPath(m.mg.Name)
	if m.group == nil {
		s.back(w, r, back, "This group no longer exists in the directory.", true)
		return
	}
	if has(m.group.Members, se.Username) {
		s.back(w, r, back, "You are already a member.", true)
		return
	}
	existing, _ := s.store.ListJoinRequests(r.Context(), m.mg.Name, se.Username, store.StatusPending)
	if len(existing) > 0 {
		s.back(w, r, back, "Your request is already waiting.", true)
		return
	}
	jr := &store.JoinRequest{GroupName: m.mg.Name, Username: se.Username, Note: cleanText(r.PostFormValue("note"), 500), Status: store.StatusPending}
	if err := s.store.CreateJoinRequest(r.Context(), jr); err != nil {
		s.back(w, r, back, "Something went wrong. Try again.", true)
		return
	}
	s.audit(r, "group.join_requested", m.mg.Name, "")
	var to []string
	if m.mg.AdminOwned {
		to = s.groupAdminEmails(r.Context(), m.dir, "")
	} else if to = s.emailsOf(r.Context(), m.dir, m.mg.Owners); len(to) == 0 {
		to = s.moderatorEmails(r.Context(), m.dir)
	}
	s.notifier.Notify(r.Context(), "join_request", to, notify.Data{"Group": m.mg.Name, "Requester": se.Username, "Note": jr.Note, "Link": s.link(back, nil),
		"AdminOwned": m.mg.AdminOwned, "OwnerGroup": s.settings.Get("group_admin_group")})
	s.back(w, r, back, "Request sent to the group's owners.", false)
}

func (s *Server) leaveGroup(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	se := sessionFrom(r)
	if err := m.dir.RemoveMember(r.Context(), m.mg.Name, se.Username); err != nil {
		s.back(w, r, s.groupPath(m.mg.Name), userFacingGroup(err), true)
		return
	}
	s.audit(r, "group.left", m.mg.Name, se.Username)
	s.back(w, r, "/groups", "You left "+m.mg.Name+".", false)
}

// groupMembers adds or removes a member (owners and moderators).
func (s *Server) groupMembers(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if !m.canManage() {
		s.fail(w, r, http.StatusForbidden, s.cannotManageMsg(m))
		return
	}
	if m.group == nil {
		s.back(w, r, back, "This group no longer exists in the directory.", true)
		return
	}
	user := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	u, err := m.dir.GetUser(r.Context(), user)
	if err != nil {
		s.back(w, r, back, "No account named "+user+".", true)
		return
	}
	se := sessionFrom(r)
	add := r.PostFormValue("action") == "add"
	if add {
		err = m.dir.AddMember(r.Context(), m.mg.Name, u.Username)
	} else {
		err = m.dir.RemoveMember(r.Context(), m.mg.Name, u.Username)
	}
	if err != nil {
		s.back(w, r, back, userFacingGroup(err), true)
		return
	}
	action := "group.member_removed"
	if add {
		action = "group.member_added"
		// Adding someone settles their pending request, if any.
		if jr, _ := s.store.ListJoinRequests(r.Context(), m.mg.Name, u.Username, store.StatusPending); len(jr) > 0 {
			for _, j := range jr {
				_ = s.store.SetJoinRequestStatus(r.Context(), j.ID, store.StatusPending, store.StatusApproved, se.Username)
			}
		}
	}
	s.audit(r, action, m.mg.Name, u.Username)
	if u.Username != se.Username {
		s.notifier.Notify(r.Context(), "membership_changed", []string{u.Email}, notify.Data{"Name": u.Name(), "Group": m.mg.Name, "By": se.Username, "Added": add})
	}
	if add {
		s.back(w, r, back, u.Username+" added.", false)
	} else {
		s.back(w, r, back, u.Username+" removed.", false)
	}
}

func (s *Server) decideJoin(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if !m.canManage() {
		s.fail(w, r, http.StatusForbidden, s.cannotManageMsg(m))
		return
	}
	jr, err := s.store.GetJoinRequest(r.Context(), r.PathValue("id"))
	if err != nil || jr.GroupName != m.mg.Name || jr.Status != store.StatusPending {
		s.back(w, r, back, "That request is no longer waiting.", true)
		return
	}
	se := sessionFrom(r)
	approve := r.PostFormValue("decision") == "approve"
	if approve {
		if m.group == nil {
			s.back(w, r, back, "This group no longer exists in the directory.", true)
			return
		}
		if err := m.dir.AddMember(r.Context(), m.mg.Name, jr.Username); err != nil {
			s.back(w, r, back, userFacingGroup(err), true)
			return
		}
	}
	status := store.StatusDenied
	if approve {
		status = store.StatusApproved
	}
	if err := s.store.SetJoinRequestStatus(r.Context(), jr.ID, store.StatusPending, status, se.Username); err != nil {
		s.back(w, r, back, "That request is no longer waiting.", true)
		return
	}
	s.audit(r, "group.join_"+status, m.mg.Name, jr.Username)
	if u, err := m.dir.GetUser(r.Context(), jr.Username); err == nil {
		s.notifier.Notify(r.Context(), "join_decided", []string{u.Email}, notify.Data{"Name": u.Name(), "Group": m.mg.Name, "Approved": approve})
	}
	s.back(w, r, back, "Request "+status+".", false)
}

func (s *Server) groupDescription(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if !m.canManage() {
		s.fail(w, r, http.StatusForbidden, s.cannotManageMsg(m))
		return
	}
	d := clean(r.PostFormValue("description"), 256)
	if err := m.dir.SetGroupDescription(r.Context(), m.mg.Name, d); err != nil {
		s.back(w, r, back, userFacingGroup(err), true)
		return
	}
	s.audit(r, "group.description", m.mg.Name, d)
	s.back(w, r, back, "Description saved.", false)
}

// cannotManageMsg explains a refused change to a managed group.
func (s *Server) cannotManageMsg(m *managedCtx) string {
	if m.mg.AdminOwned {
		return "This group is admin-owned: only members of " + s.settings.Get("group_admin_group") + " can change it."
	}
	return "Only the group's owners and moderators can change it."
}

// cannotControlMsg explains a refused owner, stop-managing or delete action.
func (s *Server) cannotControlMsg(m *managedCtx) string {
	if m.mg.AdminOwned {
		return "This group is admin-owned: only members of " + s.settings.Get("group_admin_group") + " can do that."
	}
	return "Only moderators can do that."
}

// groupsHome is where to land after a group is gone: moderators go back to their group list.
func groupsHome(r *http.Request) string {
	if sessionFrom(r).HasRole(RoleModerator) {
		return "/mod/groups"
	}
	return "/groups"
}

// groupSettings sets the ownership options (admin-owned, deletion needs approval). Anyone who manages the group may
// turn them on; only group admins may turn them off. See DETAILS.md §Group ownership.
func (s *Server) groupSettings(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if !m.canManage() {
		s.fail(w, r, http.StatusForbidden, s.cannotManageMsg(m))
		return
	}
	ctx := r.Context()
	gg := s.settings.Get("group_admin_group")
	adminOwned, approval := r.PostFormValue("admin_owned") != "", r.PostFormValue("delete_approval") != ""
	if m.mg.DeleteApproval && !approval && !m.isGroupAdmin {
		s.back(w, r, back, "Only members of "+gg+" can turn off deletion approval.", true)
		return
	}
	if adminOwned == m.mg.AdminOwned && approval == m.mg.DeleteApproval {
		s.back(w, r, back, "Nothing changed.", false)
		return
	}
	// Handing an admin-owned group back to users: optionally name its new owner in the same step.
	var newOwner *directory.User
	if m.mg.AdminOwned && !adminOwned {
		if name := strings.ToLower(strings.TrimSpace(r.PostFormValue("owner"))); name != "" {
			u, err := m.dir.GetUser(ctx, name)
			if err != nil {
				s.back(w, r, back, "No account named "+name+".", true)
				return
			}
			newOwner = u
		}
	}
	if err := s.store.SetGroupFlags(ctx, m.mg.Name, adminOwned, approval); err != nil {
		s.back(w, r, back, "Something went wrong. Try again.", true)
		return
	}
	if newOwner != nil {
		if err := s.store.AddOwner(ctx, m.mg.Name, newOwner.Username); err != nil {
			s.back(w, r, back, "Saved, but the new owner could not be added. Try again.", true)
			return
		}
	}
	detail := "admin_owned=" + strconv.FormatBool(adminOwned) + " delete_approval=" + strconv.FormatBool(approval)
	if newOwner != nil {
		detail += " owner=" + newOwner.Username
	}
	s.audit(r, "group.settings", m.mg.Name, detail)
	se := sessionFrom(r)
	switch {
	case adminOwned && !m.mg.AdminOwned:
		s.notifier.Notify(ctx, "ownership_changed", s.emailsOf(ctx, m.dir, m.mg.Owners), notify.Data{"Group": m.mg.Name, "By": se.Username, "Owners": "the " + gg + " group"})
		s.back(w, r, back, m.mg.Name+" now belongs to "+gg+".", false)
	case newOwner != nil:
		s.notifier.Notify(ctx, "ownership_changed", s.emailsOf(ctx, m.dir, []string{newOwner.Username}), notify.Data{"Group": m.mg.Name, "By": se.Username, "Owners": newOwner.Username})
		s.back(w, r, back, m.mg.Name+" is user-owned again, owned by "+newOwner.Username+".", false)
	default:
		s.back(w, r, back, "Settings saved.", false)
	}
}

// groupOwners adds, removes or transfers ownership (moderators; not on admin-owned groups).
func (s *Server) groupOwners(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if !m.canControl() {
		s.fail(w, r, http.StatusForbidden, s.cannotControlMsg(m))
		return
	}
	if m.mg.AdminOwned {
		s.back(w, r, back, "This group belongs to "+s.settings.Get("group_admin_group")+". Turn off admin-owned to give it user owners.", true)
		return
	}
	user := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	u, err := m.dir.GetUser(r.Context(), user)
	if err != nil {
		s.back(w, r, back, "No account named "+user+".", true)
		return
	}
	ctx := r.Context()
	action := r.PostFormValue("action")
	switch action {
	case "add":
		err = s.store.AddOwner(ctx, m.mg.Name, u.Username)
	case "remove":
		err = s.store.RemoveOwner(ctx, m.mg.Name, u.Username)
	case "transfer":
		err = s.store.TransferOwnership(ctx, m.mg.Name, u.Username)
	default:
		s.back(w, r, back, "Unknown action.", true)
		return
	}
	if err != nil {
		s.back(w, r, back, "Something went wrong. Try again.", true)
		return
	}
	owners, _ := s.store.Owners(ctx, m.mg.Name)
	s.audit(r, "group.owner_"+action, m.mg.Name, u.Username)
	notifyUsers := map[string]bool{u.Username: true}
	for _, o := range append(m.mg.Owners, owners...) {
		notifyUsers[o] = true
	}
	ownerList := strings.Join(owners, ", ")
	if ownerList == "" {
		ownerList = "(none)"
	}
	s.notifier.Notify(ctx, "ownership_changed", s.emailsOf(ctx, m.dir, sortedKeys(notifyUsers)), notify.Data{"Group": m.mg.Name, "By": sessionFrom(r).Username, "Owners": ownerList})
	s.back(w, r, back, "Owners updated.", false)
}

// deleteGroup deletes a group, or, when it needs approval, asks the group admins first.
func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if !m.canControl() {
		s.fail(w, r, http.StatusForbidden, s.cannotControlMsg(m))
		return
	}
	if r.PostFormValue("confirm") != m.mg.Name {
		s.back(w, r, back, "Type the group name to confirm deleting it.", true)
		return
	}
	if !m.mg.DeleteApproval {
		if msg, failed := s.removeGroup(r, m); failed {
			s.back(w, r, back, msg, true)
		} else {
			s.audit(r, "group.deleted", m.mg.Name, "")
			s.back(w, r, groupsHome(r), msg, false)
		}
		return
	}
	ctx := r.Context()
	gg := s.settings.Get("group_admin_group")
	if open, _ := s.store.ListDeleteRequests(ctx, m.mg.Name, store.StatusPending, 1); len(open) > 0 {
		s.back(w, r, back, "A request to delete this group is already waiting for "+gg+".", true)
		return
	}
	se := sessionFrom(r)
	dr := &store.DeleteRequest{GroupName: m.mg.Name, Requester: se.Username, Reason: cleanText(r.PostFormValue("reason"), 1000), Status: store.StatusPending}
	if err := s.store.CreateDeleteRequest(ctx, dr); err != nil {
		s.back(w, r, back, "Something went wrong. Try again.", true)
		return
	}
	s.audit(r, "group.delete_requested", m.mg.Name, dr.Reason)
	s.notifier.Notify(ctx, "group_delete_request", s.groupAdminEmails(ctx, m.dir, se.Username), notify.Data{
		"Group": m.mg.Name, "Requester": se.Username, "Reason": dr.Reason, "Approvers": gg, "Link": s.link(back, nil)})
	s.back(w, r, back, "Deleting "+m.mg.Name+" needs approval: the request was sent to "+gg+".", false)
}

// removeGroup deletes the directory group and SAM's record. It returns the message to show and whether it failed.
func (s *Server) removeGroup(r *http.Request, m *managedCtx) (string, bool) {
	if m.group != nil {
		if err := m.dir.DeleteGroup(r.Context(), m.mg.Name); err != nil {
			return userFacingGroup(err), true
		}
	}
	if err := s.store.RemoveManagedGroup(r.Context(), m.mg.Name); err != nil {
		return "Deleted from the directory, but SAM's record could not be removed.", true
	}
	return "Group " + m.mg.Name + " deleted.", false
}

// decideDelete approves or denies a pending delete request (group admins other than the requester), or cancels it
// (the requester).
func (s *Server) decideDelete(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	ctx := r.Context()
	se := sessionFrom(r)
	gg := s.settings.Get("group_admin_group")
	dr, err := s.store.GetDeleteRequest(ctx, r.PathValue("id"))
	if err != nil || dr.GroupName != m.mg.Name || dr.Status != store.StatusPending {
		s.back(w, r, back, "That request is no longer waiting.", true)
		return
	}
	note := cleanText(r.PostFormValue("note"), 1000)
	decision := r.PostFormValue("decision")
	if decision == "cancel" {
		if dr.Requester != se.Username {
			s.fail(w, r, http.StatusForbidden, "Only the person who asked can cancel the request.")
			return
		}
		if err := s.store.SetDeleteRequestStatus(ctx, dr.ID, store.StatusPending, store.StatusCancelled, se.Username, ""); err != nil {
			s.back(w, r, back, "That request is no longer waiting.", true)
			return
		}
		s.audit(r, "group.delete_cancelled", m.mg.Name, "")
		s.back(w, r, back, "Request cancelled.", false)
		return
	}
	if !m.isGroupAdmin {
		s.fail(w, r, http.StatusForbidden, "Only members of "+gg+" can decide this.")
		return
	}
	if dr.Requester == se.Username {
		s.back(w, r, back, "Another member of "+gg+" must decide your own request.", true)
		return
	}
	approve := decision == "approve"
	status := store.StatusDenied
	if approve {
		status = store.StatusApproved
	}
	// Claim the request first so two admins can't both act on it.
	if err := s.store.SetDeleteRequestStatus(ctx, dr.ID, store.StatusPending, status, se.Username, note); err != nil {
		s.back(w, r, back, "That request is no longer waiting.", true)
		return
	}
	dest, msg := back, "Request denied."
	if approve {
		var failed bool
		if msg, failed = s.removeGroup(r, m); failed {
			_ = s.store.SetDeleteRequestStatus(ctx, dr.ID, store.StatusApproved, store.StatusPending, "", "")
			s.back(w, r, back, msg, true)
			return
		}
		dest = "/groups"
		s.audit(r, "group.deleted", m.mg.Name, "approved request from "+dr.Requester)
	}
	s.audit(r, "group.delete_"+status, m.mg.Name, dr.Requester+" "+note)
	if u, err := m.dir.GetUser(ctx, dr.Requester); err == nil {
		s.notifier.Notify(ctx, "group_delete_decided", []string{u.Email}, notify.Data{"Name": u.Name(), "Group": m.mg.Name, "By": se.Username, "Approved": approve, "Note": note})
	}
	s.back(w, r, dest, msg, false)
}

// releaseGroup stops managing a group. A group whose deletion needs approval can only be released by a group admin,
// since releasing it would drop that protection.
func (s *Server) releaseGroup(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if !m.canControl() {
		s.fail(w, r, http.StatusForbidden, s.cannotControlMsg(m))
		return
	}
	if m.mg.DeleteApproval && !m.isGroupAdmin {
		s.back(w, r, back, "Deleting this group needs approval, so only members of "+s.settings.Get("group_admin_group")+" can stop managing it.", true)
		return
	}
	if err := s.store.RemoveManagedGroup(r.Context(), m.mg.Name); err != nil {
		s.back(w, r, back, "Something went wrong. Try again.", true)
		return
	}
	s.audit(r, "group.released", m.mg.Name, "no longer managed (directory group kept)")
	s.back(w, r, groupsHome(r), m.mg.Name+" is no longer managed here. The directory group was kept.", false)
}

// ---- group requests ----

func (s *Server) groupRequestForm(w http.ResponseWriter, r *http.Request) {
	p := s.page(w, r, "Request a group", "groups")
	p.Data["GroupAdminGroup"] = s.settings.Get("group_admin_group")
	p.Form = url.Values{}
	s.render(w, r, http.StatusOK, "group_request", p)
}

func (s *Server) groupRequest(w http.ResponseWriter, r *http.Request) {
	se := sessionFrom(r)
	p := s.page(w, r, "Request a group", "groups")
	p.Data["GroupAdminGroup"] = s.settings.Get("group_admin_group")
	p.Form = r.PostForm
	again := func(msg string) {
		p.Error = msg
		s.render(w, r, http.StatusUnprocessableEntity, "group_request", p)
	}
	req := &store.GroupRequest{
		Name:           strings.ToLower(strings.TrimSpace(r.PostFormValue("name"))),
		Description:    clean(r.PostFormValue("description"), 256),
		Justification:  cleanText(r.PostFormValue("justification"), 2000),
		Requester:      se.Username,
		Status:         store.StatusPending,
		AdminOwned:     r.PostFormValue("admin_owned") != "",
		DeleteApproval: r.PostFormValue("delete_approval") != "",
	}
	re, err := regexp.Compile(s.settings.Get("group_name_pattern"))
	if err != nil || !re.MatchString(req.Name) {
		again("That group name is not allowed: use lower-case letters, digits, dots, dashes or underscores, starting with a letter.")
		return
	}
	if s.reserved(req.Name) {
		again("That name is reserved.")
		return
	}
	if req.Description == "" || req.Justification == "" {
		again("A description and a reason are required.")
		return
	}
	if !s.limiter.allow("greq:"+se.Username, 10, 24*time.Hour) {
		again("You have made too many requests today.")
		return
	}
	dir, err := s.Dir()
	if err != nil {
		again("The directory is not configured.")
		return
	}
	if _, err := dir.GetGroup(r.Context(), req.Name); err == nil {
		again("A group with that name already exists.")
		return
	}
	if dup, _ := s.store.PendingGroupRequestFor(r.Context(), req.Name); dup {
		again("A request for that group is already waiting.")
		return
	}
	if err := s.store.CreateGroupRequest(r.Context(), req); err != nil {
		again("Something went wrong. Try again.")
		return
	}
	s.audit(r, "group_request.created", req.Name, req.Description)
	s.notifier.Notify(r.Context(), "moderators_new_group", s.moderatorEmails(r.Context(), dir), notify.Data{
		"Group": req.Name, "Requester": se.Username, "Description": req.Description, "Justification": req.Justification, "Link": s.link("/mod/group-requests", nil),
	})
	s.back(w, r, "/groups", "Your request for "+req.Name+" was sent to the moderators.", false)
}

func userFacingGroup(err error) string {
	if strings.Contains(err.Error(), "at least one member") {
		return "This directory requires a group to keep at least one member."
	}
	return userFacing(err)
}

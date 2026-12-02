package web

import (
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/specnet-io/specnet-account-manager/internal/directory"
	"github.com/specnet-io/specnet-account-manager/internal/notify"
	"github.com/specnet-io/specnet-account-manager/internal/store"
)

// groupRow is a group as listed on the my-access tab.
type groupRow struct {
	Name         string
	Description  string
	Owners       []string
	Managed      bool // SAM manages it (managed-group or infra-group)
	Infra        bool
	Member       bool
	Owner        bool // the viewer has ownership control: a listed owner, or an admin for an infra-group
	Pending      bool // the viewer asked to join
	PendingJoins int  // open join requests (owned-group management)
}

// Kind is the group's kind: native (directory only), infra (infrastructure-group) or managed (user-owned).
func (g groupRow) Kind() string {
	switch {
	case !g.Managed:
		return "native"
	case g.Infra:
		return "infra"
	}
	return "managed"
}

// libraryMax is how many groups the library or search shows at most (15 visible, the rest behind a scrollbar).
const libraryMax = 500

// access is the my-access tab: current memberships, owned-group management, the group library and your requests.
func (s *Server) access(w http.ResponseWriter, r *http.Request) {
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
	// With ldap_fas_groups, a managed group whose FAS object class was removed drops out of every list.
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
	isAdmin := se.HasRole(RoleAdmin)
	rows := map[string]groupRow{} // lower-case name -> row, managed groups only
	var all []groupRow
	for _, g := range managed {
		if s.reserved(g.Name) || (fas != nil && !fas[strings.ToLower(g.Name)]) {
			continue
		}
		row := groupRow{Name: g.Name, Owners: g.Owners, Managed: true, Infra: g.Infra, Member: member[strings.ToLower(g.Name)],
			Owner: (g.Infra && isAdmin) || (!g.Infra && has(g.Owners, se.Username)), Pending: pending[g.Name]}
		rows[strings.ToLower(g.Name)] = row
		all = append(all, row)
	}

	var memberOf []groupRow
	for _, g := range mine {
		row, ok := rows[strings.ToLower(g)]
		if !ok {
			row = groupRow{Name: g, Member: true}
		}
		memberOf = append(memberOf, row)
	}

	// owned-group management, with each group's open join requests
	openJoins := map[string]int{}
	if waiting, err := s.store.ListJoinRequests(ctx, "", "", store.StatusPending); err == nil {
		for _, j := range waiting {
			openJoins[strings.ToLower(j.GroupName)]++
		}
	}
	var owned []groupRow
	for _, row := range all {
		if row.Owner {
			row.PendingJoins = openJoins[strings.ToLower(row.Name)]
			owned = append(owned, row)
		}
	}

	p := s.page(w, r, "My access", "access")
	// group library: published groups, or every managed group matching a search
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	var library []groupRow
	if q != "" {
		for _, row := range all {
			if strings.Contains(strings.ToLower(row.Name), q) && len(library) < libraryMax {
				library = append(library, row)
			}
		}
	} else {
		published, err := s.publishedGroups(r)
		if err != nil {
			p.Error = "The group library could not be loaded from the directory."
		}
		for _, row := range all {
			if published[strings.ToLower(row.Name)] && len(library) < libraryMax {
				library = append(library, row)
			}
		}
	}

	greqs, _ := s.store.ListGroupRequests(ctx, "", se.Username, 50)
	ireqs, _ := s.store.ListInfraRequests(ctx, "", se.Username, "", 50)
	p.Data["Offers"], _ = s.store.ListOwnershipOffers(ctx, "", se.Username, store.StatusPending, 50)
	p.Data["MemberOf"] = memberOf
	p.Data["Owned"] = owned
	p.Data["Library"] = library
	p.Data["Query"] = r.URL.Query().Get("q")
	p.Data["Joins"] = joins
	p.Data["GroupRequests"] = greqs
	p.Data["InfraRequests"] = ireqs
	p.Data["AdminGroup"] = s.settings.Get("admin_group")
	s.render(w, r, http.StatusOK, "access", p)
}

// publishedGroups returns the (lower-case) names nested in the group library group; a missing group publishes none.
func (s *Server) publishedGroups(r *http.Request) (map[string]bool, error) {
	out := map[string]bool{}
	name := s.settings.Get("published_group")
	if name == "" {
		return out, nil
	}
	dir, err := s.Dir()
	if err != nil {
		return out, err
	}
	g, err := dir.GetGroup(r.Context(), name)
	if errors.Is(err, directory.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		s.log.Warn("cannot read the group library group", "group", name, "err", err)
		return out, err
	}
	for _, sg := range g.Subgroups {
		out[strings.ToLower(sg)] = true
	}
	return out, nil
}

func has(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// managedCtx is a managed group as seen by the current user. Permissions: DETAILS.md §Group ownership.
type managedCtx struct {
	dir     directory.Directory
	group   *directory.Group // nil if missing from the directory
	mg      *store.ManagedGroup
	isOwner bool // listed owner (managed-groups only; infra-groups have none)
	isMod   bool
	isAdmin bool // member of admin_group: owns every infra-group
}

// owns: ownership control. A listed owner of a managed-group; an admin for an infra-group.
func (m *managedCtx) owns() bool {
	if m.mg.Infra {
		return m.isAdmin
	}
	return m.isOwner
}

// canManage: members, join requests and description. Managed-groups: owners and moderators; infra-groups:
// moderators and admins.
func (m *managedCtx) canManage() bool {
	if m.mg.Infra {
		return m.isMod || m.isAdmin
	}
	return m.isOwner || m.isMod
}

// canRelease: stop managing the group (the directory group stays). Moderators; admins for infra-groups.
func (m *managedCtx) canRelease() bool {
	if m.mg.Infra {
		return m.isAdmin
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
	m := &managedCtx{dir: dir, mg: mg, isOwner: has(mg.Owners, se.Username), isMod: se.HasRole(RoleModerator), isAdmin: se.HasRole(RoleAdmin)}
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
	p := s.page(w, r, "Group "+m.mg.Name, "access")
	p.Data["Name"] = m.mg.Name
	p.Data["Managed"] = m.mg
	p.Data["Group"] = m.group
	p.Data["Owns"] = m.owns()
	p.Data["CanManage"] = m.canManage()
	p.Data["CanRelease"] = m.canRelease()
	p.Data["CanSetOwners"] = !m.mg.Infra && m.isMod
	p.Data["CanHandBack"] = m.mg.Infra && m.isAdmin
	p.Data["CanRequestInfra"] = !m.mg.Infra && m.isOwner
	p.Data["CanOffer"] = !m.mg.Infra && m.isOwner
	if !m.mg.Infra {
		p.Data["Offers"], _ = s.store.ListOwnershipOffers(r.Context(), m.mg.Name, "", store.StatusPending, 50)
	}
	p.Data["AdminGroup"] = s.settings.Get("admin_group")
	if ir, _ := s.store.ListInfraRequests(r.Context(), m.mg.Name, "", store.StatusPending, 1); len(ir) > 0 {
		p.Data["InfraRequest"] = ir[0]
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
	// Infra-groups and ownerless groups are decided from access-management's pending requests.
	var to []string
	link := s.link(back, nil)
	switch {
	case m.mg.Infra:
		to, link = s.staffEmails(r.Context(), m.dir, se.Username), s.link("/mod/requests", nil)
	case len(m.mg.Owners) > 0:
		to = s.emailsOf(r.Context(), m.dir, m.mg.Owners)
	default:
		to, link = s.moderatorEmails(r.Context(), m.dir), s.link("/mod/requests", nil)
	}
	s.notifier.Notify(r.Context(), "join_request", to, notify.Data{"Group": m.mg.Name, "Requester": se.Username, "Note": jr.Note, "Link": link,
		"Infra": m.mg.Infra, "Owned": len(m.mg.Owners) > 0, "OwnerGroup": s.settings.Get("admin_group")})
	msg := "Request sent to the group's owners."
	if m.mg.Infra || len(m.mg.Owners) == 0 {
		msg = "Request sent to the moderators."
	}
	s.back(w, r, back, msg, false)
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
	s.back(w, r, "/access", "You left "+m.mg.Name+".", false)
}

// groupMembers adds or removes a member (see canManage).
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

// decideJoin approves or denies a join request. The pending-requests page posts here too and asks to come back.
func (s *Server) decideJoin(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if r.PostFormValue("back") == "/mod/requests" {
		back = "/mod/requests"
	}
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
	if m.mg.Infra {
		return "This is an infrastructure-group: only moderators and members of " + s.settings.Get("admin_group") + " can change it."
	}
	return "Only the group's owners and moderators can change it."
}

// groupsHome is where to land after a group is gone: moderators go back to their group list.
func groupsHome(r *http.Request) string {
	if sessionFrom(r).HasRole(RoleModerator) {
		return "/mod/groups"
	}
	return "/access"
}

// groupOwners adds, removes or transfers the owners of a managed-group (moderators). Infra-groups have no user
// owners: admins hand them back instead (handBack).
func (s *Server) groupOwners(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if m.mg.Infra {
		s.fail(w, r, http.StatusForbidden, "This is an infrastructure-group owned by "+s.settings.Get("admin_group")+": only its members can give it a user owner.")
		return
	}
	if !m.isMod {
		s.fail(w, r, http.StatusForbidden, "Only moderators can change a group's owners.")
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

// offerOwnership: an owner of a managed-group offers their ownership to another user. Nothing changes until that
// user accepts (decideOffer); no moderator or admin is involved. See DETAILS.md §Group ownership.
func (s *Server) offerOwnership(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if m.mg.Infra {
		s.fail(w, r, http.StatusForbidden, "Infrastructure-groups belong to "+s.settings.Get("admin_group")+" and can't be transferred to a user this way.")
		return
	}
	if !m.isOwner {
		s.fail(w, r, http.StatusForbidden, "Only the group's owners can transfer it.")
		return
	}
	ctx := r.Context()
	se := sessionFrom(r)
	name := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	u, err := m.dir.GetUser(ctx, name)
	if name == "" || err != nil {
		s.back(w, r, back, "No account named "+name+".", true)
		return
	}
	if u.Disabled {
		s.back(w, r, back, u.Username+"'s account is disabled.", true)
		return
	}
	if has(m.mg.Owners, u.Username) {
		s.back(w, r, back, u.Username+" already owns this group.", true)
		return
	}
	open, _ := s.store.ListOwnershipOffers(ctx, m.mg.Name, "", store.StatusPending, 50)
	for _, o := range open {
		if o.From == se.Username {
			s.back(w, r, back, "You already offered this group to "+o.To+". Cancel that offer first.", true)
			return
		}
	}
	o := &store.OwnershipOffer{GroupName: m.mg.Name, From: se.Username, To: u.Username}
	if err := s.store.CreateOwnershipOffer(ctx, o); err != nil {
		s.back(w, r, back, "Something went wrong. Try again.", true)
		return
	}
	s.audit(r, "group.ownership_offered", m.mg.Name, "to: "+u.Username)
	s.notifier.Notify(ctx, "ownership_offer", []string{u.Email}, notify.Data{"Name": u.Name(), "Group": m.mg.Name, "From": se.Username, "Link": s.link("/access", nil)})
	s.back(w, r, back, "Offer sent to "+u.Username+". You stay an owner until they accept.", false)
}

// decideOffer: the recipient accepts or declines an ownership offer; the offering owner can cancel it.
func (s *Server) decideOffer(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if r.PostFormValue("back") == "/access" {
		back = "/access"
	}
	ctx := r.Context()
	se := sessionFrom(r)
	o, err := s.store.GetOwnershipOffer(ctx, r.PathValue("id"))
	if err != nil || o.GroupName != m.mg.Name || o.Status != store.StatusPending {
		s.back(w, r, back, "That offer is no longer open.", true)
		return
	}
	decision := r.PostFormValue("decision")
	if decision == "cancel" {
		if o.From != se.Username {
			s.fail(w, r, http.StatusForbidden, "Only the owner who made the offer can cancel it.")
			return
		}
		if err := s.store.SetOwnershipOfferStatus(ctx, o.ID, store.StatusPending, store.StatusCancelled); err != nil {
			s.back(w, r, back, "That offer is no longer open.", true)
			return
		}
		s.audit(r, "group.ownership_offer_cancelled", m.mg.Name, "to: "+o.To)
		s.back(w, r, back, "Offer cancelled.", false)
		return
	}
	if o.To != se.Username {
		s.fail(w, r, http.StatusForbidden, "This offer is for "+o.To+".")
		return
	}
	from, _ := m.dir.GetUser(ctx, o.From)
	tellFrom := func(accepted bool) {
		if from != nil {
			s.notifier.Notify(ctx, "ownership_offer_decided", []string{from.Email}, notify.Data{"Name": from.Name(), "Group": m.mg.Name, "To": o.To, "Accepted": accepted})
		}
	}
	switch decision {
	case "decline":
		if err := s.store.SetOwnershipOfferStatus(ctx, o.ID, store.StatusPending, store.StatusDenied); err != nil {
			s.back(w, r, back, "That offer is no longer open.", true)
			return
		}
		s.audit(r, "group.ownership_offer_declined", m.mg.Name, "from: "+o.From)
		tellFrom(false)
		s.back(w, r, back, "Offer declined.", false)
	case "accept":
		err := s.store.AcceptOwnershipOffer(ctx, o.ID)
		if errors.Is(err, store.ErrOfferStale) {
			_ = s.store.SetOwnershipOfferStatus(ctx, o.ID, store.StatusPending, store.StatusCancelled)
			s.back(w, r, back, "This offer is no longer valid: "+o.From+" no longer owns "+m.mg.Name+".", true)
			return
		}
		if err != nil {
			s.back(w, r, back, "That offer is no longer open.", true)
			return
		}
		s.audit(r, "group.ownership_transferred", m.mg.Name, o.From+" -> "+o.To)
		tellFrom(true)
		if owners, _ := s.store.Owners(ctx, m.mg.Name); len(owners) > 1 {
			var others []string
			for _, x := range owners {
				if x != o.To {
					others = append(others, x)
				}
			}
			s.notifier.Notify(ctx, "ownership_changed", s.emailsOf(ctx, m.dir, others), notify.Data{"Group": m.mg.Name, "By": se.Username, "Owners": strings.Join(owners, ", ")})
		}
		s.back(w, r, s.groupPath(m.mg.Name), "You now own "+m.mg.Name+".", false)
	default:
		s.back(w, r, back, "Unknown action.", true)
	}
}

// handBack turns an infra-group back into a managed-group with one user owner (admins only).
func (s *Server) handBack(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	ag := s.settings.Get("admin_group")
	if !m.mg.Infra || !m.isAdmin {
		s.fail(w, r, http.StatusForbidden, "Only members of "+ag+" can change who owns an infrastructure-group.")
		return
	}
	ctx := r.Context()
	name := strings.ToLower(strings.TrimSpace(r.PostFormValue("owner")))
	u, err := m.dir.GetUser(ctx, name)
	if name == "" || err != nil {
		s.back(w, r, back, "Name the user who will own it.", true)
		return
	}
	if err := s.store.SetInfra(ctx, m.mg.Name, false, u.Username); err != nil {
		s.back(w, r, back, "Something went wrong. Try again.", true)
		return
	}
	s.audit(r, "group.infra_handed_back", m.mg.Name, "owner: "+u.Username)
	s.notifier.Notify(ctx, "ownership_changed", s.emailsOf(ctx, m.dir, []string{u.Username}), notify.Data{"Group": m.mg.Name, "By": sessionFrom(r).Username, "Owners": u.Username})
	s.back(w, r, back, m.mg.Name+" is a managed-group again, owned by "+u.Username+".", false)
}

// requestInfra asks moderators and admins to turn the owner's managed-group into an infra-group.
func (s *Server) requestInfra(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if m.mg.Infra {
		s.back(w, r, back, "This is already an infrastructure-group.", true)
		return
	}
	if !m.isOwner {
		s.fail(w, r, http.StatusForbidden, "Only the group's owners can ask for that.")
		return
	}
	ctx := r.Context()
	if open, _ := s.store.ListInfraRequests(ctx, m.mg.Name, "", store.StatusPending, 1); len(open) > 0 {
		s.back(w, r, back, "A request for this group is already waiting.", true)
		return
	}
	se := sessionFrom(r)
	ir := &store.InfraRequest{GroupName: m.mg.Name, Requester: se.Username, Reason: cleanText(r.PostFormValue("reason"), 1000), Status: store.StatusPending}
	if err := s.store.CreateInfraRequest(ctx, ir); err != nil {
		s.back(w, r, back, "Something went wrong. Try again.", true)
		return
	}
	s.audit(r, "group.infra_requested", m.mg.Name, ir.Reason)
	s.notifier.Notify(ctx, "infra_request", s.staffEmails(ctx, m.dir, se.Username), notify.Data{
		"Group": m.mg.Name, "Requester": se.Username, "Reason": ir.Reason, "OwnerGroup": s.settings.Get("admin_group"), "Link": s.link("/mod/requests", nil)})
	s.back(w, r, back, "Request sent: moderators or "+s.settings.Get("admin_group")+" decide it.", false)
}

// cancelInfra withdraws your own pending infra request.
func (s *Server) cancelInfra(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	ir, err := s.store.GetInfraRequest(r.Context(), r.PathValue("id"))
	if err != nil || ir.GroupName != m.mg.Name || ir.Status != store.StatusPending {
		s.back(w, r, back, "That request is no longer waiting.", true)
		return
	}
	if ir.Requester != sessionFrom(r).Username {
		s.fail(w, r, http.StatusForbidden, "Only the person who asked can cancel the request.")
		return
	}
	if err := s.store.SetInfraRequestStatus(r.Context(), ir.ID, store.StatusPending, store.StatusCancelled, ir.Requester, ""); err != nil {
		s.back(w, r, back, "That request is no longer waiting.", true)
		return
	}
	s.audit(r, "group.infra_cancelled", m.mg.Name, "")
	s.back(w, r, back, "Request cancelled.", false)
}

// deleteGroup deletes a group: its owners only (admins for an infra-group).
func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	back := s.groupPath(m.mg.Name)
	if !m.owns() {
		msg := "Only the group's owners can delete it."
		if m.mg.Infra {
			msg = "Only members of " + s.settings.Get("admin_group") + " can delete an infrastructure-group."
		}
		s.fail(w, r, http.StatusForbidden, msg)
		return
	}
	if r.PostFormValue("confirm") != m.mg.Name {
		s.back(w, r, back, "Type the group name to confirm deleting it.", true)
		return
	}
	if m.group != nil {
		s.unpublish(r, m.dir, m.mg.Name)
		if err := m.dir.DeleteGroup(r.Context(), m.mg.Name); err != nil {
			s.back(w, r, back, userFacingGroup(err), true)
			return
		}
	}
	if err := s.store.RemoveManagedGroup(r.Context(), m.mg.Name); err != nil {
		s.back(w, r, back, "Deleted from the directory, but SAM's record could not be removed.", true)
		return
	}
	s.audit(r, "group.deleted", m.mg.Name, "")
	s.back(w, r, "/access", "Group "+m.mg.Name+" deleted.", false)
}

// releaseGroup stops managing a group; the directory group is kept (see canRelease).
func (s *Server) releaseGroup(w http.ResponseWriter, r *http.Request) {
	m, ok := s.loadManaged(w, r)
	if !ok {
		return
	}
	if !m.canRelease() {
		msg := "Only moderators can stop managing a group."
		if m.mg.Infra {
			msg = "Only members of " + s.settings.Get("admin_group") + " can stop managing an infrastructure-group."
		}
		s.fail(w, r, http.StatusForbidden, msg)
		return
	}
	if err := s.store.RemoveManagedGroup(r.Context(), m.mg.Name); err != nil {
		s.back(w, r, s.groupPath(m.mg.Name), "Something went wrong. Try again.", true)
		return
	}
	s.unpublish(r, m.dir, m.mg.Name) // a native-group is never published
	s.audit(r, "group.released", m.mg.Name, "no longer managed (directory group kept)")
	s.back(w, r, groupsHome(r), m.mg.Name+" is no longer managed here. The directory group was kept.", false)
}

// ---- group requests ----

func (s *Server) groupRequestForm(w http.ResponseWriter, r *http.Request) {
	p := s.page(w, r, "Request a group", "access")
	p.Data["AdminGroup"] = s.settings.Get("admin_group")
	p.Form = url.Values{}
	s.render(w, r, http.StatusOK, "group_request", p)
}

func (s *Server) groupRequest(w http.ResponseWriter, r *http.Request) {
	se := sessionFrom(r)
	p := s.page(w, r, "Request a group", "access")
	p.Data["AdminGroup"] = s.settings.Get("admin_group")
	p.Form = r.PostForm
	again := func(msg string) {
		p.Error = msg
		s.render(w, r, http.StatusUnprocessableEntity, "group_request", p)
	}
	req := &store.GroupRequest{
		Name:          strings.ToLower(strings.TrimSpace(r.PostFormValue("name"))),
		Description:   clean(r.PostFormValue("description"), 256),
		Justification: cleanText(r.PostFormValue("justification"), 2000),
		Requester:     se.Username,
		Status:        store.StatusPending,
		Infra:         r.PostFormValue("infra") != "",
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
		"Group": req.Name, "Requester": se.Username, "Description": req.Description, "Justification": req.Justification, "Infra": req.Infra,
		"Link": s.link("/mod/requests", nil),
	})
	s.back(w, r, "/access", "Your request for "+req.Name+" was sent to the moderators.", false)
}

func userFacingGroup(err error) string {
	if strings.Contains(err.Error(), "at least one member") {
		return "This directory requires a group to keep at least one member."
	}
	return userFacing(err)
}

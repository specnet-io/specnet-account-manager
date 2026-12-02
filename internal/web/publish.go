package web

import (
	"errors"
	"net/http"
	"sort"
	"strings"

	"github.com/specnet-io/specnet-account-manager/internal/directory"
)

// publishRow is a group on the published-groups tab.
type publishRow struct {
	groupRow
	Published bool
}

// modPublished is the published-groups tab: moderators choose which managed- and infra-groups the group library
// lists. Publishing nests the group in published_group, exactly as `ipa group-add-member --groups` would. Native
// groups can't be published. See DETAILS.md §Group library.
func (s *Server) modPublished(w http.ResponseWriter, r *http.Request) {
	p := s.page(w, r, "Published groups", "mod")
	p.Data["ModTab"] = "published"
	lib := s.settings.Get("published_group")
	p.Data["Library"] = lib
	p.Data["AdminGroup"] = s.settings.Get("admin_group")
	ctx := r.Context()
	managed, err := s.store.ListManagedGroups(ctx)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "Groups could not be loaded.")
		return
	}
	published, err := s.publishedGroups(r)
	if err != nil {
		p.Error = "The group library group could not be read from the directory."
	}
	if lib != "" && err == nil {
		if dir, derr := s.Dir(); derr == nil {
			if _, gerr := dir.GetGroup(ctx, lib); errors.Is(gerr, directory.ErrNotFound) {
				p.Data["Missing"] = true
			}
		}
	}
	isManaged := map[string]bool{}
	count := 0
	var rows []publishRow
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	for _, g := range managed {
		n := strings.ToLower(g.Name)
		if s.reserved(g.Name) {
			continue
		}
		isManaged[n] = true
		if published[n] {
			count++
		}
		if q != "" && !strings.Contains(n, q) {
			continue
		}
		rows = append(rows, publishRow{groupRow: groupRow{Name: g.Name, Owners: g.Owners, Managed: true, Infra: g.Infra}, Published: published[n]})
	}
	// published first, then by name
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Published && !rows[j].Published })
	// native groups nested in the library by hand: not listed in the library, offered for removal only
	var stray []string
	for n := range published {
		if !isManaged[n] {
			stray = append(stray, n)
		}
	}
	sort.Strings(stray)
	p.Data["Rows"] = rows
	p.Data["Stray"] = stray
	p.Data["Query"] = r.URL.Query().Get("q")
	p.Data["Count"] = count
	s.render(w, r, http.StatusOK, "mod_published", p)
}

// publishGroup nests (publish=1) or un-nests a group in the group library group.
func (s *Server) publishGroup(w http.ResponseWriter, r *http.Request) {
	const back = "/mod/published"
	name := strings.TrimSpace(r.PostFormValue("name"))
	publish := r.PostFormValue("publish") == "1"
	lib := s.settings.Get("published_group")
	if lib == "" {
		s.back(w, r, back, "No group library group is configured (published_group).", true)
		return
	}
	dir, err := s.Dir()
	if err != nil {
		s.back(w, r, back, "The directory is not configured.", true)
		return
	}
	ctx := r.Context()
	if publish {
		if s.reserved(name) {
			s.back(w, r, back, name+" is one of SAM's own groups and cannot be published.", true)
			return
		}
		mg, err := s.store.GetManagedGroup(ctx, name)
		if err != nil || mg == nil {
			s.back(w, r, back, name+" is a native-group: only managed- and infrastructure-groups can be published.", true)
			return
		}
		g, err := dir.GetGroup(ctx, mg.Name)
		if err != nil {
			s.back(w, r, back, "No directory group named "+mg.Name+".", true)
			return
		}
		if !s.manageable(g) {
			s.back(w, r, back, s.notManageableMsg(g), true)
			return
		}
		name = mg.Name
	}
	if publish {
		err = dir.AddSubgroup(ctx, lib, name)
	} else {
		err = dir.RemoveSubgroup(ctx, lib, name)
	}
	if errors.Is(err, directory.ErrNotFound) {
		s.back(w, r, back, "The group library group "+lib+" does not exist in the directory. Create it there first.", true)
		return
	}
	if err != nil {
		s.log.Warn("cannot change the group library", "group", name, "publish", publish, "err", err)
		s.back(w, r, back, userFacingGroup(err), true)
		return
	}
	if publish {
		s.audit(r, "group.published", name, "nested in "+lib)
		s.back(w, r, back, name+" is published in the group library.", false)
		return
	}
	s.audit(r, "group.unpublished", name, "removed from "+lib)
	s.back(w, r, back, name+" is no longer published.", false)
}

// unpublish takes a group out of the group library when SAM stops managing it (best effort): a native-group is
// never published.
func (s *Server) unpublish(r *http.Request, dir directory.Directory, name string) {
	lib := s.settings.Get("published_group")
	if lib == "" {
		return
	}
	published, err := s.publishedGroups(r)
	if err != nil || !published[strings.ToLower(name)] {
		return
	}
	if err := dir.RemoveSubgroup(r.Context(), lib, name); err != nil {
		s.log.Warn("cannot unpublish a group SAM stopped managing", "group", name, "err", err)
		return
	}
	s.audit(r, "group.unpublished", name, "removed from "+lib+" (no longer managed)")
}

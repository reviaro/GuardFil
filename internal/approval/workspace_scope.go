package approval

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/reviaro/guardfil/internal/policy"
	"github.com/reviaro/guardfil/internal/resource"
)

// WorkspaceScope is supplied only by the host launcher through the owner
// socket. Mount roots are filesystem-relative names: a bind alias and its
// source therefore describe the same storage, even under different views.
// Aliases record validated in-workspace symlink mappings captured at
// registration time so symlink-only privacy rules follow the underlying
// storage across overlapping views.
type WorkspaceScope struct {
	Mounts  []WorkspaceLocation `json:"mounts"`
	Aliases []WorkspaceAlias    `json:"aliases,omitempty"`
}
type WorkspaceLocation struct {
	Virtual    string `json:"virtual"`
	Filesystem string `json:"filesystem"`
	Root       string `json:"root"`
}
type WorkspaceAlias struct {
	Virtual   string `json:"virtual"`
	Target    string `json:"target"`
	Directory bool   `json:"directory,omitempty"`
}

const (
	maxWorkspaceMounts     = 256
	maxWorkspaceAliases    = 512
	maxWorkspaceScopes     = 1024
	maxAliasExpansionCount = 1024
	maxForwardAliasHops    = 40
)

var workspaceFilesystemPattern = regexp.MustCompile(`^[0-9a-f]{1,32}$`)

func validWorkspacePath(p string, allowRoot bool) bool {
	if len(p) == 0 || len(p) > 4096 || !utf8.ValidString(p) || strings.ContainsRune(p, 0) {
		return false
	}
	if p == "/workspace" {
		return allowRoot
	}
	return strings.HasPrefix(p, "/workspace/") && path.Clean(p) == p
}

func validDerivedPath(p string) bool {
	normalized, canonical, err := resource.NormalizeSelector(resource.Path, p)
	return err == nil && canonical && normalized == p
}

func hasCyclicAliases(aliases []WorkspaceAlias) bool {
	var dirAliases []WorkspaceAlias
	for _, a := range aliases {
		if a.Directory {
			dirAliases = append(dirAliases, a)
		}
	}
	n := len(dirAliases)
	if n == 0 {
		return false
	}
	adj := make([][]int, n)
	for i := range n {
		target := dirAliases[i].Target
		for j := range n {
			parent := path.Dir(dirAliases[j].Virtual)
			if beneath(target, parent) {
				adj[i] = append(adj[i], j)
			}
		}
	}
	const (
		unvisited = 0
		visiting  = 1
		done      = 2
	)
	state := make([]int, n)
	var dfs func(int) bool
	dfs = func(u int) bool {
		state[u] = visiting
		for _, v := range adj[u] {
			if state[v] == visiting || (state[v] == unvisited && dfs(v)) {
				return true
			}
		}
		state[u] = done
		return false
	}
	for i := range n {
		if state[i] == unvisited && dfs(i) {
			return true
		}
	}
	return false
}

func canonicalScope(in *WorkspaceScope) (*WorkspaceScope, string, error) {
	if in == nil {
		return nil, "", nil
	}
	if len(in.Mounts) == 0 || len(in.Mounts) > maxWorkspaceMounts {
		return nil, "", errors.New("workspace needs 1 to 256 mount mappings")
	}
	if len(in.Aliases) > maxWorkspaceAliases {
		return nil, "", errors.New("workspace exceeds 512 symlink alias mappings")
	}
	out := &WorkspaceScope{Mounts: append([]WorkspaceLocation(nil), in.Mounts...)}
	if len(in.Aliases) > 0 {
		out.Aliases = append([]WorkspaceAlias(nil), in.Aliases...)
	}
	seenMounts := map[string]bool{}
	for _, m := range out.Mounts {
		if !validWorkspacePath(m.Virtual, true) || len(m.Root) == 0 || len(m.Root) > 4096 || !utf8.ValidString(m.Root) || strings.ContainsRune(m.Root, 0) ||
			!path.IsAbs(m.Root) || path.Clean(m.Root) != m.Root ||
			!workspaceFilesystemPattern.MatchString(m.Filesystem) || seenMounts[m.Virtual] {
			return nil, "", errors.New("invalid workspace mount mapping")
		}
		seenMounts[m.Virtual] = true
	}
	if !seenMounts["/workspace"] {
		return nil, "", errors.New("workspace root mapping is required")
	}
	seenAliases := map[string]bool{}
	for _, a := range out.Aliases {
		if !validWorkspacePath(a.Virtual, false) || !validWorkspacePath(a.Target, true) ||
			a.Virtual == a.Target || seenAliases[a.Virtual] || seenMounts[a.Virtual] {
			return nil, "", errors.New("invalid workspace symlink alias mapping")
		}
		seenAliases[a.Virtual] = true
	}
	for i, a := range out.Aliases {
		for _, m := range out.Mounts {
			if beneath(a.Virtual, m.Virtual) {
				return nil, "", errors.New("invalid workspace symlink alias mapping")
			}
		}
		for j, b := range out.Aliases {
			if i != j && beneath(a.Virtual, b.Virtual) {
				return nil, "", errors.New("invalid workspace symlink alias mapping")
			}
			if beneath(a.Virtual, b.Target) {
				return nil, "", errors.New("invalid workspace symlink alias mapping")
			}
		}
	}
	if hasCyclicAliases(out.Aliases) {
		return nil, "", errors.New("cyclic workspace symlink alias mapping")
	}
	sort.Slice(out.Mounts, func(i, j int) bool { return out.Mounts[i].Virtual < out.Mounts[j].Virtual })
	sort.Slice(out.Aliases, func(i, j int) bool { return out.Aliases[i].Virtual < out.Aliases[j].Virtual })
	encoded, _ := json.Marshal(out)
	return out, string(encoded), nil
}

func beneath(root, name string) bool {
	return name == root || (root == "/" && strings.HasPrefix(name, "/")) || strings.HasPrefix(name, root+"/")
}

func scopesOverlap(a, b *WorkspaceScope) bool {
	if a == nil || b == nil {
		return true
	} // legacy/unbound views cannot prove disjointness
	for _, x := range a.Mounts {
		for _, y := range b.Mounts {
			if x.Filesystem == y.Filesystem && (beneath(x.Root, y.Root) || beneath(y.Root, x.Root)) {
				return true
			}
		}
	}
	return false
}

func (w *WorkspaceScope) physical(name string) (string, string, bool) {
	if w == nil {
		return "", "", false
	}
	var best *WorkspaceLocation
	for i := range w.Mounts {
		m := &w.Mounts[i]
		if beneath(m.Virtual, name) && (best == nil || len(m.Virtual) > len(best.Virtual)) {
			best = m
		}
	}
	if best == nil {
		return "", "", false
	}
	return best.Filesystem, path.Join(best.Root, strings.TrimPrefix(name, best.Virtual)), true
}

func (w *WorkspaceScope) resolveForward(name string) ([]string, bool) {
	if w == nil || len(w.Aliases) == 0 {
		return nil, true
	}
	matchAlias := func(cur string) (WorkspaceAlias, bool) {
		for _, a := range w.Aliases {
			if cur == a.Virtual || (a.Directory && beneath(a.Virtual, cur)) {
				return a, true
			}
		}
		return WorkspaceAlias{}, false
	}
	cur := name
	seen := map[string]bool{cur: true}
	var out []string
	for range maxForwardAliasHops {
		a, ok := matchAlias(cur)
		if !ok {
			return out, true
		}
		next := a.Target
		if cur != a.Virtual {
			next = path.Join(a.Target, strings.TrimPrefix(cur, a.Virtual))
		}
		if !validDerivedPath(next) || seen[next] {
			return nil, false
		}
		seen[next] = true
		out = append(out, next)
		cur = next
	}
	if _, stillMatches := matchAlias(cur); stillMatches {
		return nil, false
	}
	return out, true
}

func expandAliasesMatch(aliases []WorkspaceAlias, seeds []string, match func(string) bool, onOverflow bool) bool {
	seen := make(map[string]bool, len(seeds))
	queue := make([]string, 0, len(seeds))
	for _, s := range seeds {
		if !seen[s] {
			if len(seen) >= maxAliasExpansionCount {
				return onOverflow
			}
			seen[s] = true
			queue = append(queue, s)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, a := range aliases {
			var derived string
			switch {
			case cur == a.Target:
				derived = a.Virtual
			case a.Directory && beneath(a.Target, cur):
				derived = path.Join(a.Virtual, strings.TrimPrefix(cur, a.Target))
			default:
				continue
			}
			if !validDerivedPath(derived) {
				return onOverflow
			}
			if match(derived) {
				return true
			}
			if !seen[derived] {
				if len(seen) >= maxAliasExpansionCount {
					return onOverflow
				}
				seen[derived] = true
				queue = append(queue, derived)
			}
		}
	}
	return false
}

func (w *WorkspaceScope) matchesLocalOnly(snapshot policy.Snapshot, volume, physical string, onOverflow bool) bool {
	var seeds []string
	seen := map[string]bool{}
	for _, mount := range w.Mounts {
		if mount.Filesystem != volume || !beneath(mount.Root, physical) {
			continue
		}
		virtual := path.Join(mount.Virtual, strings.TrimPrefix(physical, mount.Root))
		// A child mount may hide this location in that view.
		v, p, ok := w.physical(virtual)
		if !ok || v != volume || p != physical {
			continue
		}
		if !validDerivedPath(virtual) {
			return onOverflow
		}
		if snapshot.LocalOnly(virtual) {
			return true
		}
		if !seen[virtual] {
			seen[virtual] = true
			seeds = append(seeds, virtual)
		}
	}
	if len(seeds) == 0 || len(w.Aliases) == 0 {
		return false
	}
	return expandAliasesMatch(w.Aliases, seeds, snapshot.LocalOnly, onOverflow)
}

func (s *Service) localOnlyForRead(snapshot policy.Snapshot, scope *WorkspaceScope, name string) bool {
	return s.localOnlyPath(snapshot, scope, name, true)
}

func (s *Service) localOnlyForWrite(snapshot policy.Snapshot, scope *WorkspaceScope, name string) bool {
	return s.localOnlyPath(snapshot, scope, name, false)
}

func (s *Service) localOnlyPath(snapshot policy.Snapshot, scope *WorkspaceScope, name string, isRead bool) bool {
	if snapshot.PrivacyVersion() == "" {
		return false
	}
	if snapshot.LocalOnly(name) {
		return true
	}
	if !validDerivedPath(name) {
		return isRead
	}
	if scope == nil {
		return false
	}
	candidates := []string{name}
	if isRead && len(scope.Aliases) > 0 {
		resolved, ok := scope.resolveForward(name)
		if !ok {
			return true
		}
		for _, r := range resolved {
			if snapshot.LocalOnly(r) {
				return true
			}
			candidates = append(candidates, r)
		}
	}
	type physKey struct{ volume, physical string }
	var coords []physKey
	seenCoords := map[physKey]bool{}
	for _, c := range candidates {
		volume, physical, ok := scope.physical(c)
		if !ok {
			continue
		}
		k := physKey{volume, physical}
		if !seenCoords[k] {
			seenCoords[k] = true
			coords = append(coords, k)
		}
	}
	if len(coords) == 0 {
		return false
	}
	s.scopeMu.RLock()
	defer s.scopeMu.RUnlock()
	for _, known := range s.workspaceScopes {
		for _, coord := range coords {
			if known.matchesLocalOnly(snapshot, coord.volume, coord.physical, isRead) {
				return true
			}
		}
	}
	return false
}

// ConfigureWorkspacePrivacyStore loads host mappings retained across sessions
// and service restarts. Deleting a session must not declassify its output.
// Call once during startup, before serving owner or agent requests.
func (s *Service) ConfigureWorkspacePrivacyStore(stateDir string) error {
	s.scopeStore = filepath.Join(stateDir, "workspace-privacy.json")
	f, err := openNoFollow(s.scopeStore)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 16<<20+1))
	if err != nil || len(raw) > 16<<20 {
		return errors.New("workspace privacy store is unreadable or too large")
	}
	var scopes []WorkspaceScope
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&scopes) != nil || len(scopes) > maxWorkspaceScopes {
		return errors.New("invalid workspace privacy store")
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("invalid trailing workspace privacy data")
	}
	for _, scope := range scopes {
		value, key, err := canonicalScope(&scope)
		if err != nil {
			return err
		}
		s.workspaceScopes[key] = value
	}
	return nil
}

// Called while sessionMu is held, before the new session can read anything.
func (s *Service) registerWorkspace(in *WorkspaceScope) (*WorkspaceScope, error) {
	scope, key, err := canonicalScope(in)
	if err != nil || scope == nil {
		return scope, err
	}
	s.scopeMu.Lock()
	if previous := s.workspaceScopes[key]; previous != nil {
		s.scopeMu.Unlock()
		return previous, nil
	}
	if len(s.workspaceScopes) >= maxWorkspaceScopes {
		s.scopeMu.Unlock()
		return nil, errors.New("workspace privacy mapping limit reached")
	}
	if s.scopeStore != "" {
		keys := make([]string, 0, len(s.workspaceScopes)+1)
		for k := range s.workspaceScopes {
			keys = append(keys, k)
		}
		keys = append(keys, key)
		sort.Strings(keys)
		raw := []byte("[" + strings.Join(keys, ",") + "]\n")
		if len(raw) > 16<<20 {
			s.scopeMu.Unlock()
			return nil, errors.New("workspace privacy mapping store is full")
		}
		file, err := os.CreateTemp(filepath.Dir(s.scopeStore), ".workspace-privacy-*")
		if err == nil {
			name := file.Name()
			_, err = file.Write(raw)
			if err == nil {
				err = file.Sync()
			}
			closeErr := file.Close()
			if err == nil {
				err = closeErr
			}
			if err == nil {
				err = os.Rename(name, s.scopeStore)
			}
			os.Remove(name)
			if err == nil {
				var dir *os.File
				dir, err = os.Open(filepath.Dir(s.scopeStore))
				if err == nil {
					err = dir.Sync()
					dir.Close()
				}
			}
		}
		if err != nil {
			s.scopeMu.Unlock()
			return nil, err
		}
	}
	s.workspaceScopes[key] = scope
	s.scopeMu.Unlock()
	// A new view can give an already-read object a newly protected name.
	// Conservatively retain it locally in every session that has read data.
	snapshot, err := policy.Compile(s.Policy())
	if err != nil {
		return nil, err
	}
	if snapshot.PrivacyVersion() != "" {
		for _, sess := range s.sessions {
			sess.access.mu.Lock()
			if sess.access.hasRead && scopesOverlap(scope, sess.access.scope) {
				sess.access.localOnly = true
			}
			sess.access.mu.Unlock()
		}
	}
	return scope, nil
}

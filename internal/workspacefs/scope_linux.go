package workspacefs

import (
	"context"
	"errors"
	"path"
	"path/filepath"
	"sort"
	"unicode/utf8"

	"github.com/reviaro/guardfil/internal/approval"
)

const (
	maxScopeAliases  = 512
	maxScopeWalkDirs = 16384
)

// DescribeAliases captures bounded validated in-workspace symlink aliases for
// source under the shared workspace namespace coordinator lock.
func DescribeAliases(ctx context.Context, source, virtual string) ([]approval.WorkspaceAlias, error) {
	resolved, err := filepath.EvalSymlinks(source)
	if err != nil {
		return nil, err
	}
	resolved, err = filepath.Abs(resolved)
	if err != nil {
		return nil, err
	}
	w, err := New(resolved, virtual, func(context.Context, bool, ...string) error {
		return errors.New("alias inspection does not authorize IO")
	})
	if err != nil {
		return nil, err
	}
	defer w.Close()
	return w.Aliases(ctx)
}

// Aliases captures this pinned workspace's bounded validated in-workspace
// symlink aliases under the shared namespace lock.
func (w *Workspace) Aliases(ctx context.Context) ([]approval.WorkspaceAlias, error) {
	if err := w.lock(ctx, false); err != nil {
		return nil, err
	}
	defer w.unlock()

	// Enforce maxScopeAliases during the bounded walk before cycle analysis.
	syms, err := w.scanSymlinksBounded(ctx, maxScopeWalkDirs, maxScopeAliases, true)
	if err != nil {
		return nil, err
	}
	cyclic := findCyclicSymlinks(syms)
	aliases := []approval.WorkspaceAlias{}
	for _, s := range syms {
		if cyclic[s.link] {
			continue
		}
		targetRel := s.resolved
		isDir := s.resolvedDir
		if s.dangling != "" {
			targetRel = path.Join(s.resolved, s.dangling)
			isDir = true
		}
		linkVirtual := path.Join(w.virtual, s.link)
		targetVirtual := path.Join(w.virtual, targetRel)
		if !utf8.ValidString(linkVirtual) || !utf8.ValidString(targetVirtual) {
			return nil, errors.New("workspace symlink alias is not valid UTF-8")
		}
		if len(linkVirtual) > 4096 || len(targetVirtual) > 4096 {
			return nil, errors.New("workspace symlink alias exceeds 4096 bytes")
		}
		if targetVirtual == linkVirtual {
			continue
		}
		aliases = append(aliases, approval.WorkspaceAlias{
			Virtual:   linkVirtual,
			Target:    targetVirtual,
			Directory: isDir,
		})
	}
	sort.Slice(aliases, func(i, j int) bool { return aliases[i].Virtual < aliases[j].Virtual })
	return aliases, nil
}

package approval

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/reviaro/guardfil/internal/policy"
)

func TestPrivacyFollowsStorageAcrossWorkspaceRootsAndRestart(t *testing.T) {
	pol := strings.Replace(fileAskPolicy, "require_approval", "allow", 1)
	pol = strings.Replace(pol, "rules:", "local_only_paths: [/workspace/private/**]\nrules:", 1)
	state := t.TempDir()
	newService := func() *Service {
		t.Helper()
		s, err := NewService([]byte(pol), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ConfigureWorkspacePrivacyStore(state); err != nil {
			t.Fatal(err)
		}
		s.SetApprovalSocket(filepath.Join(shortTempDir(t), "approval.sock"))
		t.Cleanup(s.Close)
		return s
	}
	s := newService()
	parent := &WorkspaceScope{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project"}}}
	first, err := s.createWorkspaceSession("", true, parent)
	if err != nil {
		t.Fatal(err)
	}
	child := &WorkspaceScope{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project/private"}}}
	second, err := s.createWorkspaceSession("", true, child)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckCloudSession(second.Session); err != nil {
		t.Fatal(err)
	}
	read := `{"kind":"file_read","paths":["/workspace/report"]}`
	if out := ask(t, second.ApprovalSocket, read); out.Effect != "ALLOW" {
		t.Fatal(out)
	}
	if !errors.Is(s.CheckCloudSession(second.Session), ErrLocalOnly) {
		t.Fatal("child workspace stripped the private path prefix")
	}
	if out := ask(t, second.ApprovalSocket, `{"kind":"file_write","changes":[{"path":"/workspace/encoded","change":"add"}]}`); out.Effect != "ALLOW" {
		t.Fatalf("private physical output was not recognized: %+v", out)
	}
	// The parent need not read the data first. Classification comes from
	// owner-bound storage mappings, not a prior encounter with its contents.
	if err := s.CheckCloudSession(first.Session); err != nil {
		t.Fatal(err)
	}
	if err := s.deleteSession(first.Session); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s = newService()
	second, err = s.createWorkspaceSession("", true, child)
	if err != nil {
		t.Fatal(err)
	}
	if out := ask(t, second.ApprovalSocket, read); out.Effect != "ALLOW" {
		t.Fatal(out)
	}
	if !errors.Is(s.CheckCloudSession(second.Session), ErrLocalOnly) {
		t.Fatal("service restart forgot the original private location")
	}
}

func TestPrivacyAcrossBindMappingsAndMountShadowing(t *testing.T) {
	pol := strings.Replace(fileAskPolicy, "require_approval", "allow", 1)
	pol = strings.Replace(pol, "rules:", "local_only_paths: [/workspace/private/**]\nrules:", 1)
	s, err := NewService([]byte(pol), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetApprovalSocket(filepath.Join(shortTempDir(t), "approval.sock"))
	for _, scope := range []*WorkspaceScope{
		{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "a", Root: "/project"}, {Virtual: "/workspace/private", Filesystem: "b", Root: "/secrets"}}},
		{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "a", Root: "/second"}, {Virtual: "/workspace/alias", Filesystem: "b", Root: "/secrets"}}},
	} {
		info, err := s.createWorkspaceSession("", true, scope)
		if err != nil {
			t.Fatal(err)
		}
		if len(scope.Mounts) > 1 && scope.Mounts[1].Virtual == "/workspace/alias" {
			if out := ask(t, info.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/alias/key"]}`); out.Effect != "ALLOW" {
				t.Fatal(out)
			}
			if !errors.Is(s.CheckCloudSession(info.Session), ErrLocalOnly) {
				t.Fatal("bind alias bypassed storage privacy")
			}
		}
	}
	// The underlying directory hidden by /workspace/private's mount is a
	// different object and must not be confused with the mounted volume.
	snapshot, err := policy.Compile([]byte(pol))
	if err != nil {
		t.Fatal(err)
	}
	public := &WorkspaceScope{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "a", Root: "/project/private"}}}
	if s.localOnlyForRead(snapshot, public, "/workspace/file") {
		t.Fatal("shadowed storage was confused with the mounted private volume")
	}
}

func TestNewWorkspaceMappingRetainsOverlappingReadSessionsLocally(t *testing.T) {
	pol := strings.Replace(fileAskPolicy, "require_approval", "allow", 1)
	pol = strings.Replace(pol, "rules:", "local_only_paths: [/workspace/private/**]\nrules:", 1)
	s, err := NewService([]byte(pol), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetApprovalSocket(filepath.Join(shortTempDir(t), "approval.sock"))
	create := func(root string) SessionInfo {
		t.Helper()
		info, err := s.createWorkspaceSession("", true, &WorkspaceScope{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "a", Root: root}}})
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	overlap, disjoint := create("/project/private"), create("/elsewhere")
	for _, info := range []SessionInfo{overlap, disjoint} {
		if out := ask(t, info.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/report"]}`); out.Effect != "ALLOW" {
			t.Fatal(out)
		}
		if err := s.CheckCloudSession(info.Session); err != nil {
			t.Fatal(err)
		}
	}
	create("/project")
	if !errors.Is(s.CheckCloudSession(overlap.Session), ErrLocalOnly) {
		t.Fatal("new protected name did not retain previously read data locally")
	}
	if err := s.CheckCloudSession(disjoint.Session); err != nil {
		t.Fatalf("disjoint session blocked: %v", err)
	}
}

func TestOverlappingWorkspaceRealPathRuleProtectsTargetOnly(t *testing.T) {
	pol := strings.Replace(fileAskPolicy, "require_approval", "allow", 1)
	pol = strings.Replace(pol, "rules:", "local_only_paths: [/workspace/reports/**, /workspace/team/private/**]\nrules:", 1)
	s, err := NewService([]byte(pol), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetApprovalSocket(filepath.Join(shortTempDir(t), "approval.sock"))

	parent := &WorkspaceScope{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project"}}}
	child := &WorkspaceScope{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project/team"}}}
	if _, err := s.createWorkspaceSession("", true, parent); err != nil {
		t.Fatal(err)
	}
	narrow, err := s.createWorkspaceSession("", true, child)
	if err != nil {
		t.Fatal(err)
	}
	if out := ask(t, narrow.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/public/readme.txt"]}`); out.Effect != "ALLOW" {
		t.Fatalf("unrelated file read failed: %+v", out)
	}
	if err := s.CheckCloudSession(narrow.Session); err != nil {
		t.Fatalf("unrelated file in narrower workspace blocked cloud: %v", err)
	}
	if out := ask(t, narrow.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/private/secret.txt"]}`); out.Effect != "ALLOW" {
		t.Fatalf("target file read failed: %+v", out)
	}
	if err := s.CheckCloudSession(narrow.Session); !errors.Is(err, ErrLocalOnly) {
		t.Fatalf("expected ErrLocalOnly for classified target in narrower workspace, got %v", err)
	}
}

func TestOverlappingWorkspaceSymlinkOnlyRulePersistsAcrossDeleteAndRestart(t *testing.T) {
	pol := strings.Replace(fileAskPolicy, "require_approval", "allow", 1)
	pol = strings.Replace(pol, "rules:", "local_only_paths: [/workspace/reports/**]\nrules:", 1)
	state := t.TempDir()
	newService := func() *Service {
		t.Helper()
		s, err := NewService([]byte(pol), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ConfigureWorkspacePrivacyStore(state); err != nil {
			t.Fatal(err)
		}
		s.SetApprovalSocket(filepath.Join(shortTempDir(t), "approval.sock"))
		t.Cleanup(s.Close)
		return s
	}

	s := newService()
	parent := &WorkspaceScope{
		Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project"}},
		Aliases: []WorkspaceAlias{{
			Virtual:   "/workspace/reports",
			Target:    "/workspace/team/private",
			Directory: true,
		}},
	}
	first, err := s.createWorkspaceSession("", true, parent)
	if err != nil {
		t.Fatal(err)
	}
	child := &WorkspaceScope{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project/team"}}}
	narrow, err := s.createWorkspaceSession("", true, child)
	if err != nil {
		t.Fatal(err)
	}
	// Unrelated file and prefix-similar sibling stay cloud eligible.
	for _, p := range []string{"/workspace/public/readme.txt", "/workspace/private2/secret.txt"} {
		if out := ask(t, narrow.ApprovalSocket, `{"kind":"file_read","paths":["`+p+`"]}`); out.Effect != "ALLOW" {
			t.Fatalf("read %s failed: %+v", p, out)
		}
		if err := s.CheckCloudSession(narrow.Session); err != nil {
			t.Fatalf("unrelated file %s blocked cloud: %v", p, err)
		}
	}
	// Sibling workspace on different root stays isolated.
	sibling, err := s.createWorkspaceSession("", true, &WorkspaceScope{
		Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/other/team"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if out := ask(t, sibling.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/private/secret.txt"]}`); out.Effect != "ALLOW" {
		t.Fatalf("sibling read failed: %+v", out)
	}
	if err := s.CheckCloudSession(sibling.Session); err != nil {
		t.Fatalf("sibling workspace blocked cloud: %v", err)
	}
	// Direct read of symlink target in narrower view becomes sticky ErrLocalOnly.
	if out := ask(t, narrow.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/private/secret.txt"]}`); out.Effect != "ALLOW" {
		t.Fatalf("target read failed: %+v", out)
	}
	if err := s.CheckCloudSession(narrow.Session); !errors.Is(err, ErrLocalOnly) {
		t.Fatalf("expected ErrLocalOnly for alias-only rule in narrower workspace, got %v", err)
	}
	// Private output restrictions still confine writes to local-only paths.
	if out := ask(t, narrow.ApprovalSocket, `{"kind":"file_write","changes":[{"path":"/workspace/public/leaked.txt","change":"add"}]}`); out.Effect != "BLOCK" {
		t.Fatalf("private output escaped to public path: %+v", out)
	}
	if out := ask(t, narrow.ApprovalSocket, `{"kind":"file_write","changes":[{"path":"/workspace/private/encoded.txt","change":"add"}]}`); out.Effect != "ALLOW" {
		t.Fatalf("private output under alias target was blocked: %+v", out)
	}
	// Parent session never read anything and stays cloud eligible.
	if err := s.CheckCloudSession(first.Session); err != nil {
		t.Fatalf("unread parent session blocked: %v", err)
	}
	// Delete parent session and restart service; alias-only control must persist.
	if err := s.deleteSession(first.Session); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s = newService()
	afterRestart, err := s.createWorkspaceSession("", true, child)
	if err != nil {
		t.Fatal(err)
	}
	if out := ask(t, afterRestart.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/public/readme.txt"]}`); out.Effect != "ALLOW" {
		t.Fatal(out)
	}
	if err := s.CheckCloudSession(afterRestart.Session); err != nil {
		t.Fatalf("unrelated file blocked cloud after restart: %v", err)
	}
	if out := ask(t, afterRestart.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/private/sub/deep.txt"]}`); out.Effect != "ALLOW" {
		t.Fatal(out)
	}
	if err := s.CheckCloudSession(afterRestart.Session); !errors.Is(err, ErrLocalOnly) {
		t.Fatalf("service restart forgot symlink alias classification: %v", err)
	}
}

func TestReregisteredAliasRetainsOldAndNewTargetsAcrossRestart(t *testing.T) {
	pol := strings.Replace(fileAskPolicy, "require_approval", "allow", 1)
	pol = strings.Replace(pol, "rules:", "local_only_paths: [/workspace/reports/**]\nrules:", 1)
	state := t.TempDir()
	newService := func() *Service {
		t.Helper()
		s, err := NewService([]byte(pol), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.ConfigureWorkspacePrivacyStore(state); err != nil {
			t.Fatal(err)
		}
		s.SetApprovalSocket(filepath.Join(shortTempDir(t), "approval.sock"))
		t.Cleanup(s.Close)
		return s
	}

	s := newService()
	parentOld := &WorkspaceScope{
		Mounts:  []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project"}},
		Aliases: []WorkspaceAlias{{Virtual: "/workspace/reports", Target: "/workspace/team/private", Directory: true}},
	}
	parentNew := &WorkspaceScope{
		Mounts:  []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project"}},
		Aliases: []WorkspaceAlias{{Virtual: "/workspace/reports", Target: "/workspace/team/archive", Directory: true}},
	}
	if _, err := s.createWorkspaceSession("", true, parentOld); err != nil {
		t.Fatal(err)
	}
	if _, err := s.createWorkspaceSession("", true, parentNew); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s = newService()
	child := &WorkspaceScope{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project/team"}}}

	// Unrelated control remains cloud eligible.
	ctrl, err := s.createWorkspaceSession("", true, child)
	if err != nil {
		t.Fatal(err)
	}
	if out := ask(t, ctrl.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/public/readme.txt"]}`); out.Effect != "ALLOW" {
		t.Fatal(out)
	}
	if err := s.CheckCloudSession(ctrl.Session); err != nil {
		t.Fatalf("unrelated file blocked cloud after alias re-registration: %v", err)
	}

	// Both old and new alias targets stay classified across restart.
	for _, target := range []string{"/workspace/private/secret.txt", "/workspace/archive/new.txt"} {
		sess, err := s.createWorkspaceSession("", true, child)
		if err != nil {
			t.Fatal(err)
		}
		if out := ask(t, sess.ApprovalSocket, `{"kind":"file_read","paths":["`+target+`"]}`); out.Effect != "ALLOW" {
			t.Fatal(out)
		}
		if err := s.CheckCloudSession(sess.Session); !errors.Is(err, ErrLocalOnly) {
			t.Fatalf("expected ErrLocalOnly for %s after re-registration and restart, got %v", target, err)
		}
	}
}

func TestWorkspaceAliasFilesChainsMountShadowingPolicyChangesAndOrder(t *testing.T) {
	base := strings.Replace(fileAskPolicy, "require_approval", "allow", 1)

	t.Run("file_and_chain_aliases", func(t *testing.T) {
		pol := strings.Replace(base, "rules:", "local_only_paths: [/workspace/link1/link2/**, /workspace/dirlink/filelink]\nrules:", 1)
		s, err := NewService([]byte(pol), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.SetApprovalSocket(filepath.Join(shortTempDir(t), "approval.sock"))

		parent := &WorkspaceScope{
			Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "a", Root: "/project"}},
			Aliases: []WorkspaceAlias{
				{Virtual: "/workspace/link1", Target: "/workspace/dirA", Directory: true},
				{Virtual: "/workspace/dirA/link2", Target: "/workspace/team/private", Directory: true},
				{Virtual: "/workspace/dirlink", Target: "/workspace/dirB", Directory: true},
				{Virtual: "/workspace/dirB/filelink", Target: "/workspace/team/single/secret.txt", Directory: false},
			},
		}
		if _, err := s.createWorkspaceSession("", true, parent); err != nil {
			t.Fatal(err)
		}
		narrow := &WorkspaceScope{Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "a", Root: "/project/team"}}}

		sessDir, err := s.createWorkspaceSession("", true, narrow)
		if err != nil {
			t.Fatal(err)
		}
		if out := ask(t, sessDir.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/single/other.txt"]}`); out.Effect != "ALLOW" {
			t.Fatal(out)
		}
		if err := s.CheckCloudSession(sessDir.Session); err != nil {
			t.Fatalf("sibling file next to file-symlink target blocked cloud: %v", err)
		}
		if out := ask(t, sessDir.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/private/nested/secret.txt"]}`); out.Effect != "ALLOW" {
			t.Fatal(out)
		}
		if err := s.CheckCloudSession(sessDir.Session); !errors.Is(err, ErrLocalOnly) {
			t.Fatalf("chained dir symlink did not protect target: %v", err)
		}

		sessFile, err := s.createWorkspaceSession("", true, narrow)
		if err != nil {
			t.Fatal(err)
		}
		if out := ask(t, sessFile.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/single/secret.txt"]}`); out.Effect != "ALLOW" {
			t.Fatal(out)
		}
		if err := s.CheckCloudSession(sessFile.Session); !errors.Is(err, ErrLocalOnly) {
			t.Fatalf("chained dir+file symlink did not protect exact file target: %v", err)
		}
	})

	t.Run("nested_mount_and_shadowing_through_alias", func(t *testing.T) {
		pol := strings.Replace(base, "rules:", "local_only_paths: [/workspace/reports/**]\nrules:", 1)
		s, err := NewService([]byte(pol), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.SetApprovalSocket(filepath.Join(shortTempDir(t), "approval.sock"))

		parent := &WorkspaceScope{
			Mounts: []WorkspaceLocation{
				{Virtual: "/workspace", Filesystem: "a", Root: "/project"},
				{Virtual: "/workspace/team/private/vault", Filesystem: "c", Root: "/vault"},
			},
			Aliases: []WorkspaceAlias{
				{Virtual: "/workspace/reports", Target: "/workspace/team/private", Directory: true},
			},
		}
		if _, err := s.createWorkspaceSession("", true, parent); err != nil {
			t.Fatal(err)
		}
		// Mounted vault beneath the alias target must be protected.
		vaultSess, err := s.createWorkspaceSession("", true, &WorkspaceScope{
			Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "c", Root: "/vault"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if out := ask(t, vaultSess.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/key"]}`); out.Effect != "ALLOW" {
			t.Fatal(out)
		}
		if err := s.CheckCloudSession(vaultSess.Session); !errors.Is(err, ErrLocalOnly) {
			t.Fatalf("nested mount under alias target was not protected: %v", err)
		}
		// Shadowed underlying directory hidden by mount c must NOT be classified.
		snapshot, err := policy.Compile([]byte(pol))
		if err != nil {
			t.Fatal(err)
		}
		shadowed := &WorkspaceScope{
			Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "a", Root: "/project/team/private/vault"}},
		}
		if s.localOnlyForRead(snapshot, shadowed, "/workspace/hidden") {
			t.Fatal("shadowed storage beneath nested mount was confused with mounted volume through alias")
		}
	})

	t.Run("policy_change_and_registration_order", func(t *testing.T) {
		// Start with no local_only_paths; register parent with alias first.
		s, err := NewService([]byte(base), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		s.SetApprovalSocket(filepath.Join(shortTempDir(t), "approval.sock"))

		parent := &WorkspaceScope{
			Mounts:  []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "a", Root: "/project"}},
			Aliases: []WorkspaceAlias{{Virtual: "/workspace/reports", Target: "/workspace/team/private", Directory: true}},
		}
		if _, err := s.createWorkspaceSession("", true, parent); err != nil {
			t.Fatal(err)
		}
		// Now add the alias-only classification via live policy update.
		pol := strings.Replace(base, "rules:", "local_only_paths: [/workspace/reports/**]\nrules:", 1)
		if _, err := s.SetPolicy([]byte(pol)); err != nil {
			t.Fatal(err)
		}
		narrow, err := s.createWorkspaceSession("", true, &WorkspaceScope{
			Mounts:  []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "a", Root: "/project/team"}},
			Aliases: []WorkspaceAlias{{Virtual: "/workspace/shortcut", Target: "/workspace/private", Directory: true}},
		})
		if err != nil {
			t.Fatal(err)
		}
		// Direct read through narrower workspace's own forward alias engages privacy.
		if out := ask(t, narrow.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/shortcut/secret.txt"]}`); out.Effect != "ALLOW" {
			t.Fatal(out)
		}
		if err := s.CheckCloudSession(narrow.Session); !errors.Is(err, ErrLocalOnly) {
			t.Fatalf("forward alias read after policy change did not engage ErrLocalOnly: %v", err)
		}
		// Writes do not trust unclassified forward aliases (stale-retarget protection).
		if out := ask(t, narrow.ApprovalSocket, `{"kind":"file_write","changes":[{"path":"/workspace/shortcut/out.txt","change":"add"}]}`); out.Effect != "BLOCK" {
			t.Fatalf("write through unclassified forward alias was not blocked: %+v", out)
		}
	})
}

func TestWorkspaceAliasValidationLimitsAndLegacyStore(t *testing.T) {
	pol := strings.Replace(fileAskPolicy, "require_approval", "allow", 1)
	pol = strings.Replace(pol, "rules:", "local_only_paths: [/workspace/reports/**]\nrules:", 1)

	// Legacy workspace-privacy.json without aliases must still load cleanly.
	state := t.TempDir()
	legacy := `[{"mounts":[{"virtual":"/workspace","filesystem":"abc","root":"/project"}]}]` + "\n"
	if err := os.WriteFile(filepath.Join(state, "workspace-privacy.json"), []byte(legacy), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := NewService([]byte(pol), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.ConfigureWorkspacePrivacyStore(state); err != nil {
		t.Fatalf("legacy workspace-privacy.json failed to load: %v", err)
	}
	if len(s.workspaceScopes) != 1 {
		t.Fatalf("expected 1 legacy scope loaded, got %d", len(s.workspaceScopes))
	}

	baseMount := []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project"}}
	invalid := []struct {
		name  string
		scope WorkspaceScope
	}{
		{"virtual_root", WorkspaceScope{Mounts: baseMount, Aliases: []WorkspaceAlias{{Virtual: "/workspace", Target: "/workspace/a", Directory: true}}}},
		{"target_outside", WorkspaceScope{Mounts: baseMount, Aliases: []WorkspaceAlias{{Virtual: "/workspace/a", Target: "/etc/passwd"}}}},
		{"non_canonical", WorkspaceScope{Mounts: baseMount, Aliases: []WorkspaceAlias{{Virtual: "/workspace/a/../b", Target: "/workspace/c"}}}},
		{"same_path", WorkspaceScope{Mounts: baseMount, Aliases: []WorkspaceAlias{{Virtual: "/workspace/a", Target: "/workspace/a"}}}},
		{"dup_virtual", WorkspaceScope{Mounts: baseMount, Aliases: []WorkspaceAlias{{Virtual: "/workspace/a", Target: "/workspace/b"}, {Virtual: "/workspace/a", Target: "/workspace/c"}}}},
		{"alias_at_mount", WorkspaceScope{
			Mounts:  []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project"}, {Virtual: "/workspace/m", Filesystem: "def", Root: "/m"}},
			Aliases: []WorkspaceAlias{{Virtual: "/workspace/m", Target: "/workspace/x", Directory: true}},
		}},
		{"mount_under_alias", WorkspaceScope{
			Mounts:  []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project"}, {Virtual: "/workspace/a/m", Filesystem: "def", Root: "/m"}},
			Aliases: []WorkspaceAlias{{Virtual: "/workspace/a", Target: "/workspace/x", Directory: true}},
		}},
		{"alias_under_alias", WorkspaceScope{
			Mounts:  baseMount,
			Aliases: []WorkspaceAlias{{Virtual: "/workspace/a", Target: "/workspace/x", Directory: true}, {Virtual: "/workspace/a/b", Target: "/workspace/y"}},
		}},
		{"target_under_alias", WorkspaceScope{
			Mounts:  baseMount,
			Aliases: []WorkspaceAlias{{Virtual: "/workspace/a", Target: "/workspace/x", Directory: true}, {Virtual: "/workspace/b", Target: "/workspace/a/sub"}},
		}},
		{"self_cycle_root", WorkspaceScope{
			Mounts:  baseMount,
			Aliases: []WorkspaceAlias{{Virtual: "/workspace/self", Target: "/workspace", Directory: true}},
		}},
		{"self_cycle_parent", WorkspaceScope{
			Mounts:  baseMount,
			Aliases: []WorkspaceAlias{{Virtual: "/workspace/sub/up", Target: "/workspace/sub", Directory: true}},
		}},
		{"two_node_cycle", WorkspaceScope{
			Mounts: baseMount,
			Aliases: []WorkspaceAlias{
				{Virtual: "/workspace/a/to_b", Target: "/workspace/b", Directory: true},
				{Virtual: "/workspace/b/to_a", Target: "/workspace/a", Directory: true},
			},
		}},
		{"invalid_utf8_mount", WorkspaceScope{
			Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project/\xff"}},
		}},
		{"invalid_utf8_alias_virtual", WorkspaceScope{
			Mounts:  baseMount,
			Aliases: []WorkspaceAlias{{Virtual: "/workspace/\xff", Target: "/workspace/a"}},
		}},
		{"invalid_utf8_alias_target", WorkspaceScope{
			Mounts:  baseMount,
			Aliases: []WorkspaceAlias{{Virtual: "/workspace/a", Target: "/workspace/\xff"}},
		}},
	}
	for _, tc := range invalid {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if _, _, err := canonicalScope(&tc.scope); err == nil {
				t.Fatalf("expected canonicalScope to reject %s", tc.name)
			}
		})
	}

	// Exceeding maxWorkspaceAliases (512) must fail closed.
	tooMany := make([]WorkspaceAlias, maxWorkspaceAliases+1)
	for i := range tooMany {
		tooMany[i] = WorkspaceAlias{
			Virtual: "/workspace/links/l" + strconv.Itoa(i),
			Target:  "/workspace/targets/t" + strconv.Itoa(i),
		}
	}
	if _, _, err := canonicalScope(&WorkspaceScope{Mounts: baseMount, Aliases: tooMany}); err == nil {
		t.Fatal("expected canonicalScope to reject > 512 aliases")
	}

	// Alias expansion overflow must fail closed (true on read, false on write).
	// Build a valid acyclic 11-layer diamond (2^11 = 2048 > maxAliasExpansionCount=1024).
	var diamond []WorkspaceAlias
	for i := 0; i < 11; i++ {
		next := "/workspace/d" + strconv.Itoa(i+1)
		diamond = append(diamond,
			WorkspaceAlias{Virtual: "/workspace/d" + strconv.Itoa(i) + "/a", Target: next, Directory: true},
			WorkspaceAlias{Virtual: "/workspace/d" + strconv.Itoa(i) + "/b", Target: next, Directory: true},
		)
	}
	diamondScope := &WorkspaceScope{Mounts: baseMount, Aliases: diamond}
	if _, _, err := canonicalScope(diamondScope); err != nil {
		t.Fatalf("expected valid acyclic diamond scope, got %v", err)
	}
	if !expandAliasesMatch(diamondScope.Aliases, []string{"/workspace/d11/leaf"}, func(string) bool { return false }, true) {
		t.Fatal("expansion overflow did not fail closed on read")
	}
	if expandAliasesMatch(diamondScope.Aliases, []string{"/workspace/d11/leaf"}, func(string) bool { return false }, false) {
		t.Fatal("expansion overflow did not fail closed on write")
	}

	// No local-only rules configured must short-circuit BEFORE alias expansion or overflow.
	noPrivacyPol := strings.Replace(fileAskPolicy, "require_approval", "allow", 1)
	noPrivacySvc, err := NewService([]byte(noPrivacyPol), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer noPrivacySvc.Close()
	noPrivacySvc.SetApprovalSocket(filepath.Join(shortTempDir(t), "noprivacy.sock"))
	diamondSess, err := noPrivacySvc.createWorkspaceSession("", true, diamondScope)
	if err != nil {
		t.Fatal(err)
	}
	if out := ask(t, diamondSess.ApprovalSocket, `{"kind":"file_read","paths":["/workspace/d11/leaf"]}`); out.Effect != "ALLOW" {
		t.Fatal(out)
	}
	if err := noPrivacySvc.CheckCloudSession(diamondSess.Session); err != nil {
		t.Fatalf("complex alias graph tainted session when no local_only_paths were configured: %v", err)
	}
}

func TestReconstructedUnclassifiablePathsFailClosed(t *testing.T) {
	pol := strings.Replace(fileAskPolicy, "require_approval", "allow", 1)
	pol = strings.Replace(pol, "rules:", "local_only_paths: [/workspace/reports/**]\nrules:", 1)
	snapshot, err := policy.Compile([]byte(pol))
	if err != nil {
		t.Fatal(err)
	}

	s, err := NewService([]byte(pol), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.SetApprovalSocket(filepath.Join(shortTempDir(t), "longpath.sock"))

	// Alias virtual (2500 bytes) + relative suffix (2500 bytes) separately fit
	// <= 4096 bytes, but the reconstructed path exceeds 4096 bytes.
	longAliasVirtual := "/workspace/" + strings.Repeat("a", 2500)
	longMountVirtual := "/workspace/" + strings.Repeat("m", 2500)
	longLeaf := strings.Repeat("b", 2500)

	parent := &WorkspaceScope{
		Mounts: []WorkspaceLocation{
			{Virtual: "/workspace", Filesystem: "abc", Root: "/project"},
			{Virtual: longMountVirtual, Filesystem: "def", Root: "/nested"},
		},
		Aliases: []WorkspaceAlias{
			{Virtual: longAliasVirtual, Target: "/workspace/team/private", Directory: true},
			{Virtual: "/workspace/pct%20link", Target: "/workspace/team/pct", Directory: true},
		},
	}
	if _, err := s.createWorkspaceSession("", true, parent); err != nil {
		t.Fatal(err)
	}

	child := &WorkspaceScope{
		Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "abc", Root: "/project/team"}},
	}
	nested := &WorkspaceScope{
		Mounts: []WorkspaceLocation{{Virtual: "/workspace", Filesystem: "def", Root: "/nested"}},
	}

	// 1. Alias-derived reconstructed path > 4096 bytes: fail closed on read (true), no output authority on write (false).
	if !s.localOnlyForRead(snapshot, child, "/workspace/private/"+longLeaf) {
		t.Fatal("overlong alias-derived path did not fail closed on read")
	}
	if s.localOnlyForWrite(snapshot, child, "/workspace/private/"+longLeaf) {
		t.Fatal("overlong alias-derived path granted private-output authority on write")
	}

	// 2. Cross-mount reconstructed seed > 4096 bytes: fail closed on read (true), no output authority on write (false).
	if !s.localOnlyForRead(snapshot, nested, "/workspace/"+longLeaf) {
		t.Fatal("overlong cross-mount seed did not fail closed on read")
	}
	if s.localOnlyForWrite(snapshot, nested, "/workspace/"+longLeaf) {
		t.Fatal("overlong cross-mount seed granted private-output authority on write")
	}

	// 3. Reconstructed alias path containing '%' (rejected by resource.NormalizeSelector): fail closed.
	if !s.localOnlyForRead(snapshot, child, "/workspace/pct/secret.txt") {
		t.Fatal("non-selector '%' derived alias path did not fail closed on read")
	}
	if s.localOnlyForWrite(snapshot, child, "/workspace/pct/secret.txt") {
		t.Fatal("non-selector '%' derived alias path granted private-output authority on write")
	}

	// 4. With no local_only_paths configured, overlong derived paths must NOT taint reads.
	noPrivacy, err := policy.Compile([]byte(strings.Replace(fileAskPolicy, "require_approval", "allow", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if s.localOnlyForRead(noPrivacy, child, "/workspace/private/"+longLeaf) {
		t.Fatal("overlong derived path tainted read when no privacy rules were configured")
	}
}

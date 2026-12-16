package workspacefs

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/reviaro/guardfil/internal/approval"
)

func mountSessionView(t *testing.T, service *approval.Service, root string) (approval.SessionInfo, string) {
	t.Helper()
	w := httptest.NewRecorder()
	body, _ := json.Marshal(map[string]any{
		"default":            true,
		"workspace_mediated": true,
		"workspace": approval.WorkspaceScope{
			Mounts: []approval.WorkspaceLocation{{Virtual: "/workspace", Filesystem: "1", Root: root}},
		},
	})
	service.ApproverHandler().ServeHTTP(w, httptest.NewRequest("POST", "/sessions", strings.NewReader(string(body))))
	var info approval.SessionInfo
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &info) != nil {
		t.Fatal(w.Body.String())
	}
	fs, err := New(root, "/workspace", SocketAuthorizer(info.ApprovalSocket))
	if err != nil {
		t.Fatal(err)
	}
	view := t.TempDir()
	if err := os.Chmod(view, 0700); err != nil {
		fs.Close()
		t.Fatal(err)
	}
	server, err := fs.Mount(view, false)
	if err != nil {
		fs.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Unmount(); server.Wait(); fs.Close() })
	return info, view
}

func setupSymlinkPrivacyFixture(t *testing.T, source string) string {
	t.Helper()
	teamDir := filepath.Join(source, "team")
	for _, dir := range []string{filepath.Join(teamDir, "private"), filepath.Join(teamDir, "public")} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(teamDir, "private/secret.txt"), []byte("top-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(teamDir, "public/readme.txt"), []byte("public-info"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("team/private", filepath.Join(source, "reports")); err != nil {
		t.Fatal(err)
	}
	return teamDir
}

func TestMountedPrivateDataCannotEscapeThroughCopiedOrEncodedFiles(t *testing.T) {
	source, view, service := mountedPolicy(t, testPolicy+"local_only_paths: [/workspace/private/**]\n", true)
	if err := os.Mkdir(filepath.Join(source, "private"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(source, "private/data"), []byte("private content"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(source, "private/data"), filepath.Join(source, "alias")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(view, "alias"))
	if err != nil || string(data) != "private content" {
		t.Fatalf("local read through hard link: %q %v", data, err)
	}
	sessions := service.PrivateSessions()
	if len(sessions) != 1 || !errors.Is(service.CheckCloudSession(sessions[0].Session), approval.ErrLocalOnly) {
		t.Fatal("mounted alias read did not stop cloud")
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(data))
	if err := os.WriteFile(filepath.Join(view, "public-copy"), encoded, 0600); err == nil {
		t.Fatal("encoded copy escaped into a public file")
	}
	if _, err := os.Stat(filepath.Join(source, "public-copy")); !os.IsNotExist(err) {
		t.Fatalf("blocked copy created a backing file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(view, "private/report"), encoded, 0600); err != nil {
		t.Fatalf("local-only output failed: %v", err)
	}
	for _, script := range []string{`cp private/report shell-copy`, `mv private/report moved-report`, `ln private/report linked-report`} {
		cmd := exec.Command("bash", "--noprofile", "--norc", "-c", `cd "$1" && `+script, "privacy-test", view)
		if out, err := cmd.CombinedOutput(); err == nil {
			t.Fatalf("shell disclosed private output: %s: %s", script, out)
		}
	}
	// A fresh session may work publicly until it consumes the private output.
	second, secondView := mountSessionView(t, service, source)
	if err := service.CheckCloudSession(second.Session); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(filepath.Join(secondView, "private/report")); err != nil || string(got) != string(encoded) {
		t.Fatalf("local output in another session: %q %v", got, err)
	}
	if err := service.CheckCloudSession(second.Session); !errors.Is(err, approval.ErrLocalOnly) {
		t.Fatalf("new session laundered encoded local-only output: %v", err)
	}
	// Selecting the private folder as another workspace root changes its
	// virtual names, but cannot remove the original storage classification.
	child, childView := mountSessionView(t, service, filepath.Join(source, "private"))
	if got, err := os.ReadFile(filepath.Join(childView, "report")); err != nil || string(got) != string(encoded) {
		t.Fatalf("overlapping workspace output: %q %v", got, err)
	}
	if err := service.CheckCloudSession(child.Session); !errors.Is(err, approval.ErrLocalOnly) {
		t.Fatalf("changing the workspace root removed the private classification: %v", err)
	}
}

func TestOverlappingWorkspaceSymlinkPrivacy(t *testing.T) {
	if os.Getenv("GUARDFIL_FUSE_TEST") != "1" {
		t.Skip("real FUSE test: set GUARDFIL_FUSE_TEST=1 on a Linux host with /dev/fuse and fusermount3")
	}
	t.Run("visible_symlink_control", func(t *testing.T) {
		// Control: marking only the visible symlink engages local-only inside
		// the containing workspace, whether read through the symlink or directly.
		source, view, service := mountedPolicy(t, testPolicy+"local_only_paths: [/workspace/reports/**]\n", true)
		setupSymlinkPrivacyFixture(t, source)

		if got, err := os.ReadFile(filepath.Join(view, "reports/secret.txt")); err != nil || string(got) != "top-secret" {
			t.Fatalf("symlink read: %q %v", got, err)
		}
		sessions := service.PrivateSessions()
		if len(sessions) != 1 {
			t.Fatalf("expected 1 private session after symlink read, got %d", len(sessions))
		}
		if err := service.CheckCloudSession(sessions[0].Session); !errors.Is(err, approval.ErrLocalOnly) {
			t.Fatalf("expected ErrLocalOnly after symlink read, got %v", err)
		}

		direct, directView := mountSessionView(t, service, source)
		if got, err := os.ReadFile(filepath.Join(directView, "team/public/readme.txt")); err != nil || string(got) != "public-info" {
			t.Fatalf("unrelated read: %q %v", got, err)
		}
		if err := service.CheckCloudSession(direct.Session); err != nil {
			t.Fatalf("unrelated file blocked cloud: %v", err)
		}
		if got, err := os.ReadFile(filepath.Join(directView, "team/private/secret.txt")); err != nil || string(got) != "top-secret" {
			t.Fatalf("direct target read: %q %v", got, err)
		}
		if err := service.CheckCloudSession(direct.Session); !errors.Is(err, approval.ErrLocalOnly) {
			t.Fatalf("expected ErrLocalOnly after direct target read with visible symlink, got %v", err)
		}
	})

	t.Run("supported_overlapping_real_path", func(t *testing.T) {
		// Supported overlapping configuration: register the containing workspace
		// first and classify the real target path alongside the symlink.
		source, _, service := mountedPolicy(t, testPolicy+"local_only_paths: [/workspace/reports/**, /workspace/team/private/**]\n", true)
		teamDir := setupSymlinkPrivacyFixture(t, source)

		child, childView := mountSessionView(t, service, teamDir)
		if got, err := os.ReadFile(filepath.Join(childView, "public/readme.txt")); err != nil || string(got) != "public-info" {
			t.Fatalf("unrelated read: %q %v", got, err)
		}
		if err := service.CheckCloudSession(child.Session); err != nil {
			t.Fatalf("unrelated file in narrower workspace blocked cloud: %v", err)
		}
		if got, err := os.ReadFile(filepath.Join(childView, "private/secret.txt")); err != nil || string(got) != "top-secret" {
			t.Fatalf("narrower target read: %q %v", got, err)
		}
		if err := service.CheckCloudSession(child.Session); !errors.Is(err, approval.ErrLocalOnly) {
			t.Fatalf("expected ErrLocalOnly for classified target in narrower workspace, got %v", err)
		}
	})

	t.Run("alias_only_overlapping_view", func(t *testing.T) {
		// Containing workspace is registered first with reports -> team/private
		// already present and ONLY /workspace/reports/** classified. A fresh
		// narrower session on team reading private/secret.txt directly must
		// become sticky ErrLocalOnly even after parent deletion and service
		// restart, while public/readme.txt stays cloud eligible.
		base, err := os.MkdirTemp("", "gfws-overlap-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(base) })

		source := filepath.Join(base, "source")
		teamDir := setupSymlinkPrivacyFixture(t, source)
		if err := os.MkdirAll(filepath.Join(teamDir, "private", "sub"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(teamDir, "private", "sub", "deep.txt"), []byte("deep-secret"), 0600); err != nil {
			t.Fatal(err)
		}

		stateDir := filepath.Join(base, "state")
		if err := os.MkdirAll(stateDir, 0700); err != nil {
			t.Fatal(err)
		}
		pol := testPolicy + "local_only_paths: [/workspace/reports/**]\n"
		newService := func(sockName string) *approval.Service {
			t.Helper()
			svc, err := approval.NewService([]byte(pol), io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.ConfigureWorkspacePrivacyStore(stateDir); err != nil {
				svc.Close()
				t.Fatal(err)
			}
			if err := svc.EnableAsk(5 * time.Second); err != nil {
				svc.Close()
				t.Fatal(err)
			}
			sock := filepath.Join(base, sockName)
			svc.SetApprovalSocket(sock)
			l, err := approval.ListenUnix(sock)
			if err != nil {
				svc.Close()
				t.Fatal(err)
			}
			go svc.Serve(l)
			t.Cleanup(func() { l.Close(); svc.Close() })
			return svc
		}

		// Register the containing workspace first with real host alias capture;
		// never read anything in the parent session.
		svc := newService("a1.sock")
		parentScope := testWorkspaceScopeWithAliases(t, source)
		parentSess := registerScopeSession(t, svc, parentScope)
		if err := svc.CheckCloudSession(parentSess.Session); err != nil {
			t.Fatalf("unread parent session should remain cloud eligible: %v", err)
		}

		// Delete the parent session and restart the service so only persisted
		// privacy mappings remain.
		del := httptest.NewRecorder()
		svc.ApproverHandler().ServeHTTP(del, httptest.NewRequest("DELETE", "/sessions/"+parentSess.Session, nil))
		if del.Code != 204 {
			t.Fatalf("delete parent session: %d %s", del.Code, del.Body.String())
		}
		svc.Close()

		restarted := newService("a2.sock")
		child, childView := mountRealScopeView(t, restarted, teamDir)
		if got, err := os.ReadFile(filepath.Join(childView, "public/readme.txt")); err != nil || string(got) != "public-info" {
			t.Fatalf("unrelated read in narrower view: %q %v", got, err)
		}
		if err := restarted.CheckCloudSession(child.Session); err != nil {
			t.Fatalf("unrelated file in narrower workspace blocked cloud: %v", err)
		}
		if got, err := os.ReadFile(filepath.Join(childView, "private/secret.txt")); err != nil || string(got) != "top-secret" {
			t.Fatalf("direct target read in narrower view: %q %v", got, err)
		}
		if err := restarted.CheckCloudSession(child.Session); !errors.Is(err, approval.ErrLocalOnly) {
			t.Fatalf("expected sticky ErrLocalOnly for alias-only rule in narrower FUSE view, got %v", err)
		}
		// Private output restrictions must block public writes and allow private writes.
		if err := os.WriteFile(filepath.Join(childView, "public/leaked.txt"), []byte("leak"), 0600); err == nil {
			t.Fatal("private narrower session wrote to public path")
		}
		if _, err := os.Stat(filepath.Join(teamDir, "public/leaked.txt")); !os.IsNotExist(err) {
			t.Fatalf("blocked write created backing file: %v", err)
		}
		if err := os.WriteFile(filepath.Join(childView, "private/encoded.txt"), []byte("local-output"), 0600); err != nil {
			t.Fatalf("private output under alias target failed: %v", err)
		}
		// Fresh narrower sessions reading descendants or private outputs must also engage ErrLocalOnly.
		for _, rel := range []string{"private/sub/deep.txt", "private/encoded.txt"} {
			fresh, freshView := mountRealScopeView(t, restarted, teamDir)
			if _, err := os.ReadFile(filepath.Join(freshView, rel)); err != nil {
				t.Fatalf("read %s in fresh narrower view: %v", rel, err)
			}
			if err := restarted.CheckCloudSession(fresh.Session); !errors.Is(err, approval.ErrLocalOnly) {
				t.Fatalf("expected ErrLocalOnly reading %s in fresh narrower view, got %v", rel, err)
			}
		}
	})

	t.Run("alias_only_file_and_chain_overlapping_views", func(t *testing.T) {
		base, err := os.MkdirTemp("", "gfws-chain-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(base) })

		source := filepath.Join(base, "source")
		teamDir := setupSymlinkPrivacyFixture(t, source)
		if err := os.WriteFile(filepath.Join(teamDir, "private/other.txt"), []byte("other"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(source, "dirA"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../team/private", filepath.Join(source, "dirA/link2")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("dirA", filepath.Join(source, "link1")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("team/private/secret.txt", filepath.Join(source, "single.txt")); err != nil {
			t.Fatal(err)
		}

		cases := []struct {
			name      string
			localOnly string
			publicRel string
			secretRel string
		}{
			{"chained_dir_symlinks", "/workspace/link1/link2/**", "public/readme.txt", "private/secret.txt"},
			{"exact_file_symlink", "/workspace/single.txt", "private/other.txt", "private/secret.txt"},
		}
		for i, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				svc, err := approval.NewService([]byte(testPolicy+"local_only_paths: ["+tc.localOnly+"]\n"), io.Discard)
				if err != nil {
					t.Fatal(err)
				}
				sock := filepath.Join(base, "c"+strconv.Itoa(i)+".sock")
				svc.SetApprovalSocket(sock)
				l, err := approval.ListenUnix(sock)
				if err != nil {
					svc.Close()
					t.Fatal(err)
				}
				go svc.Serve(l)
				t.Cleanup(func() { l.Close(); svc.Close() })

				parentScope := testWorkspaceScopeWithAliases(t, source)
				registerScopeSession(t, svc, parentScope)

				child, childView := mountRealScopeView(t, svc, teamDir)
				if _, err := os.ReadFile(filepath.Join(childView, tc.publicRel)); err != nil {
					t.Fatalf("read %s: %v", tc.publicRel, err)
				}
				if err := svc.CheckCloudSession(child.Session); err != nil {
					t.Fatalf("%s unexpectedly blocked cloud: %v", tc.publicRel, err)
				}
				if _, err := os.ReadFile(filepath.Join(childView, tc.secretRel)); err != nil {
					t.Fatalf("read %s: %v", tc.secretRel, err)
				}
				if err := svc.CheckCloudSession(child.Session); !errors.Is(err, approval.ErrLocalOnly) {
					t.Fatalf("expected ErrLocalOnly for %s, got %v", tc.secretRel, err)
				}
			})
		}
	})
}

func registerScopeSession(t *testing.T, service *approval.Service, scope *approval.WorkspaceScope) approval.SessionInfo {
	t.Helper()
	w := httptest.NewRecorder()
	body, err := json.Marshal(map[string]any{
		"default":            true,
		"workspace_mediated": true,
		"workspace":          scope,
	})
	if err != nil {
		t.Fatal(err)
	}
	service.ApproverHandler().ServeHTTP(w, httptest.NewRequest("POST", "/sessions", strings.NewReader(string(body))))
	var info approval.SessionInfo
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &info) != nil {
		t.Fatalf("register session failed (%d): %s", w.Code, w.Body.String())
	}
	return info
}

func testWorkspaceScopeWithAliases(t *testing.T, root string) *approval.WorkspaceScope {
	t.Helper()
	aliases, err := DescribeAliases(context.Background(), root, "/workspace")
	if err != nil {
		t.Fatalf("DescribeAliases(%s): %v", root, err)
	}
	return &approval.WorkspaceScope{
		Mounts:  []approval.WorkspaceLocation{{Virtual: "/workspace", Filesystem: "1", Root: root}},
		Aliases: aliases,
	}
}

func mountRealScopeView(t *testing.T, service *approval.Service, root string) (approval.SessionInfo, string) {
	t.Helper()
	scope := testWorkspaceScopeWithAliases(t, root)
	info := registerScopeSession(t, service, scope)
	wfs, err := New(root, "/workspace", SocketAuthorizer(info.ApprovalSocket))
	if err != nil {
		t.Fatal(err)
	}
	view := t.TempDir()
	if err := os.Chmod(view, 0700); err != nil {
		wfs.Close()
		t.Fatal(err)
	}
	server, err := wfs.Mount(view, false)
	if err != nil {
		wfs.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Unmount(); server.Wait(); wfs.Close() })
	return info, view
}

func TestDescribeAliasesBoundsAndValidation(t *testing.T) {
	source := t.TempDir()
	setupSymlinkPrivacyFixture(t, source)
	if err := os.MkdirAll(filepath.Join(source, "dirA"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../team/private", filepath.Join(source, "dirA/link2")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dirA", filepath.Join(source, "link1")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("team/private/secret.txt", filepath.Join(source, "single.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("team/future", filepath.Join(source, "dangling")); err != nil {
		t.Fatal(err)
	}
	// Escaping, semantic dotdot, and cyclic symlinks must be excluded.
	if err := os.Symlink("/etc/passwd", filepath.Join(source, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("team/../team/private", filepath.Join(source, "dotdot")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".", filepath.Join(source, "self")); err != nil {
		t.Fatal(err)
	}

	got, err := DescribeAliases(context.Background(), source, "/workspace")
	if err != nil {
		t.Fatalf("DescribeAliases: %v", err)
	}
	wantAliases := []approval.WorkspaceAlias{
		{Virtual: "/workspace/dangling", Target: "/workspace/team/future", Directory: true},
		{Virtual: "/workspace/dirA/link2", Target: "/workspace/team/private", Directory: true},
		{Virtual: "/workspace/link1", Target: "/workspace/dirA", Directory: true},
		{Virtual: "/workspace/reports", Target: "/workspace/team/private", Directory: true},
		{Virtual: "/workspace/single.txt", Target: "/workspace/team/private/secret.txt", Directory: false},
	}
	if !reflect.DeepEqual(got, wantAliases) {
		t.Fatalf("DescribeAliases mismatch:\n got: %+v\nwant: %+v", got, wantAliases)
	}

	// Alias bound (> 512) must fail closed BEFORE cycle analysis, including on cyclic symlinks.
	overflow := t.TempDir()
	for i := 0; i <= maxScopeAliases; i++ {
		if err := os.Symlink(".", filepath.Join(overflow, "l"+strconv.Itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := DescribeAliases(context.Background(), overflow, "/workspace"); err == nil {
		t.Fatal("expected DescribeAliases to fail closed above 512 symlinks before cycle analysis")
	}

	// Invalid UTF-8 in symlink name or target must fail closed before JSON encoding.
	badUTF8 := t.TempDir()
	if err := os.WriteFile(filepath.Join(badUTF8, "ok.txt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("ok.txt", filepath.Join(badUTF8, "bad\xfflink")); err == nil {
		if _, err := DescribeAliases(context.Background(), badUTF8, "/workspace"); err == nil {
			t.Fatal("expected DescribeAliases to reject invalid UTF-8 symlink path")
		}
	}

	// Unreadable storage subdirectory must fail closed (when non-root).
	if os.Geteuid() != 0 {
		lockedRoot := t.TempDir()
		locked := filepath.Join(lockedRoot, "locked")
		if err := os.Mkdir(locked, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(locked, 0700) })
		if _, err := DescribeAliases(context.Background(), lockedRoot, "/workspace"); err == nil {
			t.Fatal("expected DescribeAliases to fail closed on unreadable storage directory")
		}
	}

	// When the compiled guardfil-workspace helper is provided (as in CI FUSE step),
	// verify production deployments/local/workspace_scope.py end-to-end with it.
	if wsBin := os.Getenv("GUARDFIL_WORKSPACE_BIN"); wsBin != "" {
		if _, err := exec.LookPath("python3"); err == nil {
			repo, err := os.Getwd()
			if err != nil {
				t.Fatal(err)
			}
			for {
				if _, err := os.Stat(filepath.Join(repo, "deployments/local/workspace_scope.py")); err == nil {
					break
				}
				parent := filepath.Dir(repo)
				if parent == repo {
					t.Skip("repository root with deployments/local/workspace_scope.py not found")
				}
				repo = parent
			}
			cmd := exec.Command("python3", "-B", "-c", "import json,sys; from pathlib import Path; from deployments.local.workspace_scope import workspace_scope; print(json.dumps(workspace_scope(Path(sys.argv[1]))))", source)
			cmd.Dir = repo
			cmd.Env = append(os.Environ(), "GUARDFIL_WORKSPACE_BIN="+wsBin)
			raw, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("python workspace_scope with helper failed: %s: %v", raw, err)
			}
			var pyScope approval.WorkspaceScope
			if err := json.Unmarshal(raw, &pyScope); err != nil {
				t.Fatalf("unmarshal python scope: %v (%s)", err, raw)
			}
			if !reflect.DeepEqual(pyScope.Aliases, wantAliases) {
				t.Fatalf("production workspace_scope aliases mismatch:\n got: %+v\nwant: %+v", pyScope.Aliases, wantAliases)
			}
		}
	}
}

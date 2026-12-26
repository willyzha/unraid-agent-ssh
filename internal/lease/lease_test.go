package lease

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
)

func testPaths(t *testing.T) config.Paths {
	t.Helper()
	dir := t.TempDir()
	return config.Paths{
		ConfigDir:  filepath.Join(dir, "config"),
		RuntimeDir: filepath.Join(dir, "run"),
	}
}

func testIdentity() config.Identity {
	return config.Identity{
		Username: "agent-ops",
		UID:      20001,
		GID:      20001,
		Enabled:  true,
		Capabilities: config.Capabilities{
			Files: config.FilesCap{
				Enabled: true,
				WriteScopes: []config.WriteScope{
					{
						Name:            "scripts",
						Description:     "Edit custom scripts",
						AllowedPrefixes: []string{"/opt/custom/"},
						ValidateSyntax:  true,
						Backup:          true,
					},
					{
						Name:          "restart-app",
						DockerRestart: []string{"demo-app"},
					},
				},
			},
		},
	}
}

func TestGrantActiveExpireAndRevoke(t *testing.T) {
	paths := testPaths(t)
	s := NewStore(paths)
	id := testIdentity()
	settings := config.DefaultSettings()
	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)

	// Default-deny: no lease initially.
	active, err := s.Active(id.Username, base)
	if err != nil || active != nil {
		t.Fatalf("expected no active lease, got (%v, %v)", active, err)
	}

	// Grant specific scope.
	l, err := s.Grant(id, settings, 15, []string{"scripts"}, false, "update hook", "webui", base)
	if err != nil {
		t.Fatalf("Grant failed: %v", err)
	}
	if !l.AllowsScope("scripts") || l.AllowsScope("restart-app") {
		t.Fatalf("unexpected granted scopes: %v", l.Scopes)
	}
	if l.GrantedBy != "webui" {
		t.Fatalf("expected granted_by=webui, got %q", l.GrantedBy)
	}

	// Still active before expiry.
	active, err = s.Active(id.Username, base.Add(14*time.Minute))
	if err != nil || active == nil {
		t.Fatalf("expected active lease at +14m, got (%v, %v)", active, err)
	}
	if active.RemainingSeconds(base.Add(14*time.Minute)) != 60 {
		t.Fatalf("expected 60s remaining, got %d", active.RemainingSeconds(base.Add(14*time.Minute)))
	}

	// ListActive includes it.
	list, err := s.ListActive(base.Add(5 * time.Minute))
	if err != nil || len(list) != 1 {
		t.Fatalf("expected 1 active lease, got %v (%v)", list, err)
	}

	// Expired at +15m and auto-removed.
	active, err = s.Active(id.Username, base.Add(15*time.Minute))
	if err != nil || active != nil {
		t.Fatalf("expected expired lease to return nil, got (%v, %v)", active, err)
	}
	if _, statErr := os.Stat(paths.LeaseFile(id.Username)); !os.IsNotExist(statErr) {
		t.Fatalf("expected expired lease file to be deleted")
	}

	// Grant all + revoke.
	l, err = s.Grant(id, settings, 10, nil, true, "", "cli", base)
	if err != nil || len(l.Scopes) != 2 {
		t.Fatalf("expected Grant --all to include 2 scopes, got %v (%v)", l.Scopes, err)
	}
	revoked, err := s.Revoke(id.Username)
	if err != nil || !revoked {
		t.Fatalf("expected Revoke to return true, got (%v, %v)", revoked, err)
	}
	active, err = s.Active(id.Username, base.Add(time.Second))
	if err != nil || active != nil {
		t.Fatalf("expected no lease after revoke, got (%v, %v)", active, err)
	}
}

func TestGrantValidationRejectsBadInputs(t *testing.T) {
	paths := testPaths(t)
	s := NewStore(paths)
	id := testIdentity()
	settings := config.DefaultSettings()
	settings.MaxLeaseMinutes = 60
	now := time.Now().UTC()

	if _, err := s.Grant(id, settings, 61, []string{"scripts"}, false, "", "cli", now); err == nil {
		t.Error("expected error when minutes exceeds max_lease_minutes")
	}
	if _, err := s.Grant(id, settings, 10, []string{"unknown"}, false, "", "cli", now); err == nil {
		t.Error("expected error for unknown scope")
	}
	if _, err := s.Grant(id, settings, 10, nil, false, "", "cli", now); err == nil {
		t.Error("expected error when no scopes requested and --all is false")
	}
	noFiles := id
	noFiles.Capabilities.Files.Enabled = false
	if _, err := s.Grant(noFiles, settings, 10, nil, true, "", "cli", now); err == nil {
		t.Error("expected error when files capability is disabled")
	}
}

func TestActiveRejectsSymlinkAndInsecurePerms(t *testing.T) {
	paths := testPaths(t)
	s := NewStore(paths)
	id := testIdentity()
	settings := config.DefaultSettings()
	now := time.Now().UTC()

	if _, err := s.Grant(id, settings, 10, []string{"scripts"}, false, "", "cli", now); err != nil {
		t.Fatal(err)
	}

	// Insecure permissions must be rejected.
	if err := os.Chmod(paths.LeaseFile(id.Username), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Active(id.Username, now); err == nil {
		t.Error("expected insecure lease file permissions (0644) to be rejected")
	}

	// Symlink lease file must be rejected.
	realFile := filepath.Join(t.TempDir(), "fake.json")
	if err := os.WriteFile(realFile, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(paths.LeaseFile(id.Username))
	if err := os.Symlink(realFile, paths.LeaseFile(id.Username)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Active(id.Username, now); err == nil {
		t.Error("expected symlink lease file to be rejected")
	}
}

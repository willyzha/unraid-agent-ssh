package lease

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
)

// Lease represents a temporary, RAM-only write authorization for a managed identity.
// Because leases live under /run (tmpfs), every reboot defaults back to READ-ONLY.
type Lease struct {
	Username        string    `json:"username"`
	Scopes          []string  `json:"scopes"`
	GrantedAt       time.Time `json:"granted_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	DurationMinutes int       `json:"duration_minutes"`
	Reason          string    `json:"reason,omitempty"`
	GrantedBy       string    `json:"granted_by,omitempty"`
}

// RemainingSeconds returns whole seconds remaining until expiry (0 if expired).
func (l *Lease) RemainingSeconds(now time.Time) int {
	if l == nil {
		return 0
	}
	rem := l.ExpiresAt.Sub(now)
	if rem <= 0 {
		return 0
	}
	return int(rem.Seconds())
}

// AllowsScope reports whether the lease currently grants the named write scope.
func (l *Lease) AllowsScope(name string) bool {
	if l == nil {
		return false
	}
	return slices.Contains(l.Scopes, name)
}

// Store manages RAM-only lease files under Paths.LeasesDir().
type Store struct {
	Paths config.Paths
}

func NewStore(paths config.Paths) *Store {
	return &Store{Paths: paths}
}

// Grant creates or replaces a timed RAM-only lease for id.
func (s *Store) Grant(
	id config.Identity,
	settings config.Settings,
	minutes int,
	requestedScopes []string,
	grantAll bool,
	reason string,
	grantedBy string,
	now time.Time,
) (Lease, error) {
	if err := config.ValidateUsername(id.Username); err != nil {
		return Lease{}, err
	}
	if !id.Capabilities.Files.Enabled || len(id.Capabilities.Files.WriteScopes) == 0 {
		return Lease{}, fmt.Errorf("identity %q has no write scopes configured", id.Username)
	}

	maxMin := settings.MaxLeaseMinutes
	if maxMin <= 0 {
		maxMin = config.DefaultSettings().MaxLeaseMinutes
	}
	if minutes <= 0 {
		minutes = settings.DefaultLeaseMinutes
		if minutes <= 0 {
			minutes = config.DefaultSettings().DefaultLeaseMinutes
		}
	}
	if minutes < 1 || minutes > maxMin {
		return Lease{}, fmt.Errorf("lease duration %d minutes out of allowed range (1-%d)", minutes, maxMin)
	}

	defined := make(map[string]bool, len(id.Capabilities.Files.WriteScopes))
	allNames := make([]string, 0, len(id.Capabilities.Files.WriteScopes))
	for _, sc := range id.Capabilities.Files.WriteScopes {
		defined[sc.Name] = true
		allNames = append(allNames, sc.Name)
	}

	var scopes []string
	if grantAll {
		scopes = append(scopes, allNames...)
	} else {
		seen := make(map[string]bool)
		for _, raw := range requestedScopes {
			name := strings.TrimSpace(raw)
			if name == "" {
				continue
			}
			if !defined[name] {
				return Lease{}, fmt.Errorf("unknown write scope %q for identity %q (configured: %s)", name, id.Username, strings.Join(allNames, ", "))
			}
			if !seen[name] {
				seen[name] = true
				scopes = append(scopes, name)
			}
		}
	}
	if len(scopes) == 0 {
		return Lease{}, errors.New("at least one write scope is required (or pass --all)")
	}
	sort.Strings(scopes)

	cleanReason := strings.TrimSpace(reason)
	if len(cleanReason) > 200 {
		cleanReason = cleanReason[:200]
	}
	for _, r := range cleanReason {
		if r < 0x20 || r == 0x7f {
			return Lease{}, errors.New("reason contains control characters")
		}
	}

	cleanGrantedBy := strings.TrimSpace(grantedBy)
	if cleanGrantedBy == "" {
		cleanGrantedBy = "cli"
	}
	if cleanGrantedBy != "cli" && cleanGrantedBy != "webui" {
		cleanGrantedBy = "cli"
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}

	l := Lease{
		Username:        id.Username,
		Scopes:          scopes,
		GrantedAt:       now,
		ExpiresAt:       now.Add(time.Duration(minutes) * time.Minute),
		DurationMinutes: minutes,
		Reason:          cleanReason,
		GrantedBy:       cleanGrantedBy,
	}

	dir := s.Paths.LeasesDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Lease{}, fmt.Errorf("create leases dir: %w", err)
	}
	_ = os.Chmod(dir, 0o700)

	data, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return Lease{}, err
	}
	data = append(data, '\n')

	target := s.Paths.LeaseFile(id.Username)
	tmp, err := os.CreateTemp(dir, ".lease-*")
	if err != nil {
		return Lease{}, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return Lease{}, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return Lease{}, err
	}
	if os.Geteuid() == 0 {
		if err := tmp.Chown(0, 0); err != nil {
			_ = tmp.Close()
			return Lease{}, err
		}
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return Lease{}, err
	}
	if err := tmp.Close(); err != nil {
		return Lease{}, err
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return Lease{}, err
	}
	cleanup = false
	return l, nil
}

// Active returns the currently valid lease for username, or (nil, nil) if none
// exists, it has expired, or it fails integrity checks (symlink, wrong owner/mode).
func (s *Store) Active(username string, now time.Time) (*Lease, error) {
	if err := config.ValidateUsername(username); err != nil {
		return nil, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	path := s.Paths.LeaseFile(username)
	st, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular lease file %q", path)
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("refusing lease file %q with insecure permissions %04o", path, st.Mode().Perm())
	}
	if os.Geteuid() == 0 {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 {
			return nil, fmt.Errorf("refusing lease file %q not owned by root (uid %d)", path, sys.Uid)
		}
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l Lease
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("corrupt lease file %q: %w", path, err)
	}
	if l.Username != username {
		return nil, fmt.Errorf("lease username mismatch: file for %q contains %q", username, l.Username)
	}
	if !now.Before(l.ExpiresAt) {
		_ = os.Remove(path)
		return nil, nil
	}
	return &l, nil
}

// ListActive returns all currently valid active leases and removes expired ones.
func (s *Store) ListActive(now time.Time) ([]Lease, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	dir := s.Paths.LeasesDir()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []Lease{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := make([]Lease, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		user := strings.TrimSuffix(name, ".json")
		if err := config.ValidateUsername(user); err != nil {
			continue
		}
		l, err := s.Active(user, now)
		if err != nil || l == nil {
			continue
		}
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Username < out[j].Username
	})
	return out, nil
}

// Revoke removes the lease file for username if present.
func (s *Store) Revoke(username string) (bool, error) {
	if err := config.ValidateUsername(username); err != nil {
		return false, err
	}
	path := s.Paths.LeaseFile(username)
	err := os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// RevokeAll removes all lease files in LeasesDir().
func (s *Store) RevokeAll() (int, error) {
	dir := s.Paths.LeasesDir()
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	count := 0
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".json") {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err == nil {
			count++
		}
	}
	return count, nil
}

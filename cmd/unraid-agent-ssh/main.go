package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/audit"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/lease"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/policy"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/runner"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/system"
)

// Version is stamped at build time via -ldflags "-X main.Version=..."
var Version = "0.1.0-dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	paths := config.DefaultPaths()
	sub := os.Args[1]
	args := os.Args[2:]

	var code int
	var err error

	switch sub {
	case "dispatch":
		code, err = cmdDispatch(paths)
	case "run":
		code, err = cmdRun(paths)
	case "apply":
		code, err = cmdApply(paths, args)
	case "start":
		code, err = cmdService(paths, "start")
	case "stop":
		code, err = cmdService(paths, "stop")
	case "restart":
		code, err = cmdService(paths, "restart")
	case "status":
		code, err = cmdStatus(paths, args)
	case "uninstall":
		code, err = cmdUninstall(paths, args)
	case "config":
		code, err = cmdConfig(paths, args)
	case "lease":
		code, err = cmdLease(paths, args)
	case "audit":
		code, err = cmdAudit(paths, args)
	case "version", "--version", "-v":
		fmt.Println(Version)
		os.Exit(0)
	case "help", "--help", "-h":
		usage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", sub)
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func usage() {
	fmt.Fprintf(os.Stderr, `unraid-agent-ssh %s

Usage:
  unraid-agent-ssh dispatch                      SSH ForceCommand entrypoint (runs as agent user)
  unraid-agent-ssh run                           Root policy enforcer (invoked only via sudo)
  unraid-agent-ssh apply [--json]                Reconcile users, configs, sudoers, and sshd
  unraid-agent-ssh start|stop|restart            Control secondary sshd
  unraid-agent-ssh status [--json]               Show daemon and identity status
  unraid-agent-ssh uninstall [--purge-config]    Remove runtime state and managed users
  unraid-agent-ssh config <subcommand>           Read/write validated JSON configuration
  unraid-agent-ssh lease <subcommand>            Manage RAM-only timed write leases (grant/revoke/status)
  unraid-agent-ssh audit [--tail N] [--json]     Read audit log entries
  unraid-agent-ssh version                       Print version
`, Version)
}

// cmdDispatch is invoked by sshd ForceCommand as the unprivileged agent user.
// It delegates immediately to the root-enforced policy boundary via sudo.
func cmdDispatch(paths config.Paths) (int, error) {
	sudoBin, err := exec.LookPath("sudo")
	if err != nil {
		sudoBin = "/usr/bin/sudo"
	}
	argv := []string{sudoBin, "-n", paths.BinaryPath, "run"}
	if err := syscall.Exec(sudoBin, argv, os.Environ()); err != nil {
		return 1, fmt.Errorf("exec sudo boundary: %w", err)
	}
	return 0, nil
}

// cmdRun executes as root via sudo. It trusts SUDO_USER, enforces policy against
// root-owned identities.json, writes audit.log, and executes authorized plans.
func cmdRun(paths config.Paths) (int, error) {
	if os.Geteuid() != 0 {
		return 1, errors.New("run must be executed as root via sudo")
	}

	user := os.Getenv("SUDO_USER")
	if user == "" {
		return 1, errors.New("SUDO_USER is empty; refusing direct execution")
	}

	rawCmd := os.Getenv("SSH_ORIGINAL_COMMAND")
	clientIP := audit.ParseClientIP(os.Getenv("SSH_CONNECTION"))
	start := time.Now()

	store := config.NewStore(paths)
	settings, err := store.LoadSettings()
	if err != nil {
		return 1, fmt.Errorf("load settings: %w", err)
	}
	auditLog := &audit.Logger{
		Path:        paths.AuditLogFile,
		SyslogAudit: settings.SyslogAudit,
	}

	record := func(action, decision, reason, leaseScope string, exitCode int) {
		_ = auditLog.Log(audit.Entry{
			User:       user,
			ClientIP:   clientIP,
			Command:    rawCmd,
			Action:     action,
			Decision:   decision,
			Reason:     reason,
			LeaseScope: leaseScope,
			ExitCode:   exitCode,
			DurationMS: time.Since(start).Milliseconds(),
		})
	}

	if err := config.ValidateUsername(user); err != nil {
		record("", "deny", "unmanaged user", "", 126)
		return 126, errors.New("access denied")
	}

	id, found, err := store.FindIdentity(user)
	if err != nil {
		record("", "deny", "config load error", "", 1)
		return 1, errors.New("internal configuration error")
	}
	if !found || !id.Enabled {
		record("", "deny", "identity not found or disabled", "", 126)
		return 126, errors.New("access denied: identity is disabled")
	}

	leaseStore := lease.NewStore(paths)
	activeLease, leaseErr := leaseStore.Active(user, time.Now().UTC())
	if leaseErr != nil {
		// Fail closed on tampered/corrupt lease files.
		record("", "deny", "lease error: "+leaseErr.Error(), "", 126)
		activeLease = nil
	}

	plan, err := policy.AuthorizeWithLease(id, settings, activeLease, rawCmd)
	if err != nil {
		record("", "deny", err.Error(), "", 126)
		fmt.Fprintf(os.Stderr, "denied: %v\n", err)
		return 126, nil
	}

	r := &runner.Runner{
		Paths:    paths,
		Settings: settings,
		Stdin:    os.Stdin,
		Stdout:   os.Stdout,
		Stderr:   os.Stderr,
	}
	exitCode, runErr := r.Execute(id, plan)
	if errors.Is(runErr, runner.ErrAccessDenied) {
		record(plan.Action, "deny", runErr.Error(), plan.LeaseScopeName, 126)
		fmt.Fprintf(os.Stderr, "denied: %v\n", runErr)
		return 126, nil
	}
	reason := ""
	if runErr != nil {
		reason = runErr.Error()
		fmt.Fprintf(os.Stderr, "execution error: %v\n", runErr)
	}
	record(plan.Action, "allow", reason, plan.LeaseScopeName, exitCode)
	return exitCode, nil
}

func requireRoot(sub string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("%s must be run as root", sub)
	}
	return nil
}

func cmdApply(paths config.Paths, args []string) (int, error) {
	if err := requireRoot("apply"); err != nil {
		return 1, err
	}
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	prov := system.NewProvisioner(paths)
	st, err := prov.Apply()
	if err != nil {
		return 1, err
	}
	if *asJSON {
		return writeJSON(st)
	}
	fmt.Printf("applied: running=%v port=%d active_users=%d\n", st.Running, st.Port, len(st.ActiveUsers))
	if st.Message != "" {
		fmt.Println(st.Message)
	}
	return 0, nil
}

func cmdService(paths config.Paths, action string) (int, error) {
	if err := requireRoot(action); err != nil {
		return 1, err
	}
	prov := system.NewProvisioner(paths)
	var err error
	switch action {
	case "start":
		err = prov.Start()
	case "stop":
		err = prov.Stop()
	case "restart":
		err = prov.Restart()
	}
	if err != nil {
		return 1, err
	}
	st, err := prov.Status()
	if err != nil {
		return 1, err
	}
	return writeJSON(st)
}

func cmdStatus(paths config.Paths, args []string) (int, error) {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	prov := system.NewProvisioner(paths)
	st, err := prov.Status()
	if err != nil {
		return 1, err
	}
	if *asJSON {
		return writeJSON(st)
	}
	state := "stopped"
	if st.Running {
		state = fmt.Sprintf("running (pid %d)", st.PID)
	}
	fmt.Printf("status: %s | port: %d | listen: %s | active identities: %d/%d\n",
		state, st.Port, st.ListenAddress, len(st.ActiveUsers), st.TotalIdentities)
	return 0, nil
}

func cmdUninstall(paths config.Paths, args []string) (int, error) {
	if err := requireRoot("uninstall"); err != nil {
		return 1, err
	}
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge-config", false, "also delete persistent flash configuration")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	prov := system.NewProvisioner(paths)
	if err := prov.Uninstall(*purge); err != nil {
		return 1, err
	}
	fmt.Println("unraid-agent-ssh uninstalled cleanly")
	return 0, nil
}

func cmdConfig(paths config.Paths, args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New("config requires a subcommand: get, discover-docker, save-settings, upsert-identity, delete-identity, toggle-identity")
	}
	store := config.NewStore(paths)
	prov := system.NewProvisioner(paths)
	sub := args[0]
	rest := args[1:]

	if sub != "get" && sub != "discover-docker" {
		if err := requireRoot("config " + sub); err != nil {
			return 1, err
		}
	}

	switch sub {
	case "get":
		settings, err := store.LoadSettings()
		if err != nil {
			return 1, err
		}
		ids, err := store.LoadIdentities()
		if err != nil {
			return 1, err
		}
		st, _ := prov.Status()
		leases, _ := lease.NewStore(paths).ListActive(time.Now().UTC())
		return writeJSON(map[string]any{
			"version":    Version,
			"settings":   settings,
			"identities": ids.Identities,
			"status":     st,
			"leases":     leases,
		})

	case "discover-docker":
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return writeJSON(runner.DiscoverDocker(ctx, paths))

	case "save-settings":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			return 1, err
		}
		cfg := config.DefaultSettings()
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return 1, fmt.Errorf("invalid settings JSON: %w", err)
		}
		if err := store.SaveSettings(cfg); err != nil {
			return 1, err
		}
		st, err := prov.Apply()
		if err != nil {
			return 1, err
		}
		return writeJSON(map[string]any{"settings": cfg, "status": st})

	case "upsert-identity":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			return 1, err
		}
		var id config.Identity
		if err := json.Unmarshal(raw, &id); err != nil {
			return 1, fmt.Errorf("invalid identity JSON: %w", err)
		}
		saved, err := store.UpsertIdentity(id)
		if err != nil {
			return 1, err
		}
		st, err := prov.Apply()
		if err != nil {
			return 1, err
		}
		return writeJSON(map[string]any{"identity": saved, "status": st})

	case "delete-identity":
		fs := flag.NewFlagSet("delete-identity", flag.ContinueOnError)
		user := fs.String("user", "", "identity username")
		if err := fs.Parse(rest); err != nil {
			return 2, err
		}
		deleted, err := store.DeleteIdentity(*user)
		if err != nil {
			return 1, err
		}
		if !deleted {
			return 1, fmt.Errorf("identity %q not found", *user)
		}
		st, err := prov.Apply()
		if err != nil {
			return 1, err
		}
		return writeJSON(map[string]any{"deleted": *user, "status": st})

	case "toggle-identity":
		fs := flag.NewFlagSet("toggle-identity", flag.ContinueOnError)
		user := fs.String("user", "", "identity username")
		enabledStr := fs.String("enabled", "", "true or false")
		if err := fs.Parse(rest); err != nil {
			return 2, err
		}
		enabled, err := strconv.ParseBool(strings.ToLower(*enabledStr))
		if err != nil {
			return 2, fmt.Errorf("invalid --enabled value %q", *enabledStr)
		}
		updated, err := store.ToggleIdentity(*user, enabled)
		if err != nil {
			return 1, err
		}
		st, err := prov.Apply()
		if err != nil {
			return 1, err
		}
		return writeJSON(map[string]any{"identity": updated, "status": st})

	default:
		return 2, fmt.Errorf("unknown config subcommand %q", sub)
	}
}

func cmdLease(paths config.Paths, args []string) (int, error) {
	if len(args) == 0 {
		return 2, errors.New("lease requires a subcommand: grant, revoke, status")
	}
	sub := args[0]
	rest := args[1:]
	store := config.NewStore(paths)
	leaseStore := lease.NewStore(paths)

	switch sub {
	case "status":
		fs := flag.NewFlagSet("lease status", flag.ContinueOnError)
		user := fs.String("user", "", "identity username")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return 2, err
		}
		now := time.Now().UTC()
		if *user != "" {
			l, err := leaseStore.Active(*user, now)
			if err != nil {
				return 1, err
			}
			if *asJSON {
				if l == nil {
					return writeJSON(map[string]any{"username": *user, "active": false, "mode": "READ-ONLY"})
				}
				return writeJSON(map[string]any{
					"username":          l.Username,
					"active":            true,
					"mode":              "TEMP-WRITE",
					"scopes":            l.Scopes,
					"granted_at":        l.GrantedAt,
					"expires_at":        l.ExpiresAt,
					"duration_minutes":  l.DurationMinutes,
					"remaining_seconds": l.RemainingSeconds(now),
					"reason":            l.Reason,
					"granted_by":        l.GrantedBy,
				})
			}
			if l == nil {
				fmt.Printf("%s: READ-ONLY (no active write lease)\n", *user)
				return 0, nil
			}
			fmt.Printf("%s: TEMP-WRITE scopes=%s expires_in=%ds at=%s\n",
				l.Username, strings.Join(l.Scopes, ","), l.RemainingSeconds(now), l.ExpiresAt.Format(time.RFC3339))
			return 0, nil
		}
		active, err := leaseStore.ListActive(now)
		if err != nil {
			return 1, err
		}
		if *asJSON {
			return writeJSON(active)
		}
		if len(active) == 0 {
			fmt.Println("No active write leases (all identities are READ-ONLY).")
			return 0, nil
		}
		for _, l := range active {
			fmt.Printf("%s: TEMP-WRITE scopes=%s expires_in=%ds at=%s\n",
				l.Username, strings.Join(l.Scopes, ","), l.RemainingSeconds(now), l.ExpiresAt.Format(time.RFC3339))
		}
		return 0, nil

	case "grant":
		if err := requireRoot("lease grant"); err != nil {
			return 1, err
		}
		fs := flag.NewFlagSet("lease grant", flag.ContinueOnError)
		user := fs.String("user", "", "identity username")
		minutes := fs.Int("minutes", 0, "lease duration in minutes")
		scopesRaw := fs.String("scopes", "", "comma-separated write scope names")
		grantAll := fs.Bool("all", false, "grant all configured write scopes for this identity")
		reason := fs.String("reason", "", "optional reason recorded in audit log")
		grantedBy := fs.String("granted-by", "cli", "origin: cli or webui")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return 2, err
		}
		if *user == "" {
			return 2, errors.New("--user is required")
		}
		settings, err := store.LoadSettings()
		if err != nil {
			return 1, err
		}
		id, found, err := store.FindIdentity(*user)
		if err != nil {
			return 1, err
		}
		if !found {
			return 1, fmt.Errorf("identity %q not found", *user)
		}
		var scopeList []string
		if strings.TrimSpace(*scopesRaw) != "" {
			scopeList = strings.Split(*scopesRaw, ",")
		}
		l, err := leaseStore.Grant(id, settings, *minutes, scopeList, *grantAll, *reason, *grantedBy, time.Now().UTC())
		if err != nil {
			return 1, err
		}
		auditLog := &audit.Logger{Path: paths.AuditLogFile, SyslogAudit: settings.SyslogAudit}
		_ = auditLog.Log(audit.Entry{
			User:       l.Username,
			Command:    fmt.Sprintf("lease grant minutes=%d scopes=%s by=%s", l.DurationMinutes, strings.Join(l.Scopes, ","), l.GrantedBy),
			Action:     "admin:lease-grant",
			Decision:   "allow",
			Reason:     l.Reason,
			LeaseScope: strings.Join(l.Scopes, ","),
			ExitCode:   0,
		})
		if *asJSON {
			return writeJSON(l)
		}
		fmt.Printf("GRANTED: %s TEMP-WRITE for %dm (expires %s) scopes=%s\n",
			l.Username, l.DurationMinutes, l.ExpiresAt.Format(time.RFC3339), strings.Join(l.Scopes, ","))
		return 0, nil

	case "revoke":
		if err := requireRoot("lease revoke"); err != nil {
			return 1, err
		}
		fs := flag.NewFlagSet("lease revoke", flag.ContinueOnError)
		user := fs.String("user", "", "identity username")
		all := fs.Bool("all", false, "revoke all active leases")
		asJSON := fs.Bool("json", false, "output JSON")
		if err := fs.Parse(rest); err != nil {
			return 2, err
		}
		settings, _ := store.LoadSettings()
		auditLog := &audit.Logger{Path: paths.AuditLogFile, SyslogAudit: settings.SyslogAudit}
		if *all {
			count, err := leaseStore.RevokeAll()
			if err != nil {
				return 1, err
			}
			_ = auditLog.Log(audit.Entry{
				User:     "*",
				Command:  "lease revoke --all",
				Action:   "admin:lease-revoke",
				Decision: "allow",
				Reason:   fmt.Sprintf("revoked %d lease(s)", count),
				ExitCode: 0,
			})
			if *asJSON {
				return writeJSON(map[string]any{"revoked_count": count})
			}
			fmt.Printf("REVOKED: %d lease(s); all identities returned to READ-ONLY\n", count)
			return 0, nil
		}
		if *user == "" {
			return 2, errors.New("specify --user <name> or --all")
		}
		revoked, err := leaseStore.Revoke(*user)
		if err != nil {
			return 1, err
		}
		_ = auditLog.Log(audit.Entry{
			User:     *user,
			Command:  "lease revoke --user " + *user,
			Action:   "admin:lease-revoke",
			Decision: "allow",
			ExitCode: 0,
		})
		if *asJSON {
			return writeJSON(map[string]any{"username": *user, "revoked": revoked})
		}
		if revoked {
			fmt.Printf("REVOKED: %s returned to READ-ONLY\n", *user)
		} else {
			fmt.Printf("%s: already READ-ONLY (no active lease)\n", *user)
		}
		return 0, nil

	default:
		return 2, fmt.Errorf("unknown lease subcommand %q (expected grant, revoke, status)", sub)
	}
}

func cmdAudit(paths config.Paths, args []string) (int, error) {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	tail := fs.Int("tail", 100, "number of entries to return")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2, err
	}
	entries, err := audit.Tail(paths.AuditLogFile, *tail)
	if err != nil {
		return 1, err
	}
	if *asJSON {
		return writeJSON(entries)
	}
	for _, e := range entries {
		fmt.Printf("%s user=%s ip=%s decision=%s action=%s exit=%d cmd=%q\n",
			e.Timestamp, e.User, e.ClientIP, e.Decision, e.Action, e.ExitCode, e.Command)
	}
	return 0, nil
}

func writeJSON(v any) (int, error) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return 1, err
	}
	return 0, nil
}

package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/policy"
)

// System binary directories are searched before /usr/local to prevent binary shadowing.
const safePath = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"

// Runner executes authorized policy plans safely with timeouts and fail-closed privilege dropping.
type Runner struct {
	Paths    config.Paths
	Settings config.Settings
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
}

func (r *Runner) Execute(id config.Identity, plan *policy.Plan) (int, error) {
	timeout := time.Duration(r.Settings.CommandTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	switch plan.Kind {
	case policy.KindCapabilities:
		if err := r.writeCapabilities(id, plan); err != nil {
			return 1, err
		}
		return 0, nil

	case policy.KindLeaseStatus:
		if err := r.writeLeaseStatus(id, plan); err != nil {
			return 1, err
		}
		return 0, nil

	case policy.KindArrayStatus:
		st, err := ReadArrayStatus(r.Paths.VarIniFile(), r.Paths.DisksIniFile())
		if err != nil {
			return 1, err
		}
		if err := WriteArrayStatus(r.Stdout, st, plan.JSONOutput); err != nil {
			return 1, err
		}
		return 0, nil

	case policy.KindSyslog:
		if err := tailFile(r.Paths.SyslogFile, plan.Lines, r.Stdout); err != nil {
			return 1, err
		}
		return 0, nil

	case policy.KindReadFile:
		if err := r.runReadFile(id, plan); err != nil {
			return 1, err
		}
		return 0, nil

	case policy.KindWriteFile:
		if err := r.runWriteFile(ctx, plan); err != nil {
			return 1, err
		}
		return 0, nil

	case policy.KindDockerPS:
		return r.runDockerPS(ctx, id, plan)

	case policy.KindDockerInspect:
		return r.runDockerInspect(ctx, plan)

	case policy.KindExec, policy.KindDockerLogs, policy.KindDockerRestart:
		return r.runExternal(ctx, id, plan)

	default:
		return 1, fmt.Errorf("unknown plan kind %q", plan.Kind)
	}
}

func (r *Runner) runExternal(ctx context.Context, id config.Identity, plan *policy.Plan) (int, error) {
	binPath, err := resolveSafeBinary(plan.Binary)
	if err != nil {
		return 127, err
	}
	cmd := exec.CommandContext(ctx, binPath, plan.Args...)
	cmd.Stdout = r.Stdout
	cmd.Stderr = r.Stderr
	cmd.Env = []string{
		"PATH=" + safePath,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
	}
	if !plan.NeedsRoot {
		if err := applyDropPrivileges(cmd, id); err != nil {
			return 126, err
		}
	}

	err = cmd.Run()
	if err == nil {
		return 0, nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return 124, fmt.Errorf("command timed out after %ds", r.Settings.CommandTimeoutSec)
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 1, err
}

func (r *Runner) runDockerInspect(ctx context.Context, plan *policy.Plan) (int, error) {
	binPath, err := resolveSafeBinary("docker")
	if err != nil {
		return 127, err
	}
	cmd := exec.CommandContext(ctx, binPath, plan.Args...)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = r.Stderr
	cmd.Env = []string{"PATH=" + safePath, "LANG=C.UTF-8"}

	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return 124, fmt.Errorf("command timed out after %ds", r.Settings.CommandTimeoutSec)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}

	// Fail closed: return known-safe fields only, so container secrets/API keys are never exposed.
	sanitized, err := StripDockerInspectSecrets(outBuf.Bytes())
	if err != nil {
		return 1, fmt.Errorf("failed to sanitize docker inspect output: %w", err)
	}
	if _, err := r.Stdout.Write(sanitized); err != nil {
		return 1, err
	}
	return 0, nil
}

// inspectFields lists the docker inspect fields an agent may see. A nil value keeps
// the field as it is; a nested map keeps only the fields it names. Everything else is
// dropped: Env, Args, Cmd, Entrypoint, Labels, Healthcheck and health-check output can
// all hold passwords, tokens or API keys.
var inspectFields = map[string]any{
	"Id":           nil,
	"Name":         nil,
	"Created":      nil,
	"Image":        nil,
	"RestartCount": nil,
	"State": map[string]any{
		"Status":     nil,
		"Running":    nil,
		"Paused":     nil,
		"Restarting": nil,
		"OOMKilled":  nil,
		"Dead":       nil,
		"Pid":        nil,
		"ExitCode":   nil,
		"StartedAt":  nil,
		"FinishedAt": nil,
		"Health": map[string]any{
			"Status":        nil,
			"FailingStreak": nil,
		},
	},
	"Config": map[string]any{
		"Image":        nil,
		"User":         nil,
		"ExposedPorts": nil,
	},
	"HostConfig": map[string]any{
		"NetworkMode":   nil,
		"RestartPolicy": nil,
		"PortBindings":  nil,
		"Privileged":    nil,
		"Memory":        nil,
		"NanoCpus":      nil,
	},
	"Mounts": nil,
	"NetworkSettings": map[string]any{
		"Ports": nil,
	},
}

// keepFields returns a copy of in with only the fields named in allow.
func keepFields(in, allow map[string]any) map[string]any {
	out := make(map[string]any, len(allow))
	for k, sub := range allow {
		v, ok := in[k]
		if !ok {
			continue
		}
		if sub == nil {
			out[k] = v
			continue
		}
		if m, ok := v.(map[string]any); ok {
			out[k] = keepFields(m, sub.(map[string]any))
		}
	}
	return out
}

// StripDockerInspectSecrets reduces docker inspect JSON output to inspectFields
// so container secrets (passwords, tokens, API keys) are never leaked to agents.
func StripDockerInspectSecrets(raw []byte) ([]byte, error) {
	var items []map[string]any
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, err
	}
	for i, item := range items {
		items[i] = keepFields(item, inspectFields)
	}
	out, err := json.MarshalIndent(items, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

type dockerPSRow struct {
	ID     string `json:"ID"`
	Names  string `json:"Names"`
	Image  string `json:"Image"`
	State  string `json:"State"`
	Status string `json:"Status"`
}

func (r *Runner) runDockerPS(ctx context.Context, id config.Identity, plan *policy.Plan) (int, error) {
	binPath, err := resolveSafeBinary("docker")
	if err != nil {
		return 127, err
	}
	args := []string{"ps"}
	if plan.DockerAll {
		args = append(args, "-a")
	}
	args = append(args, "--format", "{{json .}}")

	cmd := exec.CommandContext(ctx, binPath, args...)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = r.Stderr
	cmd.Env = []string{"PATH=" + safePath, "LANG=C.UTF-8"}

	if err := cmd.Run(); err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return 124, fmt.Errorf("command timed out after %ds", r.Settings.CommandTimeoutSec)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 1, err
	}

	filtered := make([]dockerPSRow, 0)
	scanner := bufio.NewScanner(&outBuf)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var row dockerPSRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			continue
		}
		matched := false
		for _, n := range strings.Split(row.Names, ",") {
			name := strings.TrimPrefix(strings.TrimSpace(n), "/")
			if slices.Contains(id.Capabilities.Docker.AllowedContainers, name) {
				matched = true
				break
			}
		}
		if matched {
			filtered = append(filtered, row)
		}
	}

	if plan.JSONOutput {
		enc := json.NewEncoder(r.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(filtered); err != nil {
			return 1, err
		}
		return 0, nil
	}

	fmt.Fprintln(r.Stdout, "CONTAINER ID\tNAME\tIMAGE\tSTATE\tSTATUS")
	for _, row := range filtered {
		fmt.Fprintf(r.Stdout, "%s\t%s\t%s\t%s\t%s\n", row.ID, row.Names, row.Image, row.State, row.Status)
	}
	return 0, nil
}

func (r *Runner) writeLeaseStatus(id config.Identity, plan *policy.Plan) error {
	now := time.Now().UTC()
	l := plan.ActiveLease
	if plan.JSONOutput {
		payload := map[string]any{
			"username": id.Username,
			"mode":     "READ-ONLY",
		}
		if l != nil {
			payload["mode"] = "TEMP-WRITE"
			payload["scopes"] = l.Scopes
			payload["granted_at"] = l.GrantedAt.Format(time.RFC3339)
			payload["expires_at"] = l.ExpiresAt.Format(time.RFC3339)
			payload["remaining_seconds"] = l.RemainingSeconds(now)
			payload["granted_by"] = l.GrantedBy
			if l.Reason != "" {
				payload["reason"] = l.Reason
			}
		}
		enc := json.NewEncoder(r.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}
	if l == nil {
		fmt.Fprintln(r.Stdout, "MODE: READ-ONLY (no active write lease)")
		return nil
	}
	fmt.Fprintf(r.Stdout, "MODE: TEMP-WRITE (expires in %ds, at %s)\n", l.RemainingSeconds(now), l.ExpiresAt.Format(time.RFC3339))
	fmt.Fprintf(r.Stdout, "SCOPES: %s\n", strings.Join(l.Scopes, ", "))
	if l.Reason != "" {
		fmt.Fprintf(r.Stdout, "REASON: %s\n", l.Reason)
	}
	return nil
}

func (r *Runner) runReadFile(id config.Identity, plan *policy.Plan) error {
	const maxCatBytes int64 = 1024 * 1024

	resolved, err := filepath.EvalSymlinks(plan.FilePath)
	if err != nil {
		return fmt.Errorf("resolve path %q: %w", plan.FilePath, err)
	}
	if config.IsSecretPath(resolved) {
		return fmt.Errorf("resolved path %q matches secret denylist", resolved)
	}
	var exact, prefixes []string
	for _, rule := range id.Capabilities.Files.ReadPaths {
		if strings.HasSuffix(rule, "/") {
			prefixes = append(prefixes, rule)
		} else {
			exact = append(exact, rule)
		}
	}
	if !config.PathAllowedByRule(resolved, exact, prefixes) {
		return fmt.Errorf("resolved path %q is outside read_paths allowlist", resolved)
	}

	st, err := os.Stat(resolved)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("refusing to read non-regular file %q", resolved)
	}

	switch plan.FileMode {
	case "tail":
		return tailFile(resolved, plan.Lines, r.Stdout)
	case "head":
		return headFile(resolved, plan.Lines, r.Stdout)
	case "cat":
		f, err := os.Open(resolved)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = io.Copy(r.Stdout, io.LimitReader(f, maxCatBytes))
		return err
	default:
		return fmt.Errorf("unsupported file mode %q", plan.FileMode)
	}
}

func headFile(path string, lines int, w io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if lines <= 0 {
		return nil
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	count := 0
	for scanner.Scan() && count < lines {
		if _, err := w.Write(scanner.Bytes()); err != nil {
			return err
		}
		if _, err := w.Write([]byte{'\n'}); err != nil {
			return err
		}
		count++
	}
	return scanner.Err()
}

func (r *Runner) runWriteFile(ctx context.Context, plan *policy.Plan) error {
	if plan.WriteScope == nil || plan.ActiveLease == nil {
		return errors.New("write-file requires an active write lease and matched scope")
	}
	if config.IsNeverWritable(plan.FilePath) || config.IsSecretPath(plan.FilePath) {
		return fmt.Errorf("target %q is blocked by security invariants", plan.FilePath)
	}

	parentDir := filepath.Dir(plan.FilePath)
	resolvedParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		return fmt.Errorf("resolve parent directory %q: %w", parentDir, err)
	}
	resolvedTarget := filepath.Join(resolvedParent, filepath.Base(plan.FilePath))
	if config.IsNeverWritable(resolvedTarget) || config.IsSecretPath(resolvedTarget) {
		return fmt.Errorf("resolved target %q is blocked by security invariants", resolvedTarget)
	}
	if !config.PathAllowedByRule(resolvedTarget, plan.WriteScope.AllowedPaths, plan.WriteScope.AllowedPrefixes) {
		return fmt.Errorf("resolved target %q escapes write scope %q", resolvedTarget, plan.WriteScope.Name)
	}

	var existingMode os.FileMode = 0o644
	if strings.HasSuffix(resolvedTarget, ".sh") {
		existingMode = 0o755
	}
	exists := false
	if lst, err := os.Lstat(resolvedTarget); err == nil {
		if lst.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %q", resolvedTarget)
		}
		if !lst.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file %q", resolvedTarget)
		}
		exists = true
		existingMode = lst.Mode().Perm()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	maxBytes := plan.MaxWriteBytes
	if maxBytes <= 0 {
		maxBytes = config.DefaultMaxWriteBytes
	}
	stdin := r.Stdin
	if stdin == nil {
		stdin = os.Stdin
	}
	data, err := io.ReadAll(io.LimitReader(stdin, int64(maxBytes)+1))
	if err != nil {
		return fmt.Errorf("read stdin payload: %w", err)
	}
	if len(data) == 0 {
		return errors.New("empty stdin payload refused")
	}
	if len(data) > maxBytes {
		return fmt.Errorf("stdin payload exceeds max_write_bytes (%d bytes)", maxBytes)
	}

	ext := strings.ToLower(filepath.Ext(resolvedTarget))
	tmp, err := os.CreateTemp(resolvedParent, ".agent-write-*"+ext)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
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
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if plan.WriteScope.ValidateSyntax {
		if err := validateSyntax(ctx, ext, tmpPath, data); err != nil {
			return err
		}
	}

	if exists && plan.WriteScope.Backup {
		backupPath := fmt.Sprintf("%s.bak-%s", resolvedTarget, time.Now().Format("20060102-150405"))
		orig, err := os.ReadFile(resolvedTarget)
		if err != nil {
			return fmt.Errorf("read existing file for backup: %w", err)
		}
		if err := os.WriteFile(backupPath, orig, existingMode); err != nil {
			return fmt.Errorf("write backup %q: %w", backupPath, err)
		}
		fmt.Fprintf(r.Stdout, "BACKUP: %s\n", backupPath)
	}

	_ = os.Chmod(tmpPath, existingMode)
	if err := os.Rename(tmpPath, resolvedTarget); err != nil {
		return fmt.Errorf("atomic replace failed: %w", err)
	}
	cleanup = false
	fmt.Fprintf(r.Stdout, "WROTE: %s (%d bytes)\n", resolvedTarget, len(data))
	return nil
}

func validateSyntax(ctx context.Context, ext, filePath string, data []byte) error {
	switch ext {
	case ".sh":
		bashBin, err := resolveSafeBinary("bash")
		if err != nil {
			return nil
		}
		cmd := exec.CommandContext(ctx, bashBin, "-n", filePath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("shell syntax validation failed: %s", strings.TrimSpace(string(out)))
		}
	case ".py":
		pyBin, err := resolveSafeBinary("python3")
		if err != nil {
			return nil
		}
		cmd := exec.CommandContext(ctx, pyBin, "-m", "py_compile", filePath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("python syntax validation failed: %s", strings.TrimSpace(string(out)))
		}
	case ".json":
		if !json.Valid(data) {
			return errors.New("JSON syntax validation failed")
		}
	}
	return nil
}

func (r *Runner) writeCapabilities(id config.Identity, plan *policy.Plan) error {
	asJSON := plan.JSONOutput
	now := time.Now().UTC()
	var leaseSummary any
	mode := "READ-ONLY"
	if plan.ActiveLease != nil {
		mode = "TEMP-WRITE"
		leaseSummary = map[string]any{
			"scopes":            plan.ActiveLease.Scopes,
			"expires_at":        plan.ActiveLease.ExpiresAt.Format(time.RFC3339),
			"remaining_seconds": plan.ActiveLease.RemainingSeconds(now),
		}
	}
	if asJSON {
		payload := map[string]any{
			"username":     id.Username,
			"preset":       id.Preset,
			"mode":         mode,
			"active_lease": leaseSummary,
			"capabilities": id.Capabilities,
			"limits": map[string]int{
				"max_log_lines":       r.Settings.MaxLogLines,
				"command_timeout_sec": r.Settings.CommandTimeoutSec,
			},
		}
		enc := json.NewEncoder(r.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	fmt.Fprintf(r.Stdout, "Identity: %s (mode: %s)\n", id.Username, mode)
	fmt.Fprintln(r.Stdout, "Allowed commands:")
	fmt.Fprintln(r.Stdout, "  - capabilities [--json] | help")
	fmt.Fprintln(r.Stdout, "  - lease-status [--json]")
	d := id.Capabilities.Diagnostics
	if d.Enabled {
		if d.Array {
			fmt.Fprintln(r.Stdout, "  - array-status [--json] | unraid-status [--json]")
		}
		if d.System {
			fmt.Fprintln(r.Stdout, "  - uptime [-p|-s], uname [-a|-r|-s|-m|-n], df [-h|-T|-P], free [-h|-m], lsblk [-f|-J]")
		}
		if d.ZFS {
			fmt.Fprintln(r.Stdout, "  - zpool status [pool], zpool list [pool], zfs list [dataset]")
		}
		if d.SMART {
			fmt.Fprintln(r.Stdout, "  - smartctl [-H|-i|-A|-a|-j] /dev/sdX|/dev/nvmeXnY")
		}
		if d.Syslog {
			fmt.Fprintf(r.Stdout, "  - syslog [--lines N] | tail -n N /var/log/syslog (max %d lines)\n", r.Settings.MaxLogLines)
		}
	}
	dk := id.Capabilities.Docker
	if dk.Enabled {
		fmt.Fprintf(r.Stdout, "  - docker actions: %s (inspect returns safe fields only)\n", strings.Join(dk.Actions, ", "))
		if len(dk.AllowedContainers) == 0 {
			fmt.Fprintln(r.Stdout, "  - allowed containers: (none)")
		} else {
			fmt.Fprintf(r.Stdout, "  - allowed containers: %s\n", strings.Join(dk.AllowedContainers, ", "))
		}
	}
	fc := id.Capabilities.Files
	if fc.Enabled {
		if len(fc.ReadPaths) > 0 {
			fmt.Fprintf(r.Stdout, "  - file read (cat/head/tail): %s\n", strings.Join(fc.ReadPaths, ", "))
		}
		if len(fc.WriteScopes) > 0 {
			names := make([]string, 0, len(fc.WriteScopes))
			for _, sc := range fc.WriteScopes {
				names = append(names, sc.Name)
			}
			fmt.Fprintf(r.Stdout, "  - lease-gated write scopes: %s\n", strings.Join(names, ", "))
		}
	}
	return nil
}

// tailFile reads the last `lines` lines by seeking backwards from EOF in chunks
// (capped at 4 MiB total read so large RAM syslogs never stall or exhaust memory).
func tailFile(path string, lines int, w io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("read syslog: %w", err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return err
	}
	size := st.Size()
	if size == 0 || lines <= 0 {
		return nil
	}

	const chunkSize int64 = 64 * 1024
	const maxReadBytes int64 = 4 * 1024 * 1024

	offset := size
	var collected []byte
	newlines := 0
	var totalRead int64

	for offset > 0 && newlines <= lines && totalRead < maxReadBytes {
		readSize := chunkSize
		if offset < readSize {
			readSize = offset
		}
		offset -= readSize
		buf := make([]byte, readSize)
		n, err := f.ReadAt(buf, offset)
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		buf = buf[:n]
		totalRead += int64(n)
		newlines += bytes.Count(buf, []byte{'\n'})
		collected = append(buf, collected...)
	}

	// Trim trailing newline before splitting so we count exact lines cleanly.
	collected = bytes.TrimSuffix(collected, []byte{'\n'})
	if len(collected) == 0 {
		return nil
	}
	allLines := bytes.Split(collected, []byte{'\n'})
	if len(allLines) > lines {
		allLines = allLines[len(allLines)-lines:]
	}
	for _, line := range allLines {
		if _, err := w.Write(line); err != nil {
			return err
		}
		if _, err := w.Write([]byte{'\n'}); err != nil {
			return err
		}
	}
	return nil
}

func resolveSafeBinary(name string) (string, error) {
	for _, dir := range strings.Split(safePath, ":") {
		candidate := dir + "/" + name
		st, err := os.Stat(candidate)
		if err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("binary %q not found in safe system PATH", name)
}

// applyDropPrivileges enforces a fail-closed privilege drop when running as root.
func applyDropPrivileges(cmd *exec.Cmd, id config.Identity) error {
	if os.Geteuid() != 0 {
		return nil
	}
	uid, gid, err := resolveDropCredential(os.Getenv("SUDO_UID"), os.Getenv("SUDO_GID"), id)
	if err != nil {
		return err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid: uid,
			Gid: gid,
		},
	}
	return nil
}

func resolveDropCredential(sudoUID, sudoGID string, id config.Identity) (uint32, uint32, error) {
	if sudoUID == "" || sudoGID == "" {
		return 0, 0, errors.New("refusing unprivileged execution as root: SUDO_UID/SUDO_GID not set")
	}
	uid, err1 := strconv.ParseUint(sudoUID, 10, 32)
	gid, err2 := strconv.ParseUint(sudoGID, 10, 32)
	if err1 != nil || err2 != nil {
		return 0, 0, errors.New("refusing unprivileged execution as root: invalid SUDO_UID/SUDO_GID")
	}
	if uid == 0 || gid == 0 {
		return 0, 0, errors.New("refusing unprivileged execution with root UID/GID")
	}
	if int(uid) < config.MinUID || int(uid) > config.MaxUID {
		return 0, 0, fmt.Errorf("refusing unprivileged execution: SUDO_UID %d outside managed range", uid)
	}
	if id.UID > 0 && int(uid) != id.UID {
		return 0, 0, fmt.Errorf("refusing unprivileged execution: SUDO_UID %d does not match identity UID %d", uid, id.UID)
	}
	return uint32(uid), uint32(gid), nil
}

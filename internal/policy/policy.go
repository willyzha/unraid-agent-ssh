package policy

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/sailingbikeruk/unraid-agent-ssh/internal/config"
	"github.com/sailingbikeruk/unraid-agent-ssh/internal/lease"
)

type PlanKind string

const (
	KindCapabilities  PlanKind = "capabilities"
	KindLeaseStatus   PlanKind = "lease_status"
	KindArrayStatus   PlanKind = "array_status"
	KindSyslog        PlanKind = "syslog"
	KindReadFile      PlanKind = "read_file"
	KindWriteFile     PlanKind = "write_file"
	KindExec          PlanKind = "exec"
	KindDockerPS      PlanKind = "docker_ps"
	KindDockerStatus  PlanKind = "docker_status"
	KindDockerLogs    PlanKind = "docker_logs"
	KindDockerInspect PlanKind = "docker_inspect"
	KindDockerRestart PlanKind = "docker_restart"
)

// Plan is a fully validated, authorized execution plan produced from SSH_ORIGINAL_COMMAND.
type Plan struct {
	Kind              PlanKind
	Action            string
	Binary            string
	Args              []string
	NeedsRoot         bool
	JSONOutput        bool
	Lines             int
	DockerAll         bool
	Container         string
	RequireStackCheck bool
	FilePath          string
	FileMode          string // "cat", "head", "tail"
	WriteScope        *config.WriteScope
	MaxWriteBytes     int
	ActiveLease       *lease.Lease
	LeaseScopeName    string
}

var (
	smartDeviceRe = regexp.MustCompile(`^/dev/(sd[a-z]{1,2}|nvme[0-9]+n[0-9]+)$`)
	zfsPoolRe     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$`)
	zfsDatasetRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_./-]{0,127}$`)
	dfMountPathRe = regexp.MustCompile(`^/(|boot|mnt(/[a-zA-Z0-9_.-]+)*)$`)
	dockerSinceRe = regexp.MustCompile(`^[0-9a-zA-Z:T.+-]{1,40}$`)
)

// Authorize parses rawCmd and checks it strictly against id's enabled capabilities
// with no active write lease (READ-ONLY).
func Authorize(id config.Identity, settings config.Settings, rawCmd string) (*Plan, error) {
	return AuthorizeWithLease(id, settings, nil, rawCmd)
}

// AuthorizeWithLease parses rawCmd and checks it strictly against id's enabled
// capabilities plus an optional active RAM-only write lease.
func AuthorizeWithLease(id config.Identity, settings config.Settings, activeLease *lease.Lease, rawCmd string) (*Plan, error) {
	if !id.Enabled {
		return nil, errors.New("identity is disabled")
	}
	tokens, err := Tokenize(rawCmd)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return &Plan{
			Kind:        KindCapabilities,
			Action:      "builtin:capabilities",
			ActiveLease: activeLease,
		}, nil
	}

	cmd := tokens[0]
	args := tokens[1:]

	switch cmd {
	case "help", "capabilities":
		plan, err := parseCapabilities(args)
		if err != nil {
			return nil, err
		}
		plan.ActiveLease = activeLease
		return plan, nil
	case "lease-status":
		return parseLeaseStatus(activeLease, args)
	case "array-status", "unraid-status":
		return parseArrayStatus(id, args)
	case "uptime":
		return parseUptime(id, args)
	case "uname":
		return parseUname(id, args)
	case "df":
		return parseDF(id, args)
	case "free":
		return parseFree(id, args)
	case "lsblk":
		return parseLSBLK(id, args)
	case "zpool":
		return parseZpool(id, args)
	case "zfs":
		return parseZFS(id, args)
	case "smartctl":
		return parseSmartctl(id, args)
	case "syslog":
		return parseSyslog(id, settings, args)
	case "cat":
		return parseReadFile(id, settings, "cat", args)
	case "head":
		return parseReadFile(id, settings, "head", args)
	case "tail":
		return parseTail(id, settings, args)
	case "write-file":
		return parseWriteFile(id, activeLease, args)
	case "docker":
		return parseDocker(id, settings, activeLease, args)
	default:
		return nil, fmt.Errorf("command %q is not allowed", cmd)
	}
}

func parseLeaseStatus(activeLease *lease.Lease, args []string) (*Plan, error) {
	jsonOut := false
	for _, a := range args {
		switch a {
		case "--json":
			jsonOut = true
		default:
			return nil, fmt.Errorf("unsupported flag %q for lease-status", a)
		}
	}
	return &Plan{
		Kind:        KindLeaseStatus,
		Action:      "builtin:lease-status",
		JSONOutput:  jsonOut,
		ActiveLease: activeLease,
	}, nil
}

func parseCapabilities(args []string) (*Plan, error) {
	jsonOut := false
	for _, a := range args {
		switch a {
		case "--json":
			jsonOut = true
		default:
			return nil, fmt.Errorf("unsupported flag %q for capabilities", a)
		}
	}
	return &Plan{
		Kind:       KindCapabilities,
		Action:     "builtin:capabilities",
		JSONOutput: jsonOut,
	}, nil
}

func requireDiag(id config.Identity, enabled bool, section string) error {
	if !id.Capabilities.Diagnostics.Enabled || !enabled {
		return fmt.Errorf("diagnostics.%s capability is not granted to %s", section, id.Username)
	}
	return nil
}

func parseArrayStatus(id config.Identity, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.Array, "array"); err != nil {
		return nil, err
	}
	jsonOut := false
	for _, a := range args {
		switch a {
		case "--json":
			jsonOut = true
		default:
			return nil, fmt.Errorf("unsupported flag %q for array-status", a)
		}
	}
	return &Plan{
		Kind:       KindArrayStatus,
		Action:     "diagnostics:array-status",
		NeedsRoot:  true,
		JSONOutput: jsonOut,
	}, nil
}

func parseUptime(id config.Identity, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.System, "system"); err != nil {
		return nil, err
	}
	allowed := []string{"-p", "-s"}
	for _, a := range args {
		if !slices.Contains(allowed, a) {
			return nil, fmt.Errorf("unsupported flag %q for uptime", a)
		}
	}
	return &Plan{
		Kind:   KindExec,
		Action: "diagnostics:uptime",
		Binary: "uptime",
		Args:   args,
	}, nil
}

func parseUname(id config.Identity, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.System, "system"); err != nil {
		return nil, err
	}
	allowed := []string{"-a", "-r", "-s", "-m", "-n"}
	for _, a := range args {
		if !slices.Contains(allowed, a) {
			return nil, fmt.Errorf("unsupported flag %q for uname", a)
		}
	}
	return &Plan{
		Kind:   KindExec,
		Action: "diagnostics:uname",
		Binary: "uname",
		Args:   args,
	}, nil
}

func parseDF(id config.Identity, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.System, "system"); err != nil {
		return nil, err
	}
	allowedFlags := []string{"-h", "-T", "-P", "-k", "-m", "-i"}
	outArgs := make([]string, 0, len(args))
	pathSeen := false
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if !slices.Contains(allowedFlags, a) {
				return nil, fmt.Errorf("unsupported flag %q for df", a)
			}
			outArgs = append(outArgs, a)
			continue
		}
		if pathSeen {
			return nil, errors.New("df accepts at most one path argument")
		}
		if strings.Contains(a, "..") || !dfMountPathRe.MatchString(a) {
			return nil, fmt.Errorf("path %q is not allowed for df", a)
		}
		pathSeen = true
		outArgs = append(outArgs, "--", a)
	}
	return &Plan{
		Kind:   KindExec,
		Action: "diagnostics:df",
		Binary: "df",
		Args:   outArgs,
	}, nil
}

func parseFree(id config.Identity, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.System, "system"); err != nil {
		return nil, err
	}
	allowed := []string{"-h", "-m", "-g", "-b", "-k", "-t"}
	for _, a := range args {
		if !slices.Contains(allowed, a) {
			return nil, fmt.Errorf("unsupported flag %q for free", a)
		}
	}
	return &Plan{
		Kind:   KindExec,
		Action: "diagnostics:free",
		Binary: "free",
		Args:   args,
	}, nil
}

func parseLSBLK(id config.Identity, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.System, "system"); err != nil {
		return nil, err
	}
	allowed := []string{"-f", "-J", "-b", "-d", "-n", "-p", "-a"}
	for _, a := range args {
		if !slices.Contains(allowed, a) {
			return nil, fmt.Errorf("unsupported flag %q for lsblk", a)
		}
	}
	return &Plan{
		Kind:   KindExec,
		Action: "diagnostics:lsblk",
		Binary: "lsblk",
		Args:   args,
	}, nil
}

func parseZpool(id config.Identity, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.ZFS, "zfs"); err != nil {
		return nil, err
	}
	if len(args) == 0 {
		return nil, errors.New("zpool requires a read-only subcommand: status or list")
	}
	sub := args[0]
	rest := args[1:]
	out := []string{sub}

	var allowedFlags []string
	switch sub {
	case "status":
		allowedFlags = []string{"-v", "-x", "-p", "-P"}
	case "list":
		allowedFlags = []string{"-H", "-p", "-v"}
	default:
		return nil, fmt.Errorf("zpool subcommand %q is not allowed (permitted: status, list)", sub)
	}

	poolSeen := false
	for _, a := range rest {
		if strings.HasPrefix(a, "-") {
			if !slices.Contains(allowedFlags, a) {
				return nil, fmt.Errorf("unsupported flag %q for zpool %s", a, sub)
			}
			out = append(out, a)
			continue
		}
		if poolSeen {
			return nil, errors.New("zpool accepts at most one pool name")
		}
		if !zfsPoolRe.MatchString(a) {
			return nil, fmt.Errorf("invalid zpool name %q", a)
		}
		poolSeen = true
		out = append(out, a)
	}

	return &Plan{
		Kind:   KindExec,
		Action: "diagnostics:zpool:" + sub,
		Binary: "zpool",
		Args:   out,
	}, nil
}

func parseZFS(id config.Identity, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.ZFS, "zfs"); err != nil {
		return nil, err
	}
	if len(args) == 0 || args[0] != "list" {
		return nil, errors.New("only 'zfs list' is allowed")
	}
	out := []string{"list"}
	datasetSeen := false
	for i := 1; i < len(args); i++ {
		a := args[i]
		switch a {
		case "-H", "-p", "-r":
			out = append(out, a)
		case "-t":
			if i+1 >= len(args) {
				return nil, errors.New("zfs list -t requires a dataset type")
			}
			i++
			typ := args[i]
			if !slices.Contains([]string{"filesystem", "volume", "snapshot", "all"}, typ) {
				return nil, fmt.Errorf("unsupported zfs list -t type %q", typ)
			}
			out = append(out, "-t", typ)
		case "-d":
			if i+1 >= len(args) {
				return nil, errors.New("zfs list -d requires a depth")
			}
			i++
			depth, err := strconv.Atoi(args[i])
			if err != nil || depth < 1 || depth > 5 {
				return nil, errors.New("zfs list -d depth must be 1..5")
			}
			out = append(out, "-d", strconv.Itoa(depth))
		default:
			if strings.HasPrefix(a, "-") {
				return nil, fmt.Errorf("unsupported flag %q for zfs list", a)
			}
			if datasetSeen {
				return nil, errors.New("zfs list accepts at most one dataset name")
			}
			if strings.Contains(a, "..") || !zfsDatasetRe.MatchString(a) {
				return nil, fmt.Errorf("invalid zfs dataset %q", a)
			}
			datasetSeen = true
			out = append(out, a)
		}
	}
	return &Plan{
		Kind:   KindExec,
		Action: "diagnostics:zfs:list",
		Binary: "zfs",
		Args:   out,
	}, nil
}

func parseSmartctl(id config.Identity, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.SMART, "smart"); err != nil {
		return nil, err
	}
	if len(args) == 0 {
		return nil, errors.New("smartctl requires flags and a block device (e.g. smartctl -H /dev/sda)")
	}
	allowedFlags := []string{"-H", "-i", "-A", "-a", "-j", "-x"}
	allowedDevTypes := []string{"sat", "nvme", "ata", "scsi"}
	out := make([]string, 0, len(args))
	var device string

	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-d" {
			if i+1 >= len(args) {
				return nil, errors.New("smartctl -d requires a device type")
			}
			i++
			dt := args[i]
			if !slices.Contains(allowedDevTypes, dt) {
				return nil, fmt.Errorf("unsupported smartctl -d type %q", dt)
			}
			out = append(out, "-d", dt)
			continue
		}
		if strings.HasPrefix(a, "-") {
			if !slices.Contains(allowedFlags, a) {
				return nil, fmt.Errorf("unsupported flag %q for smartctl", a)
			}
			out = append(out, a)
			continue
		}
		if device != "" {
			return nil, errors.New("smartctl accepts exactly one device path")
		}
		if !smartDeviceRe.MatchString(a) {
			return nil, fmt.Errorf("device %q is not an allowed block device path", a)
		}
		device = a
	}

	if device == "" {
		return nil, errors.New("smartctl requires a validated block device path (e.g. /dev/sda or /dev/nvme0n1)")
	}
	if len(out) == 0 {
		out = append(out, "-H")
	}
	out = append(out, "--", device)

	return &Plan{
		Kind:      KindExec,
		Action:    "diagnostics:smartctl:" + device,
		Binary:    "smartctl",
		Args:      out,
		NeedsRoot: true,
	}, nil
}

func parseSyslog(id config.Identity, settings config.Settings, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.Syslog, "syslog"); err != nil {
		return nil, err
	}
	lines := min(100, settings.MaxLogLines)
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-n" || a == "--lines":
			if i+1 >= len(args) {
				return nil, fmt.Errorf("%s requires a line count", a)
			}
			i++
			n, err := parsePositiveInt(args[i], settings.MaxLogLines)
			if err != nil {
				return nil, err
			}
			lines = n
		case strings.HasPrefix(a, "--lines="):
			n, err := parsePositiveInt(strings.TrimPrefix(a, "--lines="), settings.MaxLogLines)
			if err != nil {
				return nil, err
			}
			lines = n
		default:
			return nil, fmt.Errorf("unsupported argument %q for syslog", a)
		}
	}
	return &Plan{
		Kind:      KindSyslog,
		Action:    "diagnostics:syslog",
		NeedsRoot: true,
		Lines:     lines,
	}, nil
}

func parseTailSyslog(id config.Identity, settings config.Settings, args []string) (*Plan, error) {
	if err := requireDiag(id, id.Capabilities.Diagnostics.Syslog, "syslog"); err != nil {
		return nil, err
	}
	lines := min(100, settings.MaxLogLines)
	targetSeen := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-n" || a == "--lines":
			if i+1 >= len(args) {
				return nil, fmt.Errorf("%s requires a line count", a)
			}
			i++
			n, err := parsePositiveInt(args[i], settings.MaxLogLines)
			if err != nil {
				return nil, err
			}
			lines = n
		case strings.HasPrefix(a, "-n") && len(a) > 2:
			n, err := parsePositiveInt(strings.TrimPrefix(a, "-n"), settings.MaxLogLines)
			if err != nil {
				return nil, err
			}
			lines = n
		case a == "/var/log/syslog":
			targetSeen = true
		default:
			return nil, fmt.Errorf("tail is only permitted on /var/log/syslog (disallowed arg %q)", a)
		}
	}
	if !targetSeen {
		return nil, errors.New("tail is only permitted on /var/log/syslog")
	}
	return &Plan{
		Kind:      KindSyslog,
		Action:    "diagnostics:syslog",
		NeedsRoot: true,
		Lines:     lines,
	}, nil
}

func parseTail(id config.Identity, settings config.Settings, args []string) (*Plan, error) {
	// Keep existing syslog tail path working whenever diagnostics.syslog is granted.
	if slices.Contains(args, "/var/log/syslog") && id.Capabilities.Diagnostics.Enabled && id.Capabilities.Diagnostics.Syslog {
		return parseTailSyslog(id, settings, args)
	}
	if len(id.Capabilities.Files.ReadPaths) > 0 {
		return parseReadFile(id, settings, "tail", args)
	}
	return parseTailSyslog(id, settings, args)
}

func splitReadRules(rules []string) (exact, prefixes []string) {
	for _, r := range rules {
		if strings.HasSuffix(r, "/") {
			prefixes = append(prefixes, r)
		} else {
			exact = append(exact, r)
		}
	}
	return exact, prefixes
}

func parseReadFile(id config.Identity, settings config.Settings, mode string, args []string) (*Plan, error) {
	if len(id.Capabilities.Files.ReadPaths) == 0 {
		return nil, fmt.Errorf("%s requires allowlisted files.read_paths", mode)
	}
	lines := min(100, settings.MaxLogLines)
	if mode == "cat" {
		lines = 0
	}
	var target string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case mode != "cat" && (a == "-n" || a == "--lines"):
			if i+1 >= len(args) {
				return nil, fmt.Errorf("%s requires a line count", a)
			}
			i++
			n, err := parsePositiveInt(args[i], settings.MaxLogLines)
			if err != nil {
				return nil, err
			}
			lines = n
		case mode != "cat" && strings.HasPrefix(a, "-n") && len(a) > 2:
			n, err := parsePositiveInt(strings.TrimPrefix(a, "-n"), settings.MaxLogLines)
			if err != nil {
				return nil, err
			}
			lines = n
		case mode != "cat" && strings.HasPrefix(a, "--lines="):
			n, err := parsePositiveInt(strings.TrimPrefix(a, "--lines="), settings.MaxLogLines)
			if err != nil {
				return nil, err
			}
			lines = n
		case strings.HasPrefix(a, "-"):
			return nil, fmt.Errorf("unsupported flag %q for %s", a, mode)
		default:
			if target != "" {
				return nil, fmt.Errorf("%s accepts exactly one file path", mode)
			}
			target = a
		}
	}
	if target == "" {
		return nil, fmt.Errorf("%s requires a file path", mode)
	}
	if !strings.HasPrefix(target, "/") || strings.Contains(target, "..") {
		return nil, fmt.Errorf("path %q must be an absolute path without '..'", target)
	}
	cleaned := filepath.Clean(target)
	if config.IsSecretPath(cleaned) {
		return nil, fmt.Errorf("path %q matches secret denylist", cleaned)
	}
	exact, prefixes := splitReadRules(id.Capabilities.Files.ReadPaths)
	if !config.PathAllowedByRule(cleaned, exact, prefixes) {
		return nil, fmt.Errorf("path %q is outside %s's read_paths allowlist", cleaned, id.Username)
	}
	return &Plan{
		Kind:      KindReadFile,
		Action:    "files:" + mode + ":" + cleaned,
		NeedsRoot: true,
		FilePath:  cleaned,
		FileMode:  mode,
		Lines:     lines,
	}, nil
}

func parseWriteFile(id config.Identity, activeLease *lease.Lease, args []string) (*Plan, error) {
	if len(id.Capabilities.Files.WriteScopes) == 0 {
		return nil, fmt.Errorf("write-file is not configured for %s", id.Username)
	}
	if activeLease == nil {
		return nil, errors.New("write-file requires an active timed lease (currently READ-ONLY); ask an admin to grant a lease in WebGUI or CLI")
	}
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return nil, errors.New("usage: write-file <exact-absolute-path>")
	}
	rawTarget := args[0]
	if !strings.HasPrefix(rawTarget, "/") || strings.Contains(rawTarget, "..") {
		return nil, fmt.Errorf("target %q must be an absolute path without '..'", rawTarget)
	}
	cleaned := filepath.Clean(rawTarget)
	if config.IsNeverWritable(cleaned) {
		return nil, fmt.Errorf("target %q is permanently non-writable", cleaned)
	}
	if config.IsSecretPath(cleaned) {
		return nil, fmt.Errorf("target %q matches secret denylist", cleaned)
	}

	var matched *config.WriteScope
	for i := range id.Capabilities.Files.WriteScopes {
		sc := &id.Capabilities.Files.WriteScopes[i]
		if !activeLease.AllowsScope(sc.Name) {
			continue
		}
		if config.PathAllowedByRule(cleaned, sc.AllowedPaths, sc.AllowedPrefixes) {
			matched = sc
			break
		}
	}
	if matched == nil {
		return nil, fmt.Errorf("target %q is not allowed under active lease scopes (%s)", cleaned, strings.Join(activeLease.Scopes, ", "))
	}

	maxBytes := id.Capabilities.Files.MaxWriteBytes
	if maxBytes <= 0 {
		maxBytes = config.DefaultMaxWriteBytes
	}
	scopeCopy := *matched
	return &Plan{
		Kind:           KindWriteFile,
		Action:         "files:write-file:" + cleaned,
		NeedsRoot:      true,
		FilePath:       cleaned,
		WriteScope:     &scopeCopy,
		MaxWriteBytes:  maxBytes,
		ActiveLease:    activeLease,
		LeaseScopeName: scopeCopy.Name,
	}, nil
}

func findLeaseDockerRestartScope(id config.Identity, activeLease *lease.Lease, container string) string {
	if activeLease == nil || len(id.Capabilities.Files.WriteScopes) == 0 {
		return ""
	}
	for _, sc := range id.Capabilities.Files.WriteScopes {
		if activeLease.AllowsScope(sc.Name) && slices.Contains(sc.DockerRestart, container) {
			return sc.Name
		}
	}
	return ""
}

func parseDocker(id config.Identity, settings config.Settings, activeLease *lease.Lease, args []string) (*Plan, error) {
	if len(args) == 0 {
		return nil, errors.New("docker requires a subcommand (ps, status, logs, inspect, restart)")
	}
	sub := args[0]
	requiredAction := sub
	if sub == "status" {
		requiredAction = "ps"
	}
	// Lease-gated docker restart is allowed even if permanent docker capability is off.
	hasPermanentDocker := id.Capabilities.Docker.Enabled && slices.Contains(id.Capabilities.Docker.Actions, requiredAction)
	if !hasPermanentDocker && sub != "restart" {
		if !id.Capabilities.Docker.Enabled {
			return nil, fmt.Errorf("docker capability is not granted to %s", id.Username)
		}
		return nil, fmt.Errorf("docker action %q is not granted to %s", sub, id.Username)
	}
	rest := args[1:]

	switch sub {
	case "ps":
		all := false
		jsonOut := false
		for _, a := range rest {
			switch a {
			case "-a", "--all":
				all = true
			case "--json":
				jsonOut = true
			default:
				return nil, fmt.Errorf("unsupported flag %q for docker ps", a)
			}
		}
		return &Plan{
			Kind:       KindDockerPS,
			Action:     "docker:ps",
			NeedsRoot:  true,
			DockerAll:  all,
			JSONOutput: jsonOut,
		}, nil

	case "status":
		jsonOut := false
		for _, a := range rest {
			switch a {
			case "--json":
				jsonOut = true
			default:
				return nil, fmt.Errorf("unsupported flag %q for docker status", a)
			}
		}
		return &Plan{
			Kind:       KindDockerStatus,
			Action:     "docker:status",
			NeedsRoot:  true,
			JSONOutput: jsonOut,
		}, nil

	case "logs":
		tailLines := min(100, settings.MaxLogLines)
		var since string
		timestamps := false
		var container string
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "-f" || a == "--follow":
				return nil, errors.New("docker logs -f/--follow is not allowed")
			case a == "-t" || a == "--timestamps":
				timestamps = true
			case a == "--tail" || a == "-n":
				if i+1 >= len(rest) {
					return nil, fmt.Errorf("%s requires a line count", a)
				}
				i++
				n, err := parsePositiveInt(rest[i], settings.MaxLogLines)
				if err != nil {
					return nil, err
				}
				tailLines = n
			case strings.HasPrefix(a, "--tail="):
				n, err := parsePositiveInt(strings.TrimPrefix(a, "--tail="), settings.MaxLogLines)
				if err != nil {
					return nil, err
				}
				tailLines = n
			case a == "--since":
				if i+1 >= len(rest) {
					return nil, errors.New("--since requires a duration or timestamp")
				}
				i++
				if !dockerSinceRe.MatchString(rest[i]) {
					return nil, fmt.Errorf("invalid --since value %q", rest[i])
				}
				since = rest[i]
			case strings.HasPrefix(a, "--since="):
				val := strings.TrimPrefix(a, "--since=")
				if !dockerSinceRe.MatchString(val) {
					return nil, fmt.Errorf("invalid --since value %q", val)
				}
				since = val
			case strings.HasPrefix(a, "-"):
				return nil, fmt.Errorf("unsupported flag %q for docker logs", a)
			default:
				if container != "" {
					return nil, errors.New("docker logs accepts exactly one container name")
				}
				container = a
			}
		}
		requireStack, err := checkContainerAccess(id, container)
		if err != nil {
			return nil, err
		}
		dockerArgs := []string{"logs", "--tail", strconv.Itoa(tailLines)}
		if timestamps {
			dockerArgs = append(dockerArgs, "--timestamps")
		}
		if since != "" {
			dockerArgs = append(dockerArgs, "--since", since)
		}
		dockerArgs = append(dockerArgs, "--", container)
		return &Plan{
			Kind:              KindDockerLogs,
			Action:            "docker:logs:" + container,
			Binary:            "docker",
			Args:              dockerArgs,
			NeedsRoot:         true,
			Container:         container,
			Lines:             tailLines,
			RequireStackCheck: requireStack,
		}, nil

	case "inspect":
		if len(rest) != 1 || strings.HasPrefix(rest[0], "-") {
			return nil, errors.New("docker inspect requires exactly one allowlisted container name")
		}
		container := rest[0]
		requireStack, err := checkContainerAccess(id, container)
		if err != nil {
			return nil, err
		}
		return &Plan{
			Kind:              KindDockerInspect,
			Action:            "docker:inspect:" + container,
			Binary:            "docker",
			Args:              []string{"inspect", "--", container},
			NeedsRoot:         true,
			Container:         container,
			RequireStackCheck: requireStack,
		}, nil

	case "restart":
		timeoutSec := 0
		var container string
		for i := 0; i < len(rest); i++ {
			a := rest[i]
			switch {
			case a == "-t" || a == "--time":
				if i+1 >= len(rest) {
					return nil, fmt.Errorf("%s requires seconds (1-60)", a)
				}
				i++
				n, err := parsePositiveInt(rest[i], 60)
				if err != nil {
					return nil, err
				}
				timeoutSec = n
			case strings.HasPrefix(a, "--time="):
				n, err := parsePositiveInt(strings.TrimPrefix(a, "--time="), 60)
				if err != nil {
					return nil, err
				}
				timeoutSec = n
			case strings.HasPrefix(a, "-"):
				return nil, fmt.Errorf("unsupported flag %q for docker restart", a)
			default:
				if container != "" {
					return nil, errors.New("docker restart accepts exactly one container name")
				}
				container = a
			}
		}
		if err := config.ValidateContainerName(container); err != nil {
			return nil, err
		}
		action := "docker:restart:" + container
		leaseScope := ""
		requireStack := false
		var permErr error
		if hasPermanentDocker {
			requireStack, permErr = checkContainerAccess(id, container)
		}
		if !hasPermanentDocker || permErr != nil {
			leaseScope = findLeaseDockerRestartScope(id, activeLease, container)
			if leaseScope == "" {
				if permErr != nil {
					return nil, permErr
				}
				return nil, fmt.Errorf("docker restart %q requires either docker.restart permission or an active write lease scope allowing it", container)
			}
			requireStack = false
			action = "lease:docker-restart:" + container
		}
		dockerArgs := []string{"restart"}
		if timeoutSec > 0 {
			dockerArgs = append(dockerArgs, "--time", strconv.Itoa(timeoutSec))
		}
		dockerArgs = append(dockerArgs, "--", container)
		return &Plan{
			Kind:              KindDockerRestart,
			Action:            action,
			Binary:            "docker",
			Args:              dockerArgs,
			NeedsRoot:         true,
			Container:         container,
			RequireStackCheck: requireStack,
			ActiveLease:       activeLease,
			LeaseScopeName:    leaseScope,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported docker subcommand %q", sub)
	}
}

// checkContainerAccess checks whether container is directly in allowed_containers.
// If not, and the identity has allowed_stacks configured, it returns requireStackCheck=true
// so the root runner verifies the container's Compose stack labels fail-closed before execution.
func checkContainerAccess(id config.Identity, container string) (bool, error) {
	if container == "" {
		return false, errors.New("container name is required")
	}
	if err := config.ValidateContainerName(container); err != nil {
		return false, err
	}
	if slices.Contains(id.Capabilities.Docker.AllowedContainers, container) {
		return false, nil
	}
	if len(id.Capabilities.Docker.AllowedStacks) > 0 {
		return true, nil
	}
	return false, fmt.Errorf("container %q is not in %s's allowed_containers list", container, id.Username)
}

func parsePositiveInt(raw string, maxVal int) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("invalid positive integer %q", raw)
	}
	if n > maxVal {
		return maxVal, nil
	}
	return n, nil
}

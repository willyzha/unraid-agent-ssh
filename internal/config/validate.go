package config

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	DefaultMaxWriteBytes = 262144  // 256 KiB
	HardMaxWriteBytes    = 1048576 // 1 MiB
	HardMaxLeaseMinutes  = 1440    // 24 hours
)

var (
	UsernameRegex      = regexp.MustCompile(`^agent-[a-z0-9_-]{1,20}$`)
	ContainerNameRegex = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	StackNameRegex     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	ScopeNameRegex     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	AllowedDockerActs  = []string{"ps", "logs", "inspect", "restart"}
	AllowedKeyTypes    = map[string]bool{
		"ssh-ed25519":                        true,
		"ecdsa-sha2-nistp256":                true,
		"ecdsa-sha2-nistp384":                true,
		"ecdsa-sha2-nistp521":                true,
		"ssh-rsa":                            true,
		"sk-ssh-ed25519@openssh.com":         true,
		"sk-ecdsa-sha2-nistp256@openssh.com": true,
	}

	neverWritablePaths = []string{
		"/boot/config/plugins/" + PluginName,
		"/usr/local/sbin/" + PluginName,
		"/usr/local/libexec/" + PluginName,
		"/usr/local/emhttp/plugins/" + PluginName,
		"/boot/config/go",
		"/boot/config/ssh",
		"/root/.ssh",
		"/etc/sudoers",
		"/etc/sudoers.d",
		"/etc/passwd",
		"/etc/shadow",
		"/etc/group",
		"/etc/ssh",
		"/run/" + PluginName,
	}

	dangerousWritePrefixAncestors = []string{
		"/",
		"/etc",
		"/boot",
		"/boot/config",
		"/boot/config/plugins",
		"/usr",
		"/usr/local",
		"/usr/local/sbin",
		"/usr/local/libexec",
		"/usr/local/emhttp",
		"/usr/local/emhttp/plugins",
		"/run",
		"/root",
	}

	secretNamePatterns = []string{
		"*.key",
		"*.keyfile",
		"*.pem",
		"*.p12",
		"*.pfx",
		"*.jks",
		"*.env",
		".env",
		"*.env.*",
		"*secret*",
		"*password*",
		"*token*",
		"*credential*",
		"id_rsa*",
		"id_ecdsa*",
		"id_ed25519*",
		"authorized_keys",
		"shadow",
		"rclone.conf",
		"super.dat",
	}
)

func ValidateSettings(s Settings) error {
	if s.Port == 22 {
		return errors.New("port 22 is reserved for native Unraid SSH and cannot be used")
	}
	if s.Port < 1024 || s.Port > 65535 {
		return fmt.Errorf("port %d out of allowed range (1024-65535)", s.Port)
	}
	if s.ListenAddress != "" && s.ListenAddress != "0.0.0.0" && s.ListenAddress != "::" {
		if ip := net.ParseIP(s.ListenAddress); ip == nil {
			return fmt.Errorf("invalid listen_address %q: must be a valid IP address", s.ListenAddress)
		}
	}
	if s.MaxLogLines < 10 || s.MaxLogLines > 5000 {
		return fmt.Errorf("max_log_lines %d out of allowed range (10-5000)", s.MaxLogLines)
	}
	if s.CommandTimeoutSec < 5 || s.CommandTimeoutSec > 300 {
		return fmt.Errorf("command_timeout_sec %d out of allowed range (5-300)", s.CommandTimeoutSec)
	}
	if s.MaxLeaseMinutes < 0 || s.MaxLeaseMinutes > HardMaxLeaseMinutes {
		return fmt.Errorf("max_lease_minutes %d out of allowed range (1-%d)", s.MaxLeaseMinutes, HardMaxLeaseMinutes)
	}
	if s.DefaultLeaseMinutes < 0 || s.DefaultLeaseMinutes > HardMaxLeaseMinutes {
		return fmt.Errorf("default_lease_minutes %d out of allowed range (1-%d)", s.DefaultLeaseMinutes, HardMaxLeaseMinutes)
	}
	if s.MaxLeaseMinutes > 0 && s.DefaultLeaseMinutes > s.MaxLeaseMinutes {
		return fmt.Errorf("default_lease_minutes (%d) cannot exceed max_lease_minutes (%d)", s.DefaultLeaseMinutes, s.MaxLeaseMinutes)
	}
	return nil
}

// ValidateScopeName checks that a write scope identifier is safe and normalized.
func ValidateScopeName(name string) error {
	if !ScopeNameRegex.MatchString(name) {
		return fmt.Errorf("invalid scope name %q: must match %s", name, ScopeNameRegex.String())
	}
	return nil
}

// IsNeverWritable reports whether path targets a permanently protected system,
// credential, or plugin control-plane location that no lease may ever modify.
func IsNeverWritable(rawPath string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(rawPath))
	if cleaned == "/" || cleaned == "." {
		return true
	}
	for _, blocked := range neverWritablePaths {
		if cleaned == blocked || strings.HasPrefix(cleaned, blocked+"/") {
			return true
		}
	}
	return false
}

// IsDangerousWritePrefix reports whether a directory prefix is equal to or an
// ancestor of a permanently protected system or plugin directory.
func IsDangerousWritePrefix(prefix string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(prefix))
	if IsNeverWritable(cleaned) {
		return true
	}
	for _, anc := range dangerousWritePrefixAncestors {
		if cleaned == anc {
			return true
		}
	}
	for _, blocked := range neverWritablePaths {
		if strings.HasPrefix(blocked, cleaned+"/") {
			return true
		}
	}
	return false
}

// IsSecretPath reports whether any basename or path segment matches the
// hardcoded secret filename denylist (case-insensitive).
func IsSecretPath(rawPath string) bool {
	cleaned := strings.ToLower(filepath.Clean(strings.TrimSpace(rawPath)))
	base := filepath.Base(cleaned)
	for _, pat := range secretNamePatterns {
		if matched, _ := filepath.Match(pat, base); matched {
			return true
		}
	}
	return false
}

// PathAllowedByRule reports whether target matches an exact file path rule or a
// directory prefix rule ending in "/".
func PathAllowedByRule(target string, exactPaths, prefixes []string) bool {
	cleaned := filepath.Clean(target)
	for _, p := range exactPaths {
		if cleaned == filepath.Clean(p) {
			return true
		}
	}
	for _, pfx := range prefixes {
		base := filepath.Clean(pfx)
		if base == "/" {
			continue
		}
		if strings.HasPrefix(cleaned, base+"/") {
			return true
		}
	}
	return false
}

func validateCleanAbsPath(raw string, allowTrailingSlash bool) (string, error) {
	if raw == "" {
		return "", errors.New("path cannot be empty")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("path %q contains control characters", raw)
		}
	}
	if !strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("path %q must be absolute", raw)
	}
	if strings.Contains(raw, "..") {
		return "", fmt.Errorf("path %q must not contain '..'", raw)
	}
	cleaned := filepath.Clean(raw)
	if allowTrailingSlash && strings.HasSuffix(raw, "/") && cleaned != "/" {
		return cleaned + "/", nil
	}
	return cleaned, nil
}

func ValidateUsername(username string) error {
	if !UsernameRegex.MatchString(username) {
		return fmt.Errorf("invalid username %q: must match %s", username, UsernameRegex.String())
	}
	return nil
}

func ValidateContainerName(name string) error {
	if !ContainerNameRegex.MatchString(name) {
		return fmt.Errorf("invalid container name %q", name)
	}
	return nil
}

func ValidateStackName(name string) error {
	if strings.Contains(name, "..") || !StackNameRegex.MatchString(name) {
		return fmt.Errorf("invalid stack name %q", name)
	}
	return nil
}

// ValidatePublicKey verifies a single OpenSSH public key line and rejects
// newlines, control characters, and authorized_keys option injection.
func ValidatePublicKey(raw string) (string, error) {
	line := strings.TrimSpace(raw)
	if line == "" {
		return "", errors.New("public key is empty")
	}
	if strings.ContainsAny(line, "\r\n\x00") {
		return "", errors.New("public key must be a single line with no control characters")
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", errors.New("public key must contain at least key type and base64 key data")
	}
	keyType := fields[0]
	if !AllowedKeyTypes[keyType] {
		return "", fmt.Errorf("unsupported or disallowed SSH key type %q (do not include authorized_keys options)", keyType)
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(blob) < 4 {
		return "", fmt.Errorf("invalid base64 key blob for key type %q", keyType)
	}
	wireLen := int(binary.BigEndian.Uint32(blob[:4]))
	if wireLen <= 0 || 4+wireLen > len(blob) {
		return "", errors.New("malformed OpenSSH public key wire format")
	}
	wireType := string(blob[4 : 4+wireLen])
	if wireType != keyType {
		return "", fmt.Errorf("key type mismatch: header %q does not match blob %q", keyType, wireType)
	}
	if keyType == "ssh-rsa" {
		if err := validateRSAKeySize(blob[4+wireLen:], 2048); err != nil {
			return "", err
		}
	}
	// Sanitize optional comment to prevent weird characters in authorized_keys.
	if len(fields) > 2 {
		comment := strings.Join(fields[2:], " ")
		if len(comment) > 128 {
			comment = comment[:128]
		}
		for _, r := range comment {
			if r < 0x20 || r == 0x7f {
				return "", errors.New("public key comment contains control characters")
			}
		}
		return fmt.Sprintf("%s %s %s", keyType, fields[1], comment), nil
	}
	return fmt.Sprintf("%s %s", keyType, fields[1]), nil
}

// validateRSAKeySize parses RFC 4253 ssh-rsa fields (mpint e, mpint n) and enforces minBits.
func validateRSAKeySize(rest []byte, minBits int) error {
	// Skip mpint e.
	if len(rest) < 4 {
		return errors.New("malformed ssh-rsa key blob")
	}
	eLen := int(binary.BigEndian.Uint32(rest[:4]))
	if eLen <= 0 || 4+eLen+4 > len(rest) {
		return errors.New("malformed ssh-rsa exponent")
	}
	rest = rest[4+eLen:]
	nLen := int(binary.BigEndian.Uint32(rest[:4]))
	if nLen <= 0 || 4+nLen > len(rest) {
		return errors.New("malformed ssh-rsa modulus")
	}
	nBytes := rest[4 : 4+nLen]
	// Strip leading zero sign byte(s) in SSH mpint encoding.
	for len(nBytes) > 0 && nBytes[0] == 0 {
		nBytes = nBytes[1:]
	}
	if len(nBytes) == 0 {
		return errors.New("empty ssh-rsa modulus")
	}
	// Compute exact bit length from the most significant byte.
	msb := nBytes[0]
	bits := (len(nBytes) - 1) * 8
	for msb > 0 {
		bits++
		msb >>= 1
	}
	if bits < minBits {
		return fmt.Errorf("ssh-rsa key too small (%d bits); minimum is %d bits", bits, minBits)
	}
	return nil
}

func ValidateIdentity(id *Identity) error {
	if err := ValidateUsername(id.Username); err != nil {
		return err
	}
	if id.UID < MinUID || id.UID > MaxUID {
		return fmt.Errorf("uid %d out of reserved range (%d-%d)", id.UID, MinUID, MaxUID)
	}
	if id.GID < MinUID || id.GID > MaxUID {
		return fmt.Errorf("gid %d out of reserved range (%d-%d)", id.GID, MinUID, MaxUID)
	}
	if len(id.Description) > 200 {
		return errors.New("description exceeds 200 characters")
	}
	for _, r := range id.Description {
		if r < 0x20 || r == 0x7f {
			return errors.New("description contains control characters")
		}
	}
	if len(id.PublicKeys) == 0 {
		return errors.New("at least one SSH public key is required")
	}
	cleanedKeys := make([]string, 0, len(id.PublicKeys))
	seenKeys := make(map[string]bool, len(id.PublicKeys))
	for i, k := range id.PublicKeys {
		norm, err := ValidatePublicKey(k)
		if err != nil {
			return fmt.Errorf("public_keys[%d]: %w", i, err)
		}
		if !seenKeys[norm] {
			seenKeys[norm] = true
			cleanedKeys = append(cleanedKeys, norm)
		}
	}
	id.PublicKeys = cleanedKeys

	// Normalize & validate Docker capability fields.
	cleanContainers := make([]string, 0, len(id.Capabilities.Docker.AllowedContainers))
	seenContainers := make(map[string]bool)
	for _, c := range id.Capabilities.Docker.AllowedContainers {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if err := ValidateContainerName(c); err != nil {
			return err
		}
		if !seenContainers[c] {
			seenContainers[c] = true
			cleanContainers = append(cleanContainers, c)
		}
	}
	id.Capabilities.Docker.AllowedContainers = cleanContainers

	cleanStacks := make([]string, 0, len(id.Capabilities.Docker.AllowedStacks))
	seenStacks := make(map[string]bool)
	for _, s := range id.Capabilities.Docker.AllowedStacks {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if err := ValidateStackName(s); err != nil {
			return err
		}
		if !seenStacks[s] {
			seenStacks[s] = true
			cleanStacks = append(cleanStacks, s)
		}
	}
	id.Capabilities.Docker.AllowedStacks = cleanStacks

	cleanActions := make([]string, 0, len(id.Capabilities.Docker.Actions))
	seenActions := make(map[string]bool)
	for _, a := range id.Capabilities.Docker.Actions {
		a = strings.TrimSpace(strings.ToLower(a))
		if a == "" {
			continue
		}
		if !slices.Contains(AllowedDockerActs, a) {
			return fmt.Errorf("unsupported docker action %q", a)
		}
		if !seenActions[a] {
			seenActions[a] = true
			cleanActions = append(cleanActions, a)
		}
	}
	id.Capabilities.Docker.Actions = cleanActions

	if id.Capabilities.Docker.Enabled && len(id.Capabilities.Docker.Actions) == 0 {
		return errors.New("docker capability is enabled but no docker actions are selected")
	}

	if err := validateFilesCap(&id.Capabilities.Files); err != nil {
		return err
	}

	return nil
}

func validateFilesCap(fc *FilesCap) error {
	if fc.MaxWriteBytes < 0 || fc.MaxWriteBytes > HardMaxWriteBytes {
		return fmt.Errorf("files.max_write_bytes %d out of allowed range (1-%d)", fc.MaxWriteBytes, HardMaxWriteBytes)
	}
	if fc.MaxWriteBytes == 0 && (len(fc.ReadPaths) > 0 || len(fc.WriteScopes) > 0) {
		fc.MaxWriteBytes = DefaultMaxWriteBytes
	}

	cleanRead := make([]string, 0, len(fc.ReadPaths))
	seenRead := make(map[string]bool)
	for _, raw := range fc.ReadPaths {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		norm, err := validateCleanAbsPath(raw, true)
		if err != nil {
			return fmt.Errorf("files.read_paths: %w", err)
		}
		if !seenRead[norm] {
			seenRead[norm] = true
			cleanRead = append(cleanRead, norm)
		}
	}
	fc.ReadPaths = cleanRead

	seenScope := make(map[string]bool, len(fc.WriteScopes))
	cleanScopes := make([]WriteScope, 0, len(fc.WriteScopes))
	for i := range fc.WriteScopes {
		sc := fc.WriteScopes[i]
		sc.Name = strings.TrimSpace(sc.Name)
		if err := ValidateScopeName(sc.Name); err != nil {
			return fmt.Errorf("files.write_scopes[%d]: %w", i, err)
		}
		if seenScope[sc.Name] {
			return fmt.Errorf("duplicate write scope %q", sc.Name)
		}
		seenScope[sc.Name] = true

		sc.Description = strings.TrimSpace(sc.Description)
		if len(sc.Description) > 200 {
			return fmt.Errorf("write scope %q: description exceeds 200 characters", sc.Name)
		}
		for _, r := range sc.Description {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("write scope %q: description contains control characters", sc.Name)
			}
		}

		cleanPaths := make([]string, 0, len(sc.AllowedPaths))
		seenPaths := make(map[string]bool)
		for _, raw := range sc.AllowedPaths {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			norm, err := validateCleanAbsPath(raw, false)
			if err != nil {
				return fmt.Errorf("write scope %q allowed_paths: %w", sc.Name, err)
			}
			if IsNeverWritable(norm) {
				return fmt.Errorf("write scope %q: path %q is permanently non-writable", sc.Name, norm)
			}
			if IsSecretPath(norm) {
				return fmt.Errorf("write scope %q: path %q matches secret denylist", sc.Name, norm)
			}
			if !seenPaths[norm] {
				seenPaths[norm] = true
				cleanPaths = append(cleanPaths, norm)
			}
		}
		sc.AllowedPaths = cleanPaths

		cleanPrefixes := make([]string, 0, len(sc.AllowedPrefixes))
		seenPrefixes := make(map[string]bool)
		for _, raw := range sc.AllowedPrefixes {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			if !strings.HasSuffix(raw, "/") {
				raw += "/"
			}
			norm, err := validateCleanAbsPath(raw, true)
			if err != nil {
				return fmt.Errorf("write scope %q allowed_prefixes: %w", sc.Name, err)
			}
			if IsDangerousWritePrefix(norm) {
				return fmt.Errorf("write scope %q: prefix %q overlaps protected system or plugin paths", sc.Name, norm)
			}
			if !seenPrefixes[norm] {
				seenPrefixes[norm] = true
				cleanPrefixes = append(cleanPrefixes, norm)
			}
		}
		sc.AllowedPrefixes = cleanPrefixes

		cleanContainers := make([]string, 0, len(sc.DockerRestart))
		seenContainers := make(map[string]bool)
		for _, raw := range sc.DockerRestart {
			c := strings.TrimSpace(raw)
			if c == "" {
				continue
			}
			if err := ValidateContainerName(c); err != nil {
				return fmt.Errorf("write scope %q docker_restart: %w", sc.Name, err)
			}
			if !seenContainers[c] {
				seenContainers[c] = true
				cleanContainers = append(cleanContainers, c)
			}
		}
		sc.DockerRestart = cleanContainers

		if len(sc.AllowedPaths) == 0 && len(sc.AllowedPrefixes) == 0 && len(sc.DockerRestart) == 0 {
			return fmt.Errorf("write scope %q must define at least one allowed path, prefix, or docker_restart container", sc.Name)
		}
		cleanScopes = append(cleanScopes, sc)
	}
	fc.WriteScopes = cleanScopes

	return nil
}

func ValidateIdentityStore(store *IdentityStore) error {
	if store.Version == 0 {
		store.Version = 1
	}
	seenUser := make(map[string]bool, len(store.Identities))
	seenUID := make(map[int]bool, len(store.Identities))
	for i := range store.Identities {
		id := &store.Identities[i]
		if err := ValidateIdentity(id); err != nil {
			return fmt.Errorf("identity %q: %w", id.Username, err)
		}
		if seenUser[id.Username] {
			return fmt.Errorf("duplicate username %q", id.Username)
		}
		seenUser[id.Username] = true
		if seenUID[id.UID] {
			return fmt.Errorf("duplicate uid %d", id.UID)
		}
		seenUID[id.UID] = true
	}
	return nil
}

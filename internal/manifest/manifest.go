package manifest

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/term"
	"gopkg.in/yaml.v3"
)

var (
	secretGroupPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
	secretKeyPattern   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	secretRefPattern   = regexp.MustCompile(`^([a-z][a-z0-9_-]{0,47})/([A-Za-z_][A-Za-z0-9_]*)$`)
)

// Target represents a normalized resource address such as pod.api or site.web.
type Target struct {
	Kind      string
	Name      string
	Canonical string
}

// ParseTarget normalizes pod.<name>, site.<name>, pod/<name>, site/<name>, pods.<name>, sites.<name>.
func ParseTarget(raw string) (Target, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	sep := strings.IndexAny(trimmed, "./")
	if sep <= 0 {
		return Target{}, fmt.Errorf("invalid target %q: use <pod|site>.<name> (e.g. pod.api or site.web)", raw)
	}
	rawKind := trimmed[:sep]
	name := strings.TrimSpace(trimmed[sep+1:])
	if name == "" {
		return Target{}, fmt.Errorf("invalid target %q: missing resource name", raw)
	}

	switch rawKind {
	case "pod", "pods":
		return Target{Kind: "pod", Name: name, Canonical: "pod." + name}, nil
	case "site", "sites":
		return Target{Kind: "site", Name: name, Canonical: "site." + name}, nil
	default:
		return Target{}, fmt.Errorf("invalid target kind %q in %q: expected pod or site", rawKind, raw)
	}
}

// ExtractResourceSpec extracts a single Pod or Site spec map from cachesail.yaml.
func ExtractResourceSpec(rawYAML []byte, kind, name string) (map[string]any, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return nil, fmt.Errorf("parse manifest YAML: %w", err)
	}
	header := "pods"
	if kind == "site" {
		header = "sites"
	}
	rawSection, ok := doc[header]
	if !ok {
		return nil, fmt.Errorf("manifest does not declare %q", header)
	}
	section, ok := rawSection.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("manifest section %q must be a map", header)
	}
	rawSpec, ok := section[name]
	if !ok {
		return nil, fmt.Errorf("resource %s.%s not found in manifest", kind, name)
	}
	specMap, ok := rawSpec.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("resource %s.%s spec must be an object", kind, name)
	}
	return specMap, nil
}

// MergeExportedTargets merges exported YAML resources into an existing local cachesail.yaml when targeting.
func MergeExportedTargets(localPath string, exportedYAML []byte, targets []Target) ([]byte, error) {
	if len(targets) == 0 {
		return exportedYAML, nil
	}

	existingBytes, err := os.ReadFile(localPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return exportedYAML, nil
		}
		return nil, err
	}

	var localDoc map[string]any
	if err := yaml.Unmarshal(existingBytes, &localDoc); err != nil {
		return nil, fmt.Errorf("parse existing %s: %w", localPath, err)
	}
	if localDoc == nil {
		localDoc = map[string]any{"version": "1"}
	}
	if _, hasVer := localDoc["version"]; !hasVer {
		localDoc["version"] = "1"
	}

	var exportedDoc map[string]any
	if err := yaml.Unmarshal(exportedYAML, &exportedDoc); err != nil {
		return nil, fmt.Errorf("parse exported manifest: %w", err)
	}

	for _, t := range targets {
		header := "pods"
		if t.Kind == "site" {
			header = "sites"
		}
		expSection, ok := exportedDoc[header].(map[string]any)
		if !ok {
			continue
		}
		expSpec, ok := expSection[t.Name]
		if !ok {
			continue
		}
		localSection, ok := localDoc[header].(map[string]any)
		if !ok || localSection == nil {
			localSection = map[string]any{}
			localDoc[header] = localSection
		}
		localSection[t.Name] = expSpec
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(localDoc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// SecretsValidationReport summarizes local cachesail.secrets.yaml validation and manifest cross-checks.
type SecretsValidationReport struct {
	Org            string
	GroupCount     int
	SecretCount    int
	PresentRefs    map[string]bool
	MissingFromRef []string
	UnusedRefs     []string
}

// ValidateLocalSecretsFile validates cachesail.secrets.yaml syntax, org guard, and optional cachesail.yaml cross-check.
func ValidateLocalSecretsFile(rawSecretsYAML []byte, expectedOrgSlug string, rawManifestYAML []byte) (*SecretsValidationReport, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(rawSecretsYAML, &doc); err != nil {
		return nil, fmt.Errorf("invalid secrets YAML syntax: %w", err)
	}
	if doc == nil {
		return nil, errors.New("cachesail.secrets.yaml cannot be empty")
	}

	ver := fmt.Sprintf("%v", doc["version"])
	if ver != "1" {
		return nil, errors.New(`cachesail.secrets.yaml must declare "version: 1"`)
	}

	orgSlug, ok := doc["org"].(string)
	if !ok || strings.TrimSpace(orgSlug) == "" {
		return nil, errors.New(`cachesail.secrets.yaml must declare "org" (active workspace slug)`)
	}
	if expectedOrgSlug != "" && !strings.EqualFold(strings.TrimSpace(orgSlug), strings.TrimSpace(expectedOrgSlug)) {
		return nil, fmt.Errorf(`secrets file org %q does not match active workspace %q`, orgSlug, expectedOrgSlug)
	}

	rawGroups, ok := doc["groups"].(map[string]any)
	if !ok || len(rawGroups) == 0 {
		return nil, errors.New(`cachesail.secrets.yaml must declare a non-empty "groups" map`)
	}

	presentRefs := make(map[string]bool)
	secretCount := 0

	for groupName, rawEntries := range rawGroups {
		if !secretGroupPattern.MatchString(groupName) {
			return nil, fmt.Errorf("invalid secret group %q (must match ^[a-z][a-z0-9_-]{0,47}$)", groupName)
		}
		entries, ok := rawEntries.(map[string]any)
		if !ok || len(entries) == 0 {
			return nil, fmt.Errorf("secret group %q must be a non-empty key/value map", groupName)
		}
		for keyName, rawVal := range entries {
			if !secretKeyPattern.MatchString(keyName) {
				return nil, fmt.Errorf("invalid secret key %q in group %q", keyName, groupName)
			}
			strVal, isStr := rawVal.(string)
			if !isStr || strVal == "" {
				return nil, fmt.Errorf("secret %s/%s must be a non-empty quoted string", groupName, keyName)
			}
			presentRefs[groupName+"/"+keyName] = true
			secretCount++
		}
	}

	report := &SecretsValidationReport{
		Org:         strings.TrimSpace(orgSlug),
		GroupCount:  len(rawGroups),
		SecretCount: secretCount,
		PresentRefs: presentRefs,
	}

	if len(rawManifestYAML) > 0 {
		neededRefs, err := CollectManifestSecretRefs(rawManifestYAML)
		if err != nil {
			return nil, err
		}
		for ref := range neededRefs {
			if !presentRefs[ref] {
				report.MissingFromRef = append(report.MissingFromRef, ref)
			}
		}
		for ref := range presentRefs {
			if !neededRefs[ref] {
				report.UnusedRefs = append(report.UnusedRefs, ref)
			}
		}
		sort.Strings(report.MissingFromRef)
		sort.Strings(report.UnusedRefs)
	}

	return report, nil
}

// CollectManifestSecretRefs extracts explicit group/KEY secret references from cachesail.yaml.
func CollectManifestSecretRefs(rawManifestYAML []byte) (map[string]bool, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(rawManifestYAML, &doc); err != nil {
		return nil, fmt.Errorf("parse manifest YAML: %w", err)
	}
	refs := make(map[string]bool)

	collectMap := func(raw any) {
		m, ok := raw.(map[string]any)
		if !ok {
			return
		}
		for _, val := range m {
			if str, isStr := val.(string); isStr && secretRefPattern.MatchString(strings.TrimSpace(str)) {
				refs[strings.TrimSpace(str)] = true
			}
		}
	}

	if pods, ok := doc["pods"].(map[string]any); ok {
		for _, rawPod := range pods {
			podMap, ok := rawPod.(map[string]any)
			if !ok {
				continue
			}
			if services, ok := podMap["services"].(map[string]any); ok {
				for _, rawSvc := range services {
					if svcMap, ok := rawSvc.(map[string]any); ok {
						collectMap(svcMap["secrets"])
					}
				}
			}
		}
	}

	if sites, ok := doc["sites"].(map[string]any); ok {
		for _, rawSite := range sites {
			if siteMap, ok := rawSite.(map[string]any); ok {
				collectMap(siteMap["secrets"])
			}
		}
	}

	return refs, nil
}

// IsGitTracked returns true if filePath is currently tracked by Git in its parent repository.
func IsGitTracked(filePath string) (bool, error) {
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return false, err
	}
	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)

	cmd := exec.Command("git", "-C", dir, "ls-files", "--error-unmatch", "--", base)
	if err := cmd.Run(); err != nil {
		// Exit code 1 means untracked or not in a git repo; binary missing also treated as not tracked.
		return false, nil
	}
	return true, nil
}

// WriteSecretFile writes sensitive YAML content with 0600 permissions.
func WriteSecretFile(filePath string, content []byte) error {
	dir := filepath.Dir(filePath)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filePath, content, 0o600); err != nil {
		return err
	}
	_ = os.Chmod(filePath, 0o600)
	return nil
}

// Colorize wraps text in ANSI color codes when stdout is a TTY and NO_COLOR is unset.
func Colorize(code, text string) string {
	if os.Getenv("NO_COLOR") != "" || !term.IsTerminal(int(os.Stdout.Fd())) {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}

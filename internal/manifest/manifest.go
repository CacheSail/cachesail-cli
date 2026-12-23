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
	secretGroupPattern  = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
	secretKeyPattern    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	secretRefPattern    = regexp.MustCompile(`^([a-z][a-z0-9_-]{0,47})/([A-Za-z_][A-Za-z0-9_]*)$`)
	domainLabelPattern  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	domainTLDPattern    = regexp.MustCompile(`^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$`)
	ipv4Pattern         = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
	resourceNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,47}$`)
	allowedJobActions   = map[string]bool{
		"source.fetch":     true,
		"image.build":      true,
		"pod.ensure_infra": true,
		"pod.rollout":      true,
		"pod.run_once":     true,
		"health.verify":    true,
		"edge.cutover":     true,
	}
)

// Target represents a normalized resource address such as pod.api or site.web.
type Target struct {
	Kind      string
	Name      string
	Canonical string
}

// ParseTarget normalizes pod.<name>, site.<name>, bucket.<name>, and plural/slash forms.
func ParseTarget(raw string) (Target, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	sep := strings.IndexAny(trimmed, "./")
	if sep <= 0 {
		return Target{}, fmt.Errorf("invalid target %q: use <pod|site|bucket>.<name> (e.g. pod.api, site.web, or bucket.uploads)", raw)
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
	case "bucket", "buckets":
		return Target{Kind: "bucket", Name: name, Canonical: "bucket." + name}, nil
	default:
		return Target{}, fmt.Errorf("invalid target kind %q in %q: expected pod, site, or bucket", rawKind, raw)
	}
}

// ExtractResourceSpec extracts a single Pod, Site, or Bucket spec map from cachesail.yaml.
func ExtractResourceSpec(rawYAML []byte, kind, name string) (map[string]any, error) {
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return nil, fmt.Errorf("parse manifest YAML: %w", err)
	}
	header := "pods"
	switch kind {
	case "site":
		header = "sites"
	case "bucket":
		header = "buckets"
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
	if kind == "pod" {
		if rawDeployJob, hasJob := specMap["deploy_job"]; hasJob {
			deployJobStr, isStr := rawDeployJob.(string)
			if !isStr || strings.TrimSpace(deployJobStr) == "" {
				return nil, fmt.Errorf("pod.%s deploy_job must be a non-empty string (e.g. jobs.deploy)", name)
			}
			jobName := strings.TrimPrefix(strings.TrimSpace(deployJobStr), "jobs.")
			if jobName == strings.TrimSpace(deployJobStr) || jobName == "" {
				return nil, fmt.Errorf("pod.%s deploy_job %q must use format jobs.<name>", name, deployJobStr)
			}
			jobsSection, ok := doc["jobs"].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("pod.%s references %q, but manifest does not declare top-level \"jobs:\"", name, deployJobStr)
			}
			rawJobSpec, ok := jobsSection[jobName]
			if !ok {
				return nil, fmt.Errorf("pod.%s references %q, which does not exist under \"jobs:\"", name, deployJobStr)
			}
			jobSpecMap, ok := rawJobSpec.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("jobs.%s must be an object", jobName)
			}
			specMap["deploy_job_spec"] = jobSpecMap
		}
	}
	return specMap, nil
}

// ValidateLocalManifestJobs validates top-level jobs: definitions and Pod deploy_job references locally.
func ValidateLocalManifestJobs(rawYAML []byte) []string {
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return []string{fmt.Sprintf("parse manifest YAML: %v", err)}
	}
	if doc == nil {
		return nil
	}

	var errs []string
	jobsMap, _ := doc["jobs"].(map[string]any)

	for jobName, rawJob := range jobsMap {
		jobMap, ok := rawJob.(map[string]any)
		if !ok {
			errs = append(errs, fmt.Sprintf("jobs.%s must be an object", jobName))
			continue
		}
		tasksMap, ok := jobMap["tasks"].(map[string]any)
		if !ok || len(tasksMap) == 0 {
			errs = append(errs, fmt.Sprintf("jobs.%s.tasks must be a non-empty map", jobName))
			continue
		}

		for taskID, rawTask := range tasksMap {
			taskMap, ok := rawTask.(map[string]any)
			if !ok {
				errs = append(errs, fmt.Sprintf("jobs.%s.tasks.%s must be an object", jobName, taskID))
				continue
			}
			action, _ := taskMap["action"].(string)
			if !allowedJobActions[action] {
				errs = append(errs, fmt.Sprintf("jobs.%s.tasks.%s uses disallowed action %q", jobName, taskID, action))
			}
			if rawNeeds, hasNeeds := taskMap["needs"]; hasNeeds {
				if needsList, ok := rawNeeds.([]any); ok {
					for _, rawDep := range needsList {
						dep, _ := rawDep.(string)
						if dep == taskID || tasksMap[dep] == nil {
							errs = append(errs, fmt.Sprintf("jobs.%s.tasks.%s needs unknown or self task %q", jobName, taskID, dep))
						}
					}
				}
			}
		}

		state := make(map[string]string)
		var visit func(id string) bool
		visit = func(id string) bool {
			if state[id] == "visiting" {
				return true
			}
			if state[id] == "visited" {
				return false
			}
			state[id] = "visiting"
			if taskMap, ok := tasksMap[id].(map[string]any); ok {
				if needsList, ok := taskMap["needs"].([]any); ok {
					for _, rawDep := range needsList {
						dep, _ := rawDep.(string)
						if tasksMap[dep] != nil && visit(dep) {
							errs = append(errs, fmt.Sprintf("jobs.%s has a dependency cycle involving %q and %q", jobName, id, dep))
							return true
						}
					}
				}
			}
			state[id] = "visited"
			return false
		}
		for taskID := range tasksMap {
			visit(taskID)
		}
	}

	podsMap, _ := doc["pods"].(map[string]any)
	for podName, rawPod := range podsMap {
		podMap, ok := rawPod.(map[string]any)
		if !ok {
			continue
		}
		rawDeployJob, hasJob := podMap["deploy_job"]
		if !hasJob {
			continue
		}
		deployJobStr, isStr := rawDeployJob.(string)
		jobName := strings.TrimPrefix(strings.TrimSpace(deployJobStr), "jobs.")
		if !isStr || jobName == strings.TrimSpace(deployJobStr) || jobName == "" || jobsMap == nil || jobsMap[jobName] == nil {
			errs = append(errs, fmt.Sprintf("pods.%s.deploy_job references %q which does not exist under top-level \"jobs:\"", podName, deployJobStr))
			continue
		}

		jobMap, ok := jobsMap[jobName].(map[string]any)
		if !ok {
			continue
		}
		tasksMap, ok := jobMap["tasks"].(map[string]any)
		if !ok {
			continue
		}
		servicesMap, _ := podMap["services"].(map[string]any)

		hasEnsureInfra := false
		for taskID, rawTask := range tasksMap {
			taskMap, ok := rawTask.(map[string]any)
			if !ok {
				continue
			}
			action, _ := taskMap["action"].(string)
			withMap, _ := taskMap["with"].(map[string]any)
			switch action {
			case "pod.ensure_infra":
				hasEnsureInfra = true
			case "image.build":
				if svcList, ok := withMap["services"].([]any); ok {
					for _, rawSvc := range svcList {
						svcName, _ := rawSvc.(string)
						svcMap, exists := servicesMap[svcName].(map[string]any)
						if !exists || svcMap["build"] == nil {
							errs = append(errs, fmt.Sprintf("jobs.%s.tasks.%s (image.build) references service %q in pods.%s which does not exist or has no build config", jobName, taskID, svcName, podName))
						}
					}
				}
			case "pod.rollout":
				if svcList, ok := withMap["services"].([]any); ok {
					for _, rawSvc := range svcList {
						svcName, _ := rawSvc.(string)
						if servicesMap[svcName] == nil {
							errs = append(errs, fmt.Sprintf("jobs.%s.tasks.%s (pod.rollout) references unknown service %q in pods.%s", jobName, taskID, svcName, podName))
						}
					}
				}
			case "pod.run_once":
				svcName, _ := withMap["service"].(string)
				svcName = strings.TrimSpace(svcName)
				svcMap, exists := servicesMap[svcName].(map[string]any)
				lifecycle, _ := svcMap["lifecycle"].(string)
				if svcName == "" || !exists || lifecycle != "one_shot" {
					errs = append(errs, fmt.Sprintf("jobs.%s.tasks.%s (pod.run_once) must target an existing service in pods.%s with lifecycle: \"one_shot\"", jobName, taskID, podName))
				}
			}
		}
		if !hasEnsureInfra {
			errs = append(errs, fmt.Sprintf("jobs.%s (used by pods.%s) must include a task with action: \"pod.ensure_infra\" to provision compute, disk, and CacheSail extensions", jobName, podName))
		}
	}

	sort.Strings(errs)
	return errs
}

// ValidateLocalManifestDomains validates optional `domains:` arrays on pods and sites.
func ValidateLocalManifestDomains(rawYAML []byte) []string {
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return []string{fmt.Sprintf("parse manifest YAML: %v", err)}
	}
	if doc == nil {
		return nil
	}

	var errs []string
	owners := make(map[string]string)

	validateSection := func(sectionKey, kindPrefix string) {
		sectionMap, _ := doc[sectionKey].(map[string]any)
		for name, rawSpec := range sectionMap {
			specMap, ok := rawSpec.(map[string]any)
			if !ok {
				continue
			}
			rawDomains, hasDomains := specMap["domains"]
			if !hasDomains || rawDomains == nil {
				continue
			}
			domainList, ok := rawDomains.([]any)
			if !ok {
				errs = append(errs, fmt.Sprintf("%s.%s.domains must be a list of hostnames", sectionKey, name))
				continue
			}
			if len(domainList) > 10 {
				errs = append(errs, fmt.Sprintf("%s.%s.domains exceeds maximum of 10 domains per workload", sectionKey, name))
			}
			seenInWorkload := make(map[string]bool)
			for i, rawHost := range domainList {
				hostStr, isStr := rawHost.(string)
				if !isStr {
					errs = append(errs, fmt.Sprintf("%s.%s.domains[%d] must be a hostname string", sectionKey, name, i))
					continue
				}
				host := strings.ToLower(strings.TrimSpace(hostStr))
				if errMsg := validateBareHostname(host); errMsg != "" {
					errs = append(errs, fmt.Sprintf("%s.%s.domains[%d] (%q): %s", sectionKey, name, i, hostStr, errMsg))
					continue
				}
				if seenInWorkload[host] {
					errs = append(errs, fmt.Sprintf("%s.%s.domains[%d]: duplicate domain %q", sectionKey, name, i, host))
					continue
				}
				seenInWorkload[host] = true
				target := kindPrefix + "." + name
				if prevOwner, exists := owners[host]; exists {
					errs = append(errs, fmt.Sprintf("%s.%s.domains: domain %q is already declared on %s", sectionKey, name, host, prevOwner))
				} else {
					owners[host] = target
				}
			}
		}
	}

	validateSection("pods", "pod")
	validateSection("sites", "site")
	return errs
}

// ValidateLocalManifestObservability validates optional `observability:` blocks on pods and sites.
func ValidateLocalManifestObservability(rawYAML []byte) []string {
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return []string{fmt.Sprintf("parse manifest YAML: %v", err)}
	}
	if doc == nil {
		return nil
	}

	var errs []string
	checkSection := func(sectionKey string, allowedKeys map[string]bool) {
		sectionMap, _ := doc[sectionKey].(map[string]any)
		for name, rawSpec := range sectionMap {
			specMap, ok := rawSpec.(map[string]any)
			if !ok {
				continue
			}
			rawObs, hasObs := specMap["observability"]
			if !hasObs || rawObs == nil {
				continue
			}
			obsMap, ok := rawObs.(map[string]any)
			if !ok {
				errs = append(errs, fmt.Sprintf("%s.%s.observability must be an object", sectionKey, name))
				continue
			}
			for key, val := range obsMap {
				if !allowedKeys[key] {
					errs = append(errs, fmt.Sprintf("%s.%s.observability.%s is not supported", sectionKey, name, key))
					continue
				}
				if _, isBool := val.(bool); !isBool {
					errs = append(errs, fmt.Sprintf("%s.%s.observability.%s must be a boolean (true or false)", sectionKey, name, key))
				}
			}
		}
	}

	checkSection("pods", map[string]bool{"logs": true, "metrics": true, "traces": true})
	checkSection("sites", map[string]bool{"traces": true})
	return errs
}

// ValidateLocalManifestEdgeShield validates optional `edge_shield:` blocks on pods and sites.
func ValidateLocalManifestEdgeShield(rawYAML []byte) []string {
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return []string{fmt.Sprintf("parse manifest YAML: %v", err)}
	}
	if doc == nil {
		return nil
	}

	var errs []string
	checkSection := func(sectionKey string, allowedKeys map[string]bool) {
		sectionMap, _ := doc[sectionKey].(map[string]any)
		for name, rawSpec := range sectionMap {
			specMap, ok := rawSpec.(map[string]any)
			if !ok {
				continue
			}
			rawShield, hasShield := specMap["edge_shield"]
			if !hasShield || rawShield == nil {
				continue
			}
			shieldMap, ok := rawShield.(map[string]any)
			if !ok {
				errs = append(errs, fmt.Sprintf("%s.%s.edge_shield must be an object", sectionKey, name))
				continue
			}
			for key, val := range shieldMap {
				if !allowedKeys[key] {
					errs = append(errs, fmt.Sprintf("%s.%s.edge_shield.%s is not supported", sectionKey, name, key))
					continue
				}
				if _, isBool := val.(bool); !isBool {
					errs = append(errs, fmt.Sprintf("%s.%s.edge_shield.%s must be a boolean (true or false)", sectionKey, name, key))
				}
			}
		}
	}

	checkSection("pods", map[string]bool{"bot_wake_guard": true, "route_allowlist": true})
	checkSection("sites", map[string]bool{"route_allowlist": true})
	return errs
}

func validateBareHostname(host string) string {
	if host == "" || strings.Contains(host, "://") || strings.ContainsAny(host, "/:?# \t\r\n") {
		return "enter a bare hostname such as \"api.example.com\" without protocol, port, or path"
	}
	if strings.Contains(host, "*") {
		return "wildcard hostnames are not supported"
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || len(host) < 4 || len(host) > 253 {
		return "hostname must be a valid FQDN between 4 and 253 characters"
	}
	if ipv4Pattern.MatchString(host) || strings.Contains(host, ":") {
		return "IP addresses are not allowed as custom domains"
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return "reserved local or internal suffix is not allowed"
	}
	if host == "cachesail.com" || strings.HasSuffix(host, ".cachesail.com") {
		return "hostnames under \"cachesail.com\" are reserved for the platform"
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "enter a valid fully-qualified hostname"
	}
	for _, label := range labels {
		if !domainLabelPattern.MatchString(label) {
			return "contains invalid DNS label characters"
		}
	}
	if !domainTLDPattern.MatchString(labels[len(labels)-1]) {
		return "must end with a valid top-level domain"
	}
	return ""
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
		switch t.Kind {
		case "site":
			header = "sites"
		case "bucket":
			header = "buckets"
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

		if t.Kind == "pod" {
			if podMap, ok := expSpec.(map[string]any); ok {
				if deployJob, ok := podMap["deploy_job"].(string); ok && strings.HasPrefix(deployJob, "jobs.") {
					jobName := strings.TrimPrefix(deployJob, "jobs.")
					if expJobs, ok := exportedDoc["jobs"].(map[string]any); ok {
						if expJobSpec, ok := expJobs[jobName]; ok {
							localJobs, ok := localDoc["jobs"].(map[string]any)
							if !ok || localJobs == nil {
								localJobs = map[string]any{}
								localDoc["jobs"] = localJobs
							}
							localJobs[jobName] = expJobSpec
						}
					}
				}
			}
		}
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

// ValidateLocalManifestBuckets validates top-level buckets: definitions locally before API calls.
func ValidateLocalManifestBuckets(rawYAML []byte) []string {
	var doc map[string]any
	if err := yaml.Unmarshal(rawYAML, &doc); err != nil {
		return []string{fmt.Sprintf("parse manifest YAML: %v", err)}
	}
	if doc == nil {
		return nil
	}
	rawBuckets, exists := doc["buckets"]
	if !exists || rawBuckets == nil {
		return nil
	}
	bucketsMap, ok := rawBuckets.(map[string]any)
	if !ok {
		return []string{"buckets must be a map of bucket names to specifications"}
	}

	var errs []string
	for bucketName, rawSpec := range bucketsMap {
		if !resourceNamePattern.MatchString(bucketName) {
			errs = append(errs, fmt.Sprintf("buckets.%s: name must match ^[a-z][a-z0-9-]{1,47}$", bucketName))
		}
		specMap, ok := rawSpec.(map[string]any)
		if !ok {
			errs = append(errs, fmt.Sprintf("buckets.%s must be an object", bucketName))
			continue
		}
		region, _ := specMap["region"].(string)
		if strings.TrimSpace(region) == "" {
			errs = append(errs, fmt.Sprintf("buckets.%s.region is required", bucketName))
		}
		publicAccess := "none"
		if rawPA, hasPA := specMap["public_access"]; hasPA {
			pa, isStr := rawPA.(string)
			if !isStr || (pa != "none" && pa != "prefixes" && pa != "all") {
				errs = append(errs, fmt.Sprintf("buckets.%s.public_access must be one of: none, prefixes, all", bucketName))
			} else {
				publicAccess = pa
			}
		}
		if publicAccess == "prefixes" {
			prefixes, ok := specMap["public_prefixes"].([]any)
			if !ok || len(prefixes) == 0 {
				errs = append(errs, fmt.Sprintf("buckets.%s.public_prefixes requires at least one prefix when public_access is \"prefixes\"", bucketName))
			}
		}
		if rawMaxAge, hasMaxAge := specMap["cache_control_max_age"]; hasMaxAge {
			maxAge, ok := rawMaxAge.(int)
			if !ok || maxAge < 0 || maxAge > 31536000 {
				errs = append(errs, fmt.Sprintf("buckets.%s.cache_control_max_age must be an integer between 0 and 31536000", bucketName))
			}
		}
		if rawLifecycle, hasLC := specMap["lifecycle"]; hasLC {
			rules, ok := rawLifecycle.([]any)
			if !ok {
				errs = append(errs, fmt.Sprintf("buckets.%s.lifecycle must be a list of {prefix, expire_after_days}", bucketName))
			} else {
				for i, rawRule := range rules {
					ruleMap, ok := rawRule.(map[string]any)
					if !ok {
						errs = append(errs, fmt.Sprintf("buckets.%s.lifecycle[%d] must be an object", bucketName, i))
						continue
					}
					prefix, _ := ruleMap["prefix"].(string)
					if strings.TrimSpace(prefix) == "" {
						errs = append(errs, fmt.Sprintf("buckets.%s.lifecycle[%d].prefix must not be empty", bucketName, i))
					}
					days, ok := ruleMap["expire_after_days"].(int)
					if !ok || days < 1 || days > 3650 {
						errs = append(errs, fmt.Sprintf("buckets.%s.lifecycle[%d].expire_after_days must be an integer between 1 and 3650", bucketName, i))
					}
				}
			}
		}
	}
	sort.Strings(errs)
	return errs
}

// Colorize wraps text in ANSI color codes when stdout is a TTY and NO_COLOR is unset.
func Colorize(code, text string) string {
	if os.Getenv("NO_COLOR") != "" || !term.IsTerminal(int(os.Stdout.Fd())) {
		return text
	}
	return "\033[" + code + "m" + text + "\033[0m"
}

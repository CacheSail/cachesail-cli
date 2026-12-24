package manifest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in        string
		kind      string
		name      string
		canonical string
		wantErr   bool
	}{
		{"pod.api", "pod", "api", "pod.api", false},
		{"pods.api", "pod", "api", "pod.api", false},
		{"pod/api", "pod", "api", "pod.api", false},
		{"site.web", "site", "web", "site.web", false},
		{"sites/web", "site", "web", "site.web", false},
		{"db.main", "", "", "", true},
		{"api", "", "", "", true},
	}
	for _, tc := range cases {
		got, err := ParseTarget(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("ParseTarget(%q) expected error, got %+v", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseTarget(%q) unexpected error: %v", tc.in, err)
		}
		if got.Kind != tc.kind || got.Name != tc.name || got.Canonical != tc.canonical {
			t.Fatalf("ParseTarget(%q) = %+v, want kind=%s name=%s canonical=%s", tc.in, got, tc.kind, tc.name, tc.canonical)
		}
	}
}

func TestValidateLocalSecretsFileAndCrossCheck(t *testing.T) {
	manifestYAML := []byte(`
version: "1"
pods:
  api:
    mode: stateless
    visibility: public
    region: australia-southeast1
    compute:
      tier: micro
    ingress:
      service: api
      port: 8080
    services:
      api:
        image: nginx:alpine
        ports: [8080]
        secrets:
          JWT_SECRET: shared/JWT_SECRET
          DB_URL: prod/DATABASE_URL
`)
	secretsYAML := []byte(`
version: 1
org: realask
groups:
  shared:
    JWT_SECRET: "abc"
    EXTRA_KEY: "xyz"
`)
	report, err := ValidateLocalSecretsFile(secretsYAML, "realask", manifestYAML)
	if err != nil {
		t.Fatalf("ValidateLocalSecretsFile failed: %v", err)
	}
	if report.SecretCount != 2 || report.GroupCount != 1 {
		t.Fatalf("unexpected counts: %+v", report)
	}
	if len(report.MissingFromRef) != 1 || report.MissingFromRef[0] != "prod/DATABASE_URL" {
		t.Fatalf("unexpected MissingFromRef: %+v", report.MissingFromRef)
	}
	if len(report.UnusedRefs) != 1 || report.UnusedRefs[0] != "shared/EXTRA_KEY" {
		t.Fatalf("unexpected UnusedRefs: %+v", report.UnusedRefs)
	}

	if _, err := ValidateLocalSecretsFile(secretsYAML, "other-org", manifestYAML); err == nil {
		t.Fatal("expected org mismatch error")
	}
}

func TestMergeExportedTargets(t *testing.T) {
	tmp := t.TempDir()
	localPath := filepath.Join(tmp, "cachesail.yaml")
	initial := []byte(`version: "1"
pods:
  api:
    mode: stateless
    compute:
      tier: micro
  worker:
    mode: stateless
    compute:
      tier: small
`)
	if err := os.WriteFile(localPath, initial, 0o644); err != nil {
		t.Fatal(err)
	}
	exported := []byte(`version: "1"
pods:
  api:
    mode: stateless
    compute:
      tier: medium
`)
	merged, err := MergeExportedTargets(localPath, exported, []Target{{Kind: "pod", Name: "api", Canonical: "pod.api"}})
	if err != nil {
		t.Fatalf("MergeExportedTargets failed: %v", err)
	}
	out := string(merged)
	if !strings.Contains(out, "tier: medium") || !strings.Contains(out, "worker:") {
		t.Fatalf("unexpected merged YAML:\n%s", out)
	}
}

func TestValidateLocalManifestDomains(t *testing.T) {
	validYAML := []byte(`
version: "1"
pods:
  api:
    domains: ["api.realask.app"]
sites:
  web:
    domains: ["realask.app", "www.realask.app"]
`)
	if errs := ValidateLocalManifestDomains(validYAML); len(errs) > 0 {
		t.Fatalf("expected no domain errors, got: %v", errs)
	}

	invalidYAML := []byte(`
version: "1"
pods:
  api:
    domains: ["https://api.realask.app", "*.realask.app", "foo.pods.cachesail.com", "shared.realask.app"]
sites:
  web:
    domains: ["shared.realask.app"]
`)
	errs := ValidateLocalManifestDomains(invalidYAML)
	if len(errs) < 4 {
		t.Fatalf("expected >=4 domain validation errors, got %d: %v", len(errs), errs)
	}
}

func TestValidateLocalManifestObservability(t *testing.T) {
	validYAML := []byte(`
version: "1"
pods:
  api:
    observability:
      logs: true
      metrics: true
      traces: false
sites:
  web:
    observability:
      traces: true
`)
	if errs := ValidateLocalManifestObservability(validYAML); len(errs) > 0 {
		t.Fatalf("expected no observability errors, got: %v", errs)
	}

	invalidYAML := []byte(`
version: "1"
pods:
  api:
    observability:
      logs: "yes"
      unknown: true
sites:
  web:
    observability:
      logs: true
`)
	errs := ValidateLocalManifestObservability(invalidYAML)
	if len(errs) != 3 {
		t.Fatalf("expected 3 observability validation errors, got %d: %v", len(errs), errs)
	}
}

func TestValidateLocalManifestEdgeShield(t *testing.T) {
	validYAML := []byte(`
version: "1"
pods:
  api:
    edge_shield:
      bot_wake_guard: true
      route_allowlist: true
sites:
  web:
    edge_shield:
      route_allowlist: false
`)
	if errs := ValidateLocalManifestEdgeShield(validYAML); len(errs) > 0 {
		t.Fatalf("expected no edge_shield errors, got: %v", errs)
	}

	invalidYAML := []byte(`
version: "1"
pods:
  api:
    edge_shield:
      bot_wake_guard: "yes"
      unknown: true
sites:
  web:
    edge_shield:
      bot_wake_guard: true
`)
	errs := ValidateLocalManifestEdgeShield(invalidYAML)
	if len(errs) != 3 {
		t.Fatalf("expected 3 edge_shield validation errors, got %d: %v", len(errs), errs)
	}
}

func TestValidateLocalManifestWorkspaceAndPipelinesMerge(t *testing.T) {
	if err := ValidateLocalManifestWorkspace([]byte("version: \"1\"\nworkspace: realask\n"), "realask"); err != nil {
		t.Fatalf("expected matching workspace to pass, got: %v", err)
	}
	if err := ValidateLocalManifestWorkspace([]byte("version: \"1\"\nworkspace: realask\n"), "qa-org"); err == nil {
		t.Fatal("expected workspace mismatch error")
	}

	dir := t.TempDir()
	mainPath := filepath.Join(dir, "cachesail.yaml")
	pipePath := filepath.Join(dir, "cachesail.pipelines.yaml")
	if err := os.WriteFile(mainPath, []byte("version: \"1\"\nworkspace: realask\npods:\n  api:\n    deploy_job: jobs.api-deploy\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pipePath, []byte("version: \"1\"\nworkspace: realask\njobs:\n  api-deploy:\n    tasks:\n      fetch:\n        action: source.fetch\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	merged, usedPipe, err := LoadAndMergeManifest(mainPath, "")
	if err != nil {
		t.Fatalf("expected clean merge, got: %v", err)
	}
	if usedPipe != pipePath {
		t.Fatalf("expected %s, got %s", pipePath, usedPipe)
	}
	if !strings.Contains(string(merged), "api-deploy") {
		t.Fatalf("expected merged YAML to include api-deploy job, got:\n%s", string(merged))
	}

	splitMain, splitPipe, hasJobs, err := SplitManifestForPipelinesFile(merged)
	if err != nil || !hasJobs {
		t.Fatalf("expected split to extract jobs, err=%v hasJobs=%v", err, hasJobs)
	}
	hasPipeJobs := strings.HasPrefix(string(splitPipe), "jobs:") || strings.Contains(string(splitPipe), "\njobs:")
	hasMainJobs := strings.HasPrefix(string(splitMain), "jobs:") || strings.Contains(string(splitMain), "\njobs:")
	if hasMainJobs || !hasPipeJobs {
		t.Fatalf("expected jobs moved to pipelines file only\nmain:\n%s\npipe:\n%s", string(splitMain), string(splitPipe))
	}
}

func TestExtractResourceSpecResolvesDeployJobSpec(t *testing.T) {
	raw := []byte(`
version: "1"
jobs:
  realask-deploy:
    tasks:
      infra:
        action: pod.ensure_infra
      migrate:
        action: pod.run_once
        needs: [infra]
        with:
          service: migrate
pods:
  realask-backend:
    mode: stateful
    visibility: public
    region: australia-southeast1
    compute:
      tier: medium
      disk_gb: 20
    deploy_job: jobs.realask-deploy
    services:
      migrate:
        image: alpine:3.20
        lifecycle: one_shot
`)
	spec, err := ExtractResourceSpec(raw, "pod", "realask-backend")
	if err != nil {
		t.Fatalf("ExtractResourceSpec failed: %v", err)
	}
	if spec["deploy_job_spec"] == nil {
		t.Fatal("expected deploy_job_spec to be attached")
	}

	badRaw := []byte(`
version: "1"
pods:
  api:
    deploy_job: jobs.missing
`)
	if _, err := ExtractResourceSpec(badRaw, "pod", "api"); err == nil {
		t.Fatal("expected error when referenced deploy_job does not exist")
	}
}

func TestMergeExportedTargetsPreservesReferencedJob(t *testing.T) {
	tmp := t.TempDir()
	localPath := filepath.Join(tmp, "cachesail.yaml")
	if err := os.WriteFile(localPath, []byte("version: \"1\"\npods:\n  other:\n    mode: stateless\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	exported := []byte(`version: "1"
jobs:
  api-job:
    tasks:
      infra:
        action: pod.ensure_infra
pods:
  api:
    mode: stateless
    deploy_job: jobs.api-job
`)
	merged, err := MergeExportedTargets(localPath, exported, []Target{{Kind: "pod", Name: "api", Canonical: "pod.api"}})
	if err != nil {
		t.Fatalf("MergeExportedTargets failed: %v", err)
	}
	out := string(merged)
	if !strings.Contains(out, "api-job:") || !strings.Contains(out, "other:") {
		t.Fatalf("expected merged YAML to include api-job and other, got:\n%s", out)
	}
}

func TestValidateLocalManifestJobs(t *testing.T) {
	valid := []byte(`
version: "1"
jobs:
  realask-deploy:
    tasks:
      fetch:
        action: source.fetch
      build:
        action: image.build
        needs: [fetch]
        with:
          services: [api, migrate]
      infra:
        action: pod.ensure_infra
      start-backing:
        action: pod.rollout
        needs: [infra]
        with:
          services: [postgres]
      migrate:
        action: pod.run_once
        needs: [build, start-backing]
        with:
          service: migrate
      start-app:
        action: pod.rollout
        needs: [build, migrate]
        with:
          services: [api]
pods:
  realask-backend:
    deploy_job: jobs.realask-deploy
    services:
      postgres:
        image: postgres:16
      migrate:
        build:
          context: .
        lifecycle: one_shot
      api:
        build:
          context: .
`)
	if errs := ValidateLocalManifestJobs(valid); len(errs) > 0 {
		t.Fatalf("expected valid manifest, got errors: %v", errs)
	}

	invalid := []byte(`
version: "1"
jobs:
  bad-job:
    tasks:
      a:
        action: bad.action
        needs: [b]
      b:
        action: pod.run_once
        needs: [a]
        with:
          service: api
pods:
  api:
    deploy_job: jobs.bad-job
    services:
      api:
        image: nginx:1.27
`)
	errs := ValidateLocalManifestJobs(invalid)
	joined := strings.Join(errs, "\n")
	for _, want := range []string{
		"disallowed action",
		"dependency cycle",
		"pod.ensure_infra",
		"lifecycle: \"one_shot\"",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected error containing %q, got:\n%s", want, joined)
		}
	}
}

func TestParseTargetAndValidateBuckets(t *testing.T) {
	target, err := ParseTarget("bucket.uploads")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if target.Kind != "bucket" || target.Name != "uploads" || target.Canonical != "bucket.uploads" {
		t.Fatalf("unexpected target: %+v", target)
	}

	plural, err := ParseTarget("buckets/media")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if plural.Canonical != "bucket.media" {
		t.Fatalf("expected bucket.media, got %s", plural.Canonical)
	}

	validYAML := []byte(`version: "1"
buckets:
  uploads:
    region: australia-southeast1
    public_access: prefixes
    public_prefixes: ["avatars/"]
    cors_origins: ["https://realask.app"]
    cache_control_max_age: 86400
    lifecycle:
      - prefix: "tmp/"
        expire_after_days: 7
`)
	if errs := ValidateLocalManifestBuckets(validYAML); len(errs) != 0 {
		t.Fatalf("expected no errors, got %v", errs)
	}

	spec, err := ExtractResourceSpec(validYAML, "bucket", "uploads")
	if err != nil {
		t.Fatalf("ExtractResourceSpec failed: %v", err)
	}
	if spec["region"] != "australia-southeast1" {
		t.Fatalf("unexpected region: %v", spec["region"])
	}

	invalidYAML := []byte(`version: "1"
buckets:
  bad:
    public_access: prefixes
    cache_control_max_age: -1
    lifecycle:
      - prefix: ""
        expire_after_days: 0
`)
	errs := ValidateLocalManifestBuckets(invalidYAML)
	if len(errs) < 4 {
		t.Fatalf("expected multiple validation errors, got %v", errs)
	}
}

func TestValidateAndExtractPrivateNetworkPolicies(t *testing.T) {
	validYAML := []byte(`version: "1"
private_network:
  policies:
    backend-net:
      description: Allow API to broker and database
      enabled: true
      links:
        - source: pods.api
          target: pods.broker
          ports: [5672, 15672]
          protocol: tcp
          auto_wake: true
        - source: pod.api
          target: database.main-db
          auto_wake: false
`)
	if errs := ValidateLocalManifestPrivateNetwork(validYAML); len(errs) != 0 {
		t.Fatalf("expected no validation errors, got %v", errs)
	}

	extracted, err := ExtractPrivateNetworkPolicySpec(validYAML, "backend-net")
	if err != nil {
		t.Fatalf("ExtractPrivateNetworkPolicySpec failed: %v", err)
	}
	if extracted.Name != "backend-net" || !extracted.Enabled || len(extracted.Links) != 3 {
		t.Fatalf("unexpected extracted policy: %+v", extracted)
	}
	if *extracted.Links[0].Port != 5672 || *extracted.Links[1].Port != 15672 {
		t.Fatalf("unexpected expanded ports: %+v", extracted.Links)
	}
	if extracted.Links[2].TargetKind != "database" || extracted.Links[2].AutoWakeTarget {
		t.Fatalf("unexpected db link: %+v", extracted.Links[2])
	}

	invalidYAML := []byte(`version: "1"
private_network:
  policies:
    bad-net:
      links:
        - source: pods.api
          target: pods.api
          port: 8080
        - source: pods.api
          target: pods.worker
`)
	if errs := ValidateLocalManifestPrivateNetwork(invalidYAML); len(errs) < 2 {
		t.Fatalf("expected >= 2 validation errors, got %v", errs)
	}
}

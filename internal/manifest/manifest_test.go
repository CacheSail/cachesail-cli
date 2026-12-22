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

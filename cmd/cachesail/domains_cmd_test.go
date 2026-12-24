package main

import "testing"

func TestParseDomainTargetRef(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantKind string
		wantName string
		wantErr  bool
	}{
		{name: "pod prefix", raw: "pod.realask-api", wantKind: "pod", wantName: "realask-api"},
		{name: "site prefix", raw: "site.realask-web", wantKind: "site", wantName: "realask-web"},
		{name: "bare name", raw: "realask-api", wantKind: "", wantName: "realask-api"},
		{name: "trimmed", raw: "  pod.api  ", wantKind: "pod", wantName: "api"},
		{name: "empty", raw: "   ", wantErr: true},
		{name: "empty pod name", raw: "pod.", wantErr: true},
		{name: "empty site name", raw: "site.", wantErr: true},
		{name: "unsupported prefix", raw: "app.legacy", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, name, err := parseDomainTargetRef(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got nil", tc.raw)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.raw, err)
			}
			if kind != tc.wantKind || name != tc.wantName {
				t.Fatalf("parseDomainTargetRef(%q) = (%q, %q), want (%q, %q)", tc.raw, kind, name, tc.wantKind, tc.wantName)
			}
		})
	}
}

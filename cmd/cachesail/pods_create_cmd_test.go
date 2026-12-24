package main

import (
	"testing"
)

func TestBuildCreatePodRequest_StatefulImage(t *testing.T) {
	req, err := buildCreatePodRequest(createPodOptions{
		Name:        "qa-broker",
		Region:      "australia-southeast1",
		Tier:        "micro",
		ServiceName: "rabbitmq",
		Image:       "rabbitmq:3.13-alpine",
		Ports:       []int{5672, 15672},
		Volumes:     []string{"/var/lib/rabbitmq"},
		EnvVars:     []string{"RABBITMQ_DEFAULT_VHOST=/"},
		Secrets:     []string{"RABBITMQ_DEFAULT_PASS=prod/RMQ_PASS"},
	}, "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req.SourceMode != "console" {
		t.Fatalf("expected sourceMode=console, got %s", req.SourceMode)
	}
	if req.Spec["mode"] != "stateful" {
		t.Fatalf("expected inferred mode=stateful, got %v", req.Spec["mode"])
	}
	compute := req.Spec["compute"].(map[string]any)
	if compute["disk_gb"] != 10 {
		t.Fatalf("expected default disk_gb=10, got %v", compute["disk_gb"])
	}
}

func TestBuildCreatePodRequest_PublicBuildGit(t *testing.T) {
	req, err := buildCreatePodRequest(createPodOptions{
		Name:         "qa-api",
		Mode:         "stateless",
		Visibility:   "public",
		IngressPort:  8080,
		ServiceName:  "api",
		BuildContext: ".",
		Logs:         true,
		BotWakeGuard: true,
	}, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if req.SourceMode != "git" {
		t.Fatalf("expected sourceMode=git, got %s", req.SourceMode)
	}
	ingress := req.Spec["ingress"].(map[string]any)
	if ingress["port"] != 8080 || ingress["service"] != "api" {
		t.Fatalf("unexpected ingress: %+v", ingress)
	}
}

func TestBuildCreatePodRequest_ValidationErrors(t *testing.T) {
	if _, err := buildCreatePodRequest(createPodOptions{
		Name:         "bad-pod",
		Image:        "alpine:3.20",
		BuildContext: ".",
	}, ""); err == nil {
		t.Fatal("expected error when both --image and --build-context are set")
	}
	if _, err := buildCreatePodRequest(createPodOptions{
		Name:       "bad-public",
		Image:      "alpine:3.20",
		Visibility: "public",
	}, ""); err == nil {
		t.Fatal("expected error when public pod lacks --ingress-port")
	}
	if _, err := buildCreatePodRequest(createPodOptions{
		Name:    "bad-secret",
		Image:   "alpine:3.20",
		Secrets: []string{"KEY=invalidref"},
	}, ""); err == nil {
		t.Fatal("expected error for malformed secret reference")
	}
}

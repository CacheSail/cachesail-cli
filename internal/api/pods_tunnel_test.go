package api

import (
	"context"
	"encoding/json"
	"github.com/cachesail/cachesail-cli/internal/config"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestResolvePodServiceRemotePort(t *testing.T) {
	pod := &PodPublicView{
		UUID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		Name: "realask-api",
		DesiredSpec: map[string]any{
			"ingress": map[string]any{
				"service": "api",
				"port":    float64(3000),
			},
			"services": map[string]any{
				"api": map[string]any{
					"ports": []any{float64(3000)},
				},
				"worker": map[string]any{
					"ports": []any{float64(9001)},
				},
				"postgres": map[string]any{},
			},
		},
	}

	if got, err := ResolvePodServiceRemotePort(pod, "api", 0); err != nil || got != 3000 {
		t.Fatalf("expected 3000 for api, got %d (err=%v)", got, err)
	}
	if got, err := ResolvePodServiceRemotePort(pod, "worker", 0); err != nil || got != 9001 {
		t.Fatalf("expected 9001 for worker, got %d (err=%v)", got, err)
	}
	if got, err := ResolvePodServiceRemotePort(pod, "postgres", 0); err != nil || got != 5432 {
		t.Fatalf("expected 5432 for postgres, got %d (err=%v)", got, err)
	}
	if got, err := ResolvePodServiceRemotePort(pod, "api", 8080); err != nil || got != 8080 {
		t.Fatalf("expected explicit 8080, got %d (err=%v)", got, err)
	}
}

func TestResolvePodAndCreatePodTunnel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/orgs/org-1/pods":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"pods": []PodPublicView{
					{UUID: "pod-uuid-1", Name: "qa-pod"},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/orgs/org-1/pods/pod-uuid-1/tunnel":
			_ = json.NewEncoder(w).Encode(TunnelSessionResponse{
				EdgeWsURL:          "wss://edge-au.cachesail.com/_tunnel",
				Ticket:             "t-123",
				Mode:               "shell",
				Service:            "api",
				ExpiresInSeconds:   30,
				IdleTimeoutSeconds: 900,
				MaxDurationSeconds: 3600,
				LaneUUID:           "pod-uuid-1",
				Region:             "australia-southeast1",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "", &config.Credentials{
		AccessToken: "token-123",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	pod, err := client.ResolvePod(context.Background(), "org-1", "pod.qa-pod")
	if err != nil {
		t.Fatalf("ResolvePod failed: %v", err)
	}
	if pod.UUID != "pod-uuid-1" {
		t.Fatalf("unexpected pod UUID: %s", pod.UUID)
	}

	sess, err := client.CreatePodTunnel(context.Background(), "org-1", pod.UUID, CreateTunnelRequest{
		Mode:           "shell",
		Service:        "api",
		WakeIfSleeping: true,
		Cols:           120,
		Rows:           36,
	})
	if err != nil {
		t.Fatalf("CreatePodTunnel failed: %v", err)
	}
	if sess.Ticket != "t-123" {
		t.Fatalf("unexpected ticket: %s", sess.Ticket)
	}
}

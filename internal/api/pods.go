package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// ManifestValidationIssue mirrors ManifestValidationIssue.
type ManifestValidationIssue struct {
	RuleID  string `json:"ruleId"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

// ManifestValidationResult mirrors POST /orgs/:orgUuid/manifests/validate.
type ManifestValidationResult struct {
	Valid               bool                      `json:"valid"`
	Issues              []ManifestValidationIssue `json:"issues"`
	PodHashes           map[string]string         `json:"podHashes"`
	SiteHashes          map[string]string         `json:"siteHashes"`
	BucketHashes        map[string]string         `json:"bucketHashes"`
	PrivatePolicyHashes map[string]string         `json:"privatePolicyHashes"`
}

// SpecDiffChange mirrors SpecDiffChange.
type SpecDiffChange struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Before any    `json:"before"`
	After  any    `json:"after"`
}

// PlanWarning mirrors PlanWarning.
type PlanWarning struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// PlannedResourceItem mirrors PlannedResourceItem.
type PlannedResourceItem struct {
	Target                string           `json:"target"`
	Kind                  string           `json:"kind"`
	Name                  string           `json:"name"`
	Action                string           `json:"action"`
	DriftState            string           `json:"driftState"`
	ExistingUUID          *string          `json:"existingUuid"`
	ExistingBucketName    *string          `json:"existingBucketName"`
	SourceMode            *string          `json:"sourceMode"`
	Status                *string          `json:"status"`
	LocalSpecHash         string           `json:"localSpecHash"`
	RemoteDesiredSpecHash *string          `json:"remoteDesiredSpecHash"`
	RemoteAppliedSpecHash *string          `json:"remoteAppliedSpecHash"`
	HasPendingDeploy      bool             `json:"hasPendingDeploy"`
	Changes               []SpecDiffChange `json:"changes"`
	MissingSecrets        []string         `json:"missingSecrets"`
	Warnings              []PlanWarning    `json:"warnings"`
}

// PlanManifestSummary mirrors PlanManifestResult.summary.
type PlanManifestSummary struct {
	Create   int `json:"create"`
	Update   int `json:"update"`
	Destroy  int `json:"destroy"`
	Noop     int `json:"noop"`
	Warnings int `json:"warnings"`
	Blockers int `json:"blockers"`
	Errors   int `json:"errors"`
}

// PlanManifestResult mirrors POST /orgs/:orgUuid/manifests/plan.
type PlanManifestResult struct {
	Valid       bool                      `json:"valid"`
	OrgSlug     string                    `json:"orgSlug"`
	Issues      []ManifestValidationIssue `json:"issues"`
	HasDrift    bool                      `json:"hasDrift"`
	HasChanges  bool                      `json:"hasChanges"`
	HasBlockers bool                      `json:"hasBlockers"`
	Summary     PlanManifestSummary       `json:"summary"`
	Resources   []PlannedResourceItem     `json:"resources"`
}

// ExportManifestResult mirrors GET /orgs/:orgUuid/manifests/export.
type ExportManifestResult struct {
	OrgSlug       string `json:"orgSlug"`
	YAML          string `json:"yaml"`
	ResourceCount int    `json:"resourceCount"`
}

// PodExtensionView mirrors PodExtensionProjection.
type PodExtensionView struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Version  string `json:"version"`
	Status   string `json:"status"`
}

// PodPublicView mirrors PodPublicView.
type PodPublicView struct {
	UUID                 string             `json:"uuid"`
	Name                 string             `json:"name"`
	Mode                 string             `json:"mode"`
	Visibility           string             `json:"visibility"`
	Region               string             `json:"region"`
	ComputeTier          string             `json:"computeTier"`
	SourceMode           string             `json:"sourceMode"`
	Status               string             `json:"status"`
	PublicHostname       *string            `json:"publicHostname"`
	HasPendingChanges    bool               `json:"hasPendingChanges"`
	MissingSecrets       []string           `json:"missingSecrets"`
	GitRepositoryUUID    *string            `json:"gitRepositoryUuid"`
	GitRepoURL           *string            `json:"gitRepoUrl"`
	GitBranch            *string            `json:"gitBranch"`
	DesiredSpecHash      string             `json:"desiredSpecHash"`
	AppliedSpecHash      *string            `json:"appliedSpecHash"`
	AppliedReleaseTag    *string            `json:"appliedReleaseTag"`
	AppliedServiceImages map[string]string  `json:"appliedServiceImages"`
	DesiredSpec          map[string]any     `json:"desiredSpec"`
	Extensions           []PodExtensionView `json:"extensions"`
}

// SitePublicView mirrors SitePublicView.
type SitePublicView struct {
	UUID              string   `json:"uuid"`
	Name              string   `json:"name"`
	Visibility        string   `json:"visibility"`
	Region            string   `json:"region"`
	SourceMode        string   `json:"sourceMode"`
	Status            string   `json:"status"`
	PublicHostname    *string  `json:"publicHostname"`
	HasPendingChanges bool     `json:"hasPendingChanges"`
	MissingSecrets    []string `json:"missingSecrets"`
	GitRepositoryUUID *string  `json:"gitRepositoryUuid"`
	GitRepoURL        *string  `json:"gitRepoUrl"`
	GitBranch         *string  `json:"gitBranch"`
	DesiredSpecHash   string   `json:"desiredSpecHash"`
	AppliedSpecHash   *string  `json:"appliedSpecHash"`
}

// CreatePodOrSiteRequest mirrors POST /pods and POST /sites payloads.
type CreatePodOrSiteRequest struct {
	Name              string         `json:"name"`
	SourceMode        string         `json:"sourceMode"`
	GitRepositoryUUID string         `json:"gitRepositoryUuid,omitempty"`
	GitRepoURL        string         `json:"gitRepoUrl,omitempty"`
	GitBranch         string         `json:"gitBranch,omitempty"`
	Spec              map[string]any `json:"spec"`
}

// JobTaskView mirrors JobTaskPublicView.
type JobTaskView struct {
	TaskKey      string  `json:"taskKey"`
	Action       string  `json:"action"`
	Status       string  `json:"status"`
	ErrorMessage *string `json:"errorMessage"`
}

// JobRunView mirrors JobRunPublicView.
type JobRunView struct {
	UUID         string        `json:"uuid"`
	Target       string        `json:"target"`
	Kind         string        `json:"kind"`
	Status       string        `json:"status"`
	ErrorMessage *string       `json:"errorMessage"`
	Tasks        []JobTaskView `json:"tasks"`
}

// ValidateManifest calls POST /orgs/:orgUuid/manifests/validate.
func (c *Client) ValidateManifest(ctx context.Context, orgUUID, rawYAML string) (*ManifestValidationResult, error) {
	path := fmt.Sprintf("/orgs/%s/manifests/validate", url.PathEscape(orgUUID))
	var out ManifestValidationResult
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, map[string]any{"manifest": rawYAML}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PlanManifest calls POST /orgs/:orgUuid/manifests/plan.
func (c *Client) PlanManifest(
	ctx context.Context,
	orgUUID string,
	rawYAML string,
	targets []string,
) (*PlanManifestResult, error) {
	path := fmt.Sprintf("/orgs/%s/manifests/plan", url.PathEscape(orgUUID))
	body := map[string]any{"manifest": rawYAML}
	if len(targets) > 0 {
		body["targets"] = targets
	}
	var out PlanManifestResult
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ExportManifest calls GET /orgs/:orgUuid/manifests/export.
func (c *Client) ExportManifest(ctx context.Context, orgUUID string, targets []string) (*ExportManifestResult, error) {
	path := fmt.Sprintf("/orgs/%s/manifests/export", url.PathEscape(orgUUID))
	if len(targets) > 0 {
		path += "?target=" + url.QueryEscape(strings.Join(targets, ","))
	}
	var out ExportManifestResult
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListPods calls GET /orgs/:orgUuid/pods.
func (c *Client) ListPods(ctx context.Context, orgUUID string) ([]PodPublicView, error) {
	path := fmt.Sprintf("/orgs/%s/pods", url.PathEscape(orgUUID))
	var out struct {
		Pods []PodPublicView `json:"pods"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Pods, nil
}

// CreatePod calls POST /orgs/:orgUuid/pods.
func (c *Client) CreatePod(ctx context.Context, orgUUID string, req CreatePodOrSiteRequest) (*PodPublicView, error) {
	path := fmt.Sprintf("/orgs/%s/pods", url.PathEscape(orgUUID))
	var out struct {
		Pod PodPublicView `json:"pod"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out.Pod, nil
}

// UpdatePodSpec calls PUT /orgs/:orgUuid/pods/:podUuid/spec.
func (c *Client) UpdatePodSpec(ctx context.Context, orgUUID, podUUID string, spec map[string]any) (*PodPublicView, error) {
	path := fmt.Sprintf("/orgs/%s/pods/%s/spec", url.PathEscape(orgUUID), url.PathEscape(podUUID))
	var out struct {
		Pod PodPublicView `json:"pod"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodPut, path, map[string]any{"spec": spec}, &out); err != nil {
		return nil, err
	}
	return &out.Pod, nil
}

// DeployPod calls POST /orgs/:orgUuid/pods/:podUuid/deploy.
func (c *Client) DeployPod(ctx context.Context, orgUUID, podUUID string) (*JobRunView, error) {
	path := fmt.Sprintf("/orgs/%s/pods/%s/deploy", url.PathEscape(orgUUID), url.PathEscape(podUUID))
	var out struct {
		Run JobRunView `json:"run"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out.Run, nil
}

// ListSites calls GET /orgs/:orgUuid/sites.
func (c *Client) ListSites(ctx context.Context, orgUUID string) ([]SitePublicView, error) {
	path := fmt.Sprintf("/orgs/%s/sites", url.PathEscape(orgUUID))
	var out struct {
		Sites []SitePublicView `json:"sites"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Sites, nil
}

// CreateSite calls POST /orgs/:orgUuid/sites.
func (c *Client) CreateSite(ctx context.Context, orgUUID string, req CreatePodOrSiteRequest) (*SitePublicView, error) {
	path := fmt.Sprintf("/orgs/%s/sites", url.PathEscape(orgUUID))
	var out struct {
		Site SitePublicView `json:"site"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out.Site, nil
}

// UpdateSiteSpec calls PUT /orgs/:orgUuid/sites/:siteUuid/spec.
func (c *Client) UpdateSiteSpec(ctx context.Context, orgUUID, siteUUID string, spec map[string]any) (*SitePublicView, error) {
	path := fmt.Sprintf("/orgs/%s/sites/%s/spec", url.PathEscape(orgUUID), url.PathEscape(siteUUID))
	var out struct {
		Site SitePublicView `json:"site"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodPut, path, map[string]any{"spec": spec}, &out); err != nil {
		return nil, err
	}
	return &out.Site, nil
}

// DeploySite calls POST /orgs/:orgUuid/sites/:siteUuid/deploy.
func (c *Client) DeploySite(ctx context.Context, orgUUID, siteUUID string) (*JobRunView, error) {
	path := fmt.Sprintf("/orgs/%s/sites/%s/deploy", url.PathEscape(orgUUID), url.PathEscape(siteUUID))
	var out struct {
		Run JobRunView `json:"run"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out.Run, nil
}

// DeleteResourceResult mirrors DELETE /pods/:podUuid and DELETE /sites/:siteUuid responses.
type DeleteResourceResult struct {
	UUID       string `json:"uuid"`
	Status     string `json:"status"`
	JobRunUUID string `json:"jobRunUuid"`
}

// DeletePod calls DELETE /orgs/:orgUuid/pods/:podUuid.
func (c *Client) DeletePod(ctx context.Context, orgUUID, podUUID string) (*DeleteResourceResult, error) {
	path := fmt.Sprintf("/orgs/%s/pods/%s", url.PathEscape(orgUUID), url.PathEscape(podUUID))
	var out DeleteResourceResult
	if err := c.doAuthenticatedJSON(ctx, http.MethodDelete, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteSite calls DELETE /orgs/:orgUuid/sites/:siteUuid.
func (c *Client) DeleteSite(ctx context.Context, orgUUID, siteUUID string) (*DeleteResourceResult, error) {
	path := fmt.Sprintf("/orgs/%s/sites/%s", url.PathEscape(orgUUID), url.PathEscape(siteUUID))
	var out DeleteResourceResult
	if err := c.doAuthenticatedJSON(ctx, http.MethodDelete, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetJobRun calls GET /orgs/:orgUuid/jobs/:runUuid.
func (c *Client) GetJobRun(ctx context.Context, orgUUID, runUUID string) (*JobRunView, error) {
	path := fmt.Sprintf("/orgs/%s/jobs/%s", url.PathEscape(orgUUID), url.PathEscape(runUUID))
	var out struct {
		Run JobRunView `json:"run"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out.Run, nil
}

// JobTaskLogEntry mirrors a single task log line returned by GET /orgs/:orgUuid/jobs/:runUuid/tasks/:taskKey/logs.
type JobTaskLogEntry struct {
	Timestamp string `json:"timestamp"`
	Stream    string `json:"stream"`
	Message   string `json:"message"`
}

// JobTaskLogsResult mirrors GET /orgs/:orgUuid/jobs/:runUuid/tasks/:taskKey/logs.
type JobTaskLogsResult struct {
	RunUUID      string            `json:"runUuid"`
	TaskKey      string            `json:"taskKey"`
	Action       string            `json:"action"`
	Executor     string            `json:"executor"`
	Status       string            `json:"status"`
	ExitCode     *int              `json:"exitCode"`
	DurationMS   *int              `json:"durationMs"`
	ErrorMessage *string           `json:"errorMessage"`
	Entries      []JobTaskLogEntry `json:"entries"`
}

// GetJobTaskLogs calls GET /orgs/:orgUuid/jobs/:runUuid/tasks/:taskKey/logs.
func (c *Client) GetJobTaskLogs(ctx context.Context, orgUUID, runUUID, taskKey string, limit int) (*JobTaskLogsResult, error) {
	path := fmt.Sprintf(
		"/orgs/%s/jobs/%s/tasks/%s/logs?limit=%d",
		url.PathEscape(orgUUID),
		url.PathEscape(runUUID),
		url.PathEscape(taskKey),
		limit,
	)
	var out JobTaskLogsResult
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreatePodTunnel requests a single-use Edge WSS ticket from POST /orgs/:orgUuid/pods/:podUuid/tunnel.
func (c *Client) CreatePodTunnel(
	ctx context.Context,
	orgUUID string,
	podUUID string,
	req CreateTunnelRequest,
) (*TunnelSessionResponse, error) {
	var out TunnelSessionResponse
	path := fmt.Sprintf("/orgs/%s/pods/%s/tunnel", url.PathEscape(orgUUID), url.PathEscape(podUUID))
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResolvePod finds a Pod in the active org by `pod.<name>`, `<name>`, or `<uuid>`.
func (c *Client) ResolvePod(ctx context.Context, orgUUID, selector string) (*PodPublicView, error) {
	clean := strings.TrimSpace(selector)
	clean = strings.TrimPrefix(clean, "pod.")
	if clean == "" {
		return nil, fmt.Errorf("pod selector cannot be empty")
	}

	pods, err := c.ListPods(ctx, orgUUID)
	if err != nil {
		return nil, err
	}
	for i := range pods {
		if strings.EqualFold(pods[i].UUID, clean) || strings.EqualFold(pods[i].Name, clean) {
			return &pods[i], nil
		}
	}
	return nil, fmt.Errorf("pod %q not found in active organisation", selector)
}

// ResolvePodServiceRemotePort inspects Pod desiredSpec first, falling back to well-known backing-service ports.
func ResolvePodServiceRemotePort(pod *PodPublicView, service string, explicitRemotePort int) (int, error) {
	if explicitRemotePort > 0 {
		return explicitRemotePort, nil
	}
	if pod != nil && pod.DesiredSpec != nil {
		if ingress, ok := pod.DesiredSpec["ingress"].(map[string]any); ok {
			if svcName, _ := ingress["service"].(string); strings.EqualFold(svcName, service) {
				if portVal, ok := ingress["port"].(float64); ok && int(portVal) > 0 {
					return int(portVal), nil
				}
			}
		}
		if services, ok := pod.DesiredSpec["services"].(map[string]any); ok {
			for k, rawSvc := range services {
				if !strings.EqualFold(k, service) {
					continue
				}
				if svcMap, ok := rawSvc.(map[string]any); ok {
					if ports, ok := svcMap["ports"].([]any); ok && len(ports) > 0 {
						if portVal, ok := ports[0].(float64); ok && int(portVal) > 0 {
							return int(portVal), nil
						}
					}
				}
			}
		}
	}
	return ResolveServiceRemotePort(nil, service, 0)
}

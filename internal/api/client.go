package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cachesail/cachesail-cli/internal/config"
)

// APIError captures a structured HTTP error response from the CacheSail Control Plane.
type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("API error (%d %s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("API error (%d): %s", e.StatusCode, e.Message)
}

type apiErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// DeviceCodeResponse mirrors POST /auth/cli/device-code.
type DeviceCodeResponse struct {
	DeviceCode              string `json:"deviceCode"`
	UserCode                string `json:"userCode"`
	VerificationURL         string `json:"verificationUrl"`
	VerificationURLComplete string `json:"verificationUrlComplete"`
	ExpiresInSeconds        int    `json:"expiresInSeconds"`
	IntervalSeconds         int    `json:"intervalSeconds"`
}

// AccountUser describes the authenticated user profile.
type AccountUser struct {
	UUID        string `json:"uuid"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
}

// OrgView mirrors OrgPublicView.
type OrgView struct {
	UUID   string `json:"uuid"`
	Name   string `json:"name"`
	Slug   string `json:"slug"`
	Status string `json:"status"`
}

// OrgMembershipItem describes one organisation membership entry on AccountView.
type OrgMembershipItem struct {
	MembershipUUID string  `json:"membershipUuid"`
	Role           string  `json:"role"`
	Org            OrgView `json:"org"`
}

// AccountView mirrors AuthenticatedAccountView.
type AccountView struct {
	User             AccountUser         `json:"user"`
	ActiveOrg        OrgView             `json:"activeOrg"`
	ActiveMembership struct {
		Role string `json:"role"`
	} `json:"activeMembership"`
	Organisations []OrgMembershipItem `json:"organisations"`
	Permissions   []string            `json:"permissions"`
}

// AuthTokensResponse mirrors login/refresh/cli-token auth payloads.
type AuthTokensResponse struct {
	Status           string      `json:"status,omitempty"`
	RetryAfterSec    int         `json:"retryAfterSeconds,omitempty"`
	AccessToken      string      `json:"accessToken,omitempty"`
	RefreshToken     string      `json:"refreshToken,omitempty"`
	ExpiresInSeconds int         `json:"expiresInSeconds,omitempty"`
	Account          AccountView `json:"account,omitempty"`
}

// AppView mirrors AppPublicView.
type AppView struct {
	UUID        string  `json:"uuid"`
	OrgUUID     string  `json:"orgUuid"`
	Name        string  `json:"name"`
	Slug        string  `json:"slug"`
	Description *string `json:"description"`
	Visibility  string  `json:"visibility"`
	Region      string  `json:"region"`
	Status      string  `json:"status"`
}

// TopologyServiceInfo captures a service node discovered from app topology.
type TopologyServiceInfo struct {
	ServiceName  string `json:"serviceName"`
	Role         string `json:"role"`
	Exposure     string `json:"exposure"`
	Ports        []int  `json:"ports"`
	EntryPort    *int   `json:"entryPort"`
	ImageLabel   string `json:"imageLabel"`
	HealthStatus string `json:"healthStatus"`
}

// AppTopologySummary holds decoded app + services info from GET /topology.
type AppTopologySummary struct {
	RuntimeKind string
	RuntimeStatus string
	Services    []TopologyServiceInfo
}

// CreateTunnelRequest mirrors POST /orgs/:orgUuid/apps/:appUuid/lane/tunnel.
type CreateTunnelRequest struct {
	Mode          string `json:"mode"`
	Service       string `json:"service"`
	RemotePort    *int   `json:"remotePort,omitempty"`
	WakeIfSleeping bool  `json:"wakeIfSleeping"`
	Cols          int    `json:"cols,omitempty"`
	Rows          int    `json:"rows,omitempty"`
}

// TunnelSessionResponse mirrors AppLaneTunnelSessionView.
type TunnelSessionResponse struct {
	EdgeWsURL          string `json:"edgeWsUrl"`
	Ticket             string `json:"ticket"`
	Mode               string `json:"mode"`
	Service            string `json:"service"`
	RemotePort         *int   `json:"remotePort"`
	ExpiresInSeconds   int    `json:"expiresInSeconds"`
	IdleTimeoutSeconds int    `json:"idleTimeoutSeconds"`
	MaxDurationSeconds int    `json:"maxDurationSeconds"`
	WokeVM             bool   `json:"wokeVm"`
	LaneUUID           string `json:"laneUuid"`
	Region             string `json:"region"`
}

// Client communicates with the CacheSail Control Plane HTTPS API.
type Client struct {
	baseURL    string
	httpClient *http.Client
	credsPath  string
	mu         sync.Mutex
	creds      *config.Credentials
}

// NewClient builds a Control Plane API client backed by optional credentials storage.
func NewClient(baseURL, credsPath string, creds *config.Credentials) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Timeout: 90 * time.Second,
		},
		credsPath: credsPath,
		creds:     creds,
	}
}

// Credentials returns the active in-memory credentials snapshot.
func (c *Client) Credentials() *config.Credentials {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.creds == nil {
		return nil
	}
	copyCreds := *c.creds
	return &copyCreds
}

// StartDeviceAuth calls POST /auth/cli/device-code.
func (c *Client) StartDeviceAuth(ctx context.Context, clientName string) (*DeviceCodeResponse, error) {
	body := map[string]string{}
	if strings.TrimSpace(clientName) != "" {
		body["clientName"] = strings.TrimSpace(clientName)
	}
	var out DeviceCodeResponse
	status, raw, err := c.doRawJSON(ctx, http.MethodPost, "/auth/cli/device-code", "", body)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, decodeAPIError(status, raw)
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode device-code response: %w", err)
	}
	return &out, nil
}

// PollDeviceToken calls POST /auth/cli/token and returns either pending or approved tokens.
func (c *Client) PollDeviceToken(ctx context.Context, deviceCode string) (*AuthTokensResponse, error) {
	status, raw, err := c.doRawJSON(ctx, http.MethodPost, "/auth/cli/token", "", map[string]string{
		"deviceCode": deviceCode,
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK && status != http.StatusAccepted {
		return nil, decodeAPIError(status, raw)
	}
	var out AuthTokensResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode cli token response: %w", err)
	}
	return &out, nil
}

// SaveTokens stores approved or refreshed auth tokens onto credentials.json.
func (c *Client) SaveTokens(tokens *AuthTokensResponse) (*config.Credentials, error) {
	if c.credsPath == "" {
		return nil, errors.New("credentials path is not configured")
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	refreshTok := tokens.RefreshToken
	if refreshTok == "" && c.creds != nil {
		refreshTok = c.creds.RefreshToken
	}

	updated := &config.Credentials{
		APIBaseURL:   c.baseURL,
		AccessToken:  tokens.AccessToken,
		RefreshToken: refreshTok,
		ExpiresAt:    time.Now().UTC().Add(time.Duration(tokens.ExpiresInSeconds) * time.Second),
		UserEmail:    tokens.Account.User.Email,
		UserUUID:     tokens.Account.User.UUID,
		ActiveOrg: config.OrgRef{
			UUID: tokens.Account.ActiveOrg.UUID,
			Slug: tokens.Account.ActiveOrg.Slug,
			Name: tokens.Account.ActiveOrg.Name,
			Role: tokens.Account.ActiveMembership.Role,
		},
	}
	if err := config.SaveCredentials(c.credsPath, updated); err != nil {
		return nil, err
	}
	c.creds = updated
	copyCreds := *updated
	return &copyCreds, nil
}

// GetMe loads GET /auth/me using the authenticated session.
func (c *Client) GetMe(ctx context.Context) (*AccountView, error) {
	var wrapper struct {
		Account AccountView `json:"account"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, "/auth/me", nil, &wrapper); err != nil {
		return nil, err
	}
	return &wrapper.Account, nil
}

// SwitchOrg calls POST /auth/switch-org and saves the new scoped access token.
func (c *Client) SwitchOrg(ctx context.Context, orgUUID string) (*config.Credentials, error) {
	var out AuthTokensResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, "/auth/switch-org", map[string]string{
		"orgUuid": orgUUID,
	}, &out); err != nil {
		return nil, err
	}
	return c.SaveTokens(&out)
}

// Logout revokes the active CLI session on Control Plane best-effort and removes local credentials.
func (c *Client) Logout(ctx context.Context) error {
	c.mu.Lock()
	hasCreds := c.creds != nil
	c.mu.Unlock()
	if hasCreds {
		_ = c.doAuthenticatedJSON(ctx, http.MethodPost, "/auth/logout", map[string]any{}, nil)
	}
	if c.credsPath != "" {
		return config.DeleteCredentials(c.credsPath)
	}
	return nil
}

// ListApps returns apps belonging to orgUUID.
func (c *Client) ListApps(ctx context.Context, orgUUID string) ([]AppView, error) {
	var wrapper struct {
		Apps []AppView `json:"apps"`
	}
	path := fmt.Sprintf("/orgs/%s/apps", url.PathEscape(orgUUID))
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &wrapper); err != nil {
		return nil, err
	}
	return wrapper.Apps, nil
}

// ResolveApp matches an app argument against slug, uuid, or case-insensitive name.
func (c *Client) ResolveApp(ctx context.Context, orgUUID, selector string) (*AppView, error) {
	clean := strings.TrimSpace(selector)
	if clean == "" {
		return nil, errors.New("application name, slug, or UUID is required")
	}
	apps, err := c.ListApps(ctx, orgUUID)
	if err != nil {
		return nil, err
	}
	for i := range apps {
		if strings.EqualFold(apps[i].Slug, clean) || strings.EqualFold(apps[i].UUID, clean) {
			return &apps[i], nil
		}
	}
	for i := range apps {
		if strings.EqualFold(apps[i].Name, clean) {
			return &apps[i], nil
		}
	}
	return nil, fmt.Errorf("application %q not found in active organisation", selector)
}

// GetAppTopology loads service inventory & ports from GET /orgs/:orgUuid/apps/:appUuid/topology.
func (c *Client) GetAppTopology(ctx context.Context, orgUUID, appUUID string) (*AppTopologySummary, error) {
	var raw struct {
		App struct {
			RuntimeKind string `json:"runtimeKind"`
		} `json:"app"`
		Nodes []struct {
			Kind     string          `json:"kind"`
			Status   string          `json:"status"`
			Metadata json.RawMessage `json:"metadata"`
		} `json:"nodes"`
	}
	path := fmt.Sprintf("/orgs/%s/apps/%s/topology", url.PathEscape(orgUUID), url.PathEscape(appUUID))
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &raw); err != nil {
		return nil, err
	}
	summary := &AppTopologySummary{
		RuntimeKind: raw.App.RuntimeKind,
		Services:    make([]TopologyServiceInfo, 0),
	}
	for _, n := range raw.Nodes {
		switch n.Kind {
		case "runtime_group":
			summary.RuntimeStatus = n.Status
		case "service":
			var svc TopologyServiceInfo
			if err := json.Unmarshal(n.Metadata, &svc); err == nil && svc.ServiceName != "" {
				summary.Services = append(summary.Services, svc)
			}
		}
	}
	return summary, nil
}

// ResolveServiceRemotePort inspects app topology first, falling back to well-known backing-service ports.
func ResolveServiceRemotePort(topo *AppTopologySummary, service string, explicitRemotePort int) (int, error) {
	if explicitRemotePort > 0 {
		return explicitRemotePort, nil
	}
	if topo != nil {
		for _, svc := range topo.Services {
			if strings.EqualFold(svc.ServiceName, service) {
				if svc.EntryPort != nil && *svc.EntryPort > 0 {
					return *svc.EntryPort, nil
				}
				if len(svc.Ports) > 0 && svc.Ports[0] > 0 {
					return svc.Ports[0], nil
				}
			}
		}
	}
	lower := strings.ToLower(strings.TrimSpace(service))
	switch {
	case strings.Contains(lower, "postgres") || lower == "pg" || lower == "db" || lower == "database":
		return 5432, nil
	case strings.Contains(lower, "mysql") || strings.Contains(lower, "mariadb"):
		return 3306, nil
	case strings.Contains(lower, "redis") || strings.Contains(lower, "valkey"):
		return 6379, nil
	case strings.Contains(lower, "rabbit") || lower == "rmq" || lower == "amqp":
		return 5672, nil
	case strings.Contains(lower, "mongo"):
		return 27017, nil
	}
	return 0, fmt.Errorf("could not auto-detect container port for service %q; pass --remote-port <port>", service)
}

// CreateLaneTunnel requests a single-use Edge WSS ticket from POST /orgs/:orgUuid/apps/:appUuid/lane/tunnel.
func (c *Client) CreateLaneTunnel(
	ctx context.Context,
	orgUUID string,
	appUUID string,
	req CreateTunnelRequest,
) (*TunnelSessionResponse, error) {
	var out TunnelSessionResponse
	path := fmt.Sprintf("/orgs/%s/apps/%s/lane/tunnel", url.PathEscape(orgUUID), url.PathEscape(appUUID))
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doAuthenticatedJSON(
	ctx context.Context,
	method string,
	path string,
	reqBody any,
	out any,
) error {
	accessToken, err := c.ensureFreshAccessToken(ctx, false)
	if err != nil {
		return err
	}

	status, raw, err := c.doRawJSON(ctx, method, path, accessToken, reqBody)
	if err != nil {
		return err
	}
	if status == http.StatusUnauthorized {
		accessToken, err = c.ensureFreshAccessToken(ctx, true)
		if err != nil {
			return err
		}
		status, raw, err = c.doRawJSON(ctx, method, path, accessToken, reqBody)
		if err != nil {
			return err
		}
	}

	if status < 200 || status >= 300 {
		return decodeAPIError(status, raw)
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode response %s: %w", path, err)
		}
	}
	return nil
}

func (c *Client) ensureFreshAccessToken(ctx context.Context, forceRefresh bool) (string, error) {
	c.mu.Lock()
	creds := c.creds
	if creds == nil {
		c.mu.Unlock()
		return "", errors.New("not logged in; run `cachesail login` first")
	}
	needsRefresh := forceRefresh || creds.AccessToken == "" || time.Until(creds.ExpiresAt) <= 60*time.Second
	refreshToken := creds.RefreshToken
	accessToken := creds.AccessToken
	c.mu.Unlock()

	if !needsRefresh {
		return accessToken, nil
	}

	status, raw, err := c.doRawJSON(ctx, http.MethodPost, "/auth/refresh", "", map[string]string{
		"refreshToken": refreshToken,
	})
	if err != nil {
		return "", fmt.Errorf("refresh CLI session: %w", err)
	}
	if status < 200 || status >= 300 {
		apiErr := decodeAPIError(status, raw)
		return "", fmt.Errorf("CLI session expired (%s); run `cachesail login` again", apiErr.Error())
	}

	var refreshed AuthTokensResponse
	if err := json.Unmarshal(raw, &refreshed); err != nil {
		return "", fmt.Errorf("decode refreshed session: %w", err)
	}
	saved, err := c.SaveTokens(&refreshed)
	if err != nil {
		return "", err
	}
	return saved.AccessToken, nil
}

func (c *Client) doRawJSON(
	ctx context.Context,
	method string,
	path string,
	bearerToken string,
	reqBody any,
) (int, []byte, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, fmt.Errorf("encode request body: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("build HTTP request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("request %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read response %s: %w", path, err)
	}
	return resp.StatusCode, raw, nil
}

func decodeAPIError(status int, raw []byte) *APIError {
	var env apiErrorEnvelope
	if err := json.Unmarshal(raw, &env); err == nil && env.Error.Message != "" {
		return &APIError{
			StatusCode: status,
			Code:       env.Error.Code,
			Message:    env.Error.Message,
		}
	}
	text := strings.TrimSpace(string(raw))
	if text == "" {
		text = http.StatusText(status)
	}
	return &APIError{
		StatusCode: status,
		Message:    text,
	}
}

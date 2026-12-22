package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// OrgSecretGroupSummary mirrors OrgSecretGroupSummary.
type OrgSecretGroupSummary struct {
	GroupName   string `json:"groupName"`
	SecretCount int    `json:"secretCount"`
	UpdatedAt   string `json:"updatedAt"`
}

// OrgSecretPublicView mirrors OrgSecretPublicView (write-only metadata).
type OrgSecretPublicView struct {
	UUID      string `json:"uuid"`
	GroupName string `json:"groupName"`
	KeyName   string `json:"keyName"`
	Version   int    `json:"version"`
	UpdatedAt string `json:"updatedAt"`
}

// ListOrgSecretsResponse mirrors GET /orgs/:orgUuid/secrets.
type ListOrgSecretsResponse struct {
	OrgSlug string                  `json:"orgSlug"`
	Groups  []OrgSecretGroupSummary `json:"groups"`
	Secrets []OrgSecretPublicView   `json:"secrets"`
}

// BulkImportOrgSecretsRequest mirrors POST /orgs/:orgUuid/secrets/bulk.
type BulkImportOrgSecretsRequest struct {
	YAML       string                       `json:"yaml,omitempty"`
	Org        string                       `json:"org,omitempty"`
	Groups     map[string]map[string]string `json:"groups,omitempty"`
	GroupName  string                       `json:"groupName,omitempty"`
	DotenvText string                       `json:"dotenvText,omitempty"`
}

// BulkImportOrgSecretsResponse mirrors POST /orgs/:orgUuid/secrets/bulk response.
type BulkImportOrgSecretsResponse struct {
	ImportedCount int                   `json:"importedCount"`
	Groups        []string              `json:"groups"`
	Keys          []OrgSecretPublicView `json:"keys"`
}

// ExportOrgSecretsResponse mirrors POST /orgs/:orgUuid/secrets/export response.
type ExportOrgSecretsResponse struct {
	OrgSlug     string `json:"orgSlug"`
	YAML        string `json:"yaml"`
	GroupCount  int    `json:"groupCount"`
	SecretCount int    `json:"secretCount"`
}

// ListOrgSecrets calls GET /orgs/:orgUuid/secrets.
func (c *Client) ListOrgSecrets(ctx context.Context, orgUUID, groupName string) (*ListOrgSecretsResponse, error) {
	path := fmt.Sprintf("/orgs/%s/secrets", url.PathEscape(orgUUID))
	if groupName != "" {
		path += "?groupName=" + url.QueryEscape(groupName)
	}
	var out ListOrgSecretsResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// BulkImportOrgSecrets calls POST /orgs/:orgUuid/secrets/bulk.
func (c *Client) BulkImportOrgSecrets(
	ctx context.Context,
	orgUUID string,
	req BulkImportOrgSecretsRequest,
) (*BulkImportOrgSecretsResponse, error) {
	path := fmt.Sprintf("/orgs/%s/secrets/bulk", url.PathEscape(orgUUID))
	var out BulkImportOrgSecretsResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ExportOrgSecrets calls POST /orgs/:orgUuid/secrets/export (owner/admin only).
func (c *Client) ExportOrgSecrets(
	ctx context.Context,
	orgUUID string,
	groups []string,
) (*ExportOrgSecretsResponse, error) {
	path := fmt.Sprintf("/orgs/%s/secrets/export", url.PathEscape(orgUUID))
	body := map[string]any{}
	if len(groups) > 0 {
		body["groups"] = groups
	}
	var out ExportOrgSecretsResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

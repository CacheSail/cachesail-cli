package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// PrivateAccessPolicyView mirrors PrivateAccessPolicyPublicView.
type PrivateAccessPolicyView struct {
	UUID        string `json:"uuid"`
	Name        string `json:"name"`
	Description string `json:"description"`
	IsEnabled   bool   `json:"isEnabled"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
}

// PrivateAccessLinkView mirrors PrivateAccessLinkPublicView.
type PrivateAccessLinkView struct {
	UUID                  string  `json:"uuid"`
	PolicyUUID            string  `json:"policyUuid"`
	PolicyName            string  `json:"policyName"`
	PolicyEnabled         bool    `json:"policyEnabled"`
	SourceKind            string  `json:"sourceKind"`
	SourceUUID            string  `json:"sourceUuid"`
	SourceName            string  `json:"sourceName"`
	SourceRegion          string  `json:"sourceRegion"`
	TargetKind            string  `json:"targetKind"`
	TargetUUID            string  `json:"targetUuid"`
	TargetName            string  `json:"targetName"`
	TargetRegion          string  `json:"targetRegion"`
	TargetPrivateIP       *string `json:"targetPrivateIp"`
	TargetPrivateHostname *string `json:"targetPrivateHostname"`
	Protocol              string  `json:"protocol"`
	Port                  int     `json:"port"`
	IsCrossRegion         bool    `json:"isCrossRegion"`
	RegionTransferNotice  *string `json:"regionTransferNotice"`
	AutoWakeTarget        bool    `json:"autoWakeTarget"`
	SyncStatus            string  `json:"syncStatus"`
	SyncError             *string `json:"syncError"`
	LastSyncedAt          *string `json:"lastSyncedAt"`
}

// PrivateAccessPolicyWithLinksView mirrors PrivateAccessPolicyWithLinksView.
type PrivateAccessPolicyWithLinksView struct {
	Policy PrivateAccessPolicyView `json:"policy"`
	Links  []PrivateAccessLinkView `json:"links"`
}

// ManagedDatabaseSummaryView mirrors the subset of ManagedDatabasePublicView needed for link resolution.
type ManagedDatabaseSummaryView struct {
	UUID        string `json:"uuid"`
	Slug        string `json:"slug"`
	DisplayName string `json:"displayName"`
	Region      string `json:"region"`
	Port        int    `json:"port"`
}

// ListPrivateNetworkPolicies calls GET /orgs/:orgUuid/private-network/policies.
func (c *Client) ListPrivateNetworkPolicies(ctx context.Context, orgUUID string) ([]PrivateAccessPolicyWithLinksView, error) {
	path := fmt.Sprintf("/orgs/%s/private-network/policies", url.PathEscape(orgUUID))
	var out struct {
		Items []PrivateAccessPolicyWithLinksView `json:"items"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

// CreatePrivateNetworkPolicy calls POST /orgs/:orgUuid/private-network/policies.
func (c *Client) CreatePrivateNetworkPolicy(
	ctx context.Context,
	orgUUID string,
	name string,
	description *string,
	isEnabled bool,
) (*PrivateAccessPolicyWithLinksView, error) {
	path := fmt.Sprintf("/orgs/%s/private-network/policies", url.PathEscape(orgUUID))
	body := map[string]any{
		"name":      name,
		"isEnabled": isEnabled,
	}
	if description != nil {
		body["description"] = *description
	}
	var out PrivateAccessPolicyWithLinksView
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdatePrivateNetworkPolicy calls PATCH /orgs/:orgUuid/private-network/policies/:policyUuid.
func (c *Client) UpdatePrivateNetworkPolicy(
	ctx context.Context,
	orgUUID string,
	policyUUID string,
	description *string,
	isEnabled *bool,
) (*PrivateAccessPolicyWithLinksView, error) {
	path := fmt.Sprintf("/orgs/%s/private-network/policies/%s", url.PathEscape(orgUUID), url.PathEscape(policyUUID))
	body := map[string]any{}
	if description != nil {
		body["description"] = *description
	}
	if isEnabled != nil {
		body["isEnabled"] = *isEnabled
	}
	var out PrivateAccessPolicyWithLinksView
	if err := c.doAuthenticatedJSON(ctx, http.MethodPatch, path, body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeletePrivateNetworkPolicy calls DELETE /orgs/:orgUuid/private-network/policies/:policyUuid.
func (c *Client) DeletePrivateNetworkPolicy(ctx context.Context, orgUUID, policyUUID string) error {
	path := fmt.Sprintf("/orgs/%s/private-network/policies/%s", url.PathEscape(orgUUID), url.PathEscape(policyUUID))
	var out map[string]any
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, path, nil, &out)
}

// CreatePrivateNetworkLinkInput mirrors POST /orgs/:orgUuid/private-network/policies/:policyUuid/links.
type CreatePrivateNetworkLinkInput struct {
	SourceKind     string `json:"sourceKind,omitempty"`
	SourceUUID     string `json:"sourceUuid"`
	TargetKind     string `json:"targetKind"`
	TargetUUID     string `json:"targetUuid"`
	Port           *int   `json:"port,omitempty"`
	AutoWakeTarget *bool  `json:"autoWakeTarget,omitempty"`
}

// CreatePrivateNetworkLink calls POST /orgs/:orgUuid/private-network/policies/:policyUuid/links.
func (c *Client) CreatePrivateNetworkLink(
	ctx context.Context,
	orgUUID string,
	policyUUID string,
	input CreatePrivateNetworkLinkInput,
) (*PrivateAccessLinkView, error) {
	path := fmt.Sprintf("/orgs/%s/private-network/policies/%s/links", url.PathEscape(orgUUID), url.PathEscape(policyUUID))
	var out struct {
		Link PrivateAccessLinkView `json:"link"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, input, &out); err != nil {
		return nil, err
	}
	return &out.Link, nil
}

// UpdatePrivateNetworkLink calls PATCH /orgs/:orgUuid/private-network/links/:linkUuid.
func (c *Client) UpdatePrivateNetworkLink(
	ctx context.Context,
	orgUUID string,
	linkUUID string,
	autoWakeTarget bool,
) (*PrivateAccessLinkView, error) {
	path := fmt.Sprintf("/orgs/%s/private-network/links/%s", url.PathEscape(orgUUID), url.PathEscape(linkUUID))
	var out struct {
		Link PrivateAccessLinkView `json:"link"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodPatch, path, map[string]any{"autoWakeTarget": autoWakeTarget}, &out); err != nil {
		return nil, err
	}
	return &out.Link, nil
}

// DeletePrivateNetworkLink calls DELETE /orgs/:orgUuid/private-network/links/:linkUuid.
func (c *Client) DeletePrivateNetworkLink(ctx context.Context, orgUUID, linkUUID string) error {
	path := fmt.Sprintf("/orgs/%s/private-network/links/%s", url.PathEscape(orgUUID), url.PathEscape(linkUUID))
	var out map[string]any
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, path, nil, &out)
}

// ResyncPrivateNetworkLink calls POST /orgs/:orgUuid/private-network/links/:linkUuid/resync.
func (c *Client) ResyncPrivateNetworkLink(ctx context.Context, orgUUID, linkUUID string) (*PrivateAccessLinkView, error) {
	path := fmt.Sprintf("/orgs/%s/private-network/links/%s/resync", url.PathEscape(orgUUID), url.PathEscape(linkUUID))
	var out struct {
		Link PrivateAccessLinkView `json:"link"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out.Link, nil
}

// ListManagedDatabases calls GET /orgs/:orgUuid/databases.
func (c *Client) ListManagedDatabases(ctx context.Context, orgUUID string) ([]ManagedDatabaseSummaryView, error) {
	path := fmt.Sprintf("/orgs/%s/databases", url.PathEscape(orgUUID))
	var out struct {
		Items []ManagedDatabaseSummaryView `json:"items"`
	}
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

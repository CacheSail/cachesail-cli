package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// OrgDomainPublicView mirrors AppDomainPublicView.
type OrgDomainPublicView struct {
	UUID            string  `json:"uuid"`
	OrgUUID         string  `json:"orgUuid"`
	AppUUID         *string `json:"appUuid"`
	PodUUID         *string `json:"podUuid"`
	SiteUUID        *string `json:"siteUuid"`
	TargetType      *string `json:"targetType"`
	TargetUUID      *string `json:"targetUuid"`
	TargetName      *string `json:"targetName"`
	TargetSlug      *string `json:"targetSlug"`
	Hostname        string  `json:"hostname"`
	Kind            string  `json:"kind"`
	Status          string  `json:"status"`
	RoutingProvider string  `json:"routingProvider"`
	SSLStatus       string  `json:"sslStatus"`
	IsPrimary       bool    `json:"isPrimary"`
	URL             string  `json:"url"`
}

// OrgDomainsSummaryView mirrors OrgDomainsSummaryView.
type OrgDomainsSummaryView struct {
	TotalCount          int `json:"totalCount"`
	ActiveCount         int `json:"activeCount"`
	CloudflareSaaSCount int `json:"cloudflareSaasCount"`
	DirectEdgeCount     int `json:"directEdgeCount"`
	MaxDomainsPerOrg    int `json:"maxDomainsPerOrg"`
}

// ListOrgDomainsResponse mirrors GET /orgs/:orgUuid/domains.
type ListOrgDomainsResponse struct {
	SaaSFallbackHost string                `json:"saasFallbackHost"`
	SaaSEnabled      bool                  `json:"saasEnabled"`
	Summary          OrgDomainsSummaryView `json:"summary"`
	Domains          []OrgDomainPublicView `json:"domains"`
}

// UpdateOrgDomainResponse mirrors PATCH /orgs/:orgUuid/domains/:domainUuid response.
type UpdateOrgDomainResponse struct {
	Domain OrgDomainPublicView `json:"domain"`
}

// ListOrgDomains calls GET /orgs/:orgUuid/domains.
func (c *Client) ListOrgDomains(ctx context.Context, orgUUID string) (*ListOrgDomainsResponse, error) {
	path := fmt.Sprintf("/orgs/%s/domains", url.PathEscape(orgUUID))
	var out ListOrgDomainsResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateOrgDomain calls PATCH /orgs/:orgUuid/domains/:domainUuid.
func (c *Client) UpdateOrgDomain(
	ctx context.Context,
	orgUUID string,
	domainUUID string,
	req map[string]any,
) (*OrgDomainPublicView, error) {
	path := fmt.Sprintf("/orgs/%s/domains/%s", url.PathEscape(orgUUID), url.PathEscape(domainUUID))
	var out UpdateOrgDomainResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodPatch, path, req, &out); err != nil {
		return nil, err
	}
	return &out.Domain, nil
}

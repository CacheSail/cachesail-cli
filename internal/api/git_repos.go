package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// OrgGitRepositoryPublicView mirrors OrgGitRepositoryPublicView.
type OrgGitRepositoryPublicView struct {
	UUID               string  `json:"uuid"`
	OrgUUID            string  `json:"orgUuid"`
	Name               string  `json:"name"`
	RepoURL            string  `json:"repoUrl"`
	DefaultBranch      string  `json:"defaultBranch"`
	AuthMode           string  `json:"authMode"`
	DeployKeyPublic    *string `json:"deployKeyPublic"`
	DeployKeyFingerprt *string `json:"deployKeyFingerprint"`
	LastVerifiedAt     *string `json:"lastVerifiedAt"`
	AutoDeployEnabled  bool    `json:"autoDeployEnabled"`
	AttachedPodCount   int     `json:"attachedPodCount"`
	AttachedSiteCount  int     `json:"attachedSiteCount"`
}

// CreateOrgGitRepositoryRequest mirrors POST /orgs/:orgUuid/git-repositories.
type CreateOrgGitRepositoryRequest struct {
	Name          string `json:"name"`
	RepoURL       string `json:"repoUrl"`
	DefaultBranch string `json:"defaultBranch,omitempty"`
	AuthMode      string `json:"authMode"`
	GitToken      string `json:"gitToken,omitempty"`
}

// VerifyOrgGitRepositoryResult mirrors POST /orgs/:orgUuid/git-repositories/:repoUuid/verify.
type VerifyOrgGitRepositoryResult struct {
	Reachable       bool    `json:"reachable"`
	ResolvedHeadSha *string `json:"resolvedHeadSha"`
	VerifiedAt      *string `json:"verifiedAt"`
	ErrorMessage    *string `json:"errorMessage"`
}

type listOrgGitRepositoriesResponse struct {
	Repositories []OrgGitRepositoryPublicView `json:"repositories"`
}

type singleOrgGitRepositoryResponse struct {
	Repository OrgGitRepositoryPublicView `json:"repository"`
}

// ListOrgGitRepositories calls GET /orgs/:orgUuid/git-repositories.
func (c *Client) ListOrgGitRepositories(ctx context.Context, orgUUID string) ([]OrgGitRepositoryPublicView, error) {
	path := fmt.Sprintf("/orgs/%s/git-repositories", url.PathEscape(orgUUID))
	var out listOrgGitRepositoriesResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return out.Repositories, nil
}

// CreateOrgGitRepository calls POST /orgs/:orgUuid/git-repositories.
func (c *Client) CreateOrgGitRepository(
	ctx context.Context,
	orgUUID string,
	req CreateOrgGitRepositoryRequest,
) (*OrgGitRepositoryPublicView, error) {
	path := fmt.Sprintf("/orgs/%s/git-repositories", url.PathEscape(orgUUID))
	var out singleOrgGitRepositoryResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out.Repository, nil
}

// VerifyOrgGitRepository calls POST /orgs/:orgUuid/git-repositories/:repoUuid/verify.
func (c *Client) VerifyOrgGitRepository(
	ctx context.Context,
	orgUUID string,
	repoUUID string,
) (*VerifyOrgGitRepositoryResult, error) {
	path := fmt.Sprintf("/orgs/%s/git-repositories/%s/verify", url.PathEscape(orgUUID), url.PathEscape(repoUUID))
	var out VerifyOrgGitRepositoryResult
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RotateOrgGitRepositoryKey calls POST /orgs/:orgUuid/git-repositories/:repoUuid/rotate-key.
func (c *Client) RotateOrgGitRepositoryKey(
	ctx context.Context,
	orgUUID string,
	repoUUID string,
) (*OrgGitRepositoryPublicView, error) {
	path := fmt.Sprintf("/orgs/%s/git-repositories/%s/rotate-key", url.PathEscape(orgUUID), url.PathEscape(repoUUID))
	var out singleOrgGitRepositoryResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, map[string]any{}, &out); err != nil {
		return nil, err
	}
	return &out.Repository, nil
}

// DeleteOrgGitRepository calls DELETE /orgs/:orgUuid/git-repositories/:repoUuid.
func (c *Client) DeleteOrgGitRepository(ctx context.Context, orgUUID, repoUUID string) error {
	path := fmt.Sprintf("/orgs/%s/git-repositories/%s", url.PathEscape(orgUUID), url.PathEscape(repoUUID))
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, path, nil, nil)
}

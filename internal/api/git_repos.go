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

type listOrgGitRepositoriesResponse struct {
	Repositories []OrgGitRepositoryPublicView `json:"repositories"`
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

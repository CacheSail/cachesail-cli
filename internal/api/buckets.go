package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// StorageBucketLifecycleRule mirrors StorageBucketLifecycleRule.
type StorageBucketLifecycleRule struct {
	Prefix          string `json:"prefix"`
	ExpireAfterDays int    `json:"expireAfterDays"`
}

// StorageBucketView mirrors StorageBucketPublicView.
type StorageBucketView struct {
	UUID                      string                       `json:"uuid"`
	OrgID                     int64                        `json:"orgId"`
	DisplayName               string                       `json:"displayName"`
	BucketName                string                       `json:"bucketName"`
	Description               *string                      `json:"description"`
	Provider                  string                       `json:"provider"`
	Region                    string                       `json:"region"`
	PublicAccess              string                       `json:"publicAccess"`
	PublicPrefixes            []string                     `json:"publicPrefixes"`
	LifecycleRules            []StorageBucketLifecycleRule `json:"lifecycleRules"`
	CorsOrigins               []string                     `json:"corsOrigins"`
	CacheControlMaxAgeSeconds int                          `json:"cacheControlMaxAgeSeconds"`
	Status                    string                       `json:"status"`
	ManifestKey               *string                      `json:"manifestKey"`
}

// StorageBucketKeyView mirrors StorageBucketKeyPublicView.
type StorageBucketKeyView struct {
	UUID        string `json:"uuid"`
	Label       string `json:"label"`
	AccessKeyID string `json:"accessKeyId"`
	Permission  string `json:"permission"`
	Status      string `json:"status"`
}

// DefaultBucketKeyResult mirrors CreateStorageBucketResult.defaultKey.
type DefaultBucketKeyResult struct {
	Key             StorageBucketKeyView `json:"key"`
	SecretAccessKey string               `json:"secretAccessKey"`
	EnvSnippet      string               `json:"envSnippet"`
}

// CreateStorageBucketRequest mirrors POST /orgs/:orgUuid/buckets body.
type CreateStorageBucketRequest struct {
	DisplayName               string                       `json:"displayName"`
	Region                    string                       `json:"region"`
	PublicAccess              string                       `json:"publicAccess,omitempty"`
	PublicPrefixes            []string                     `json:"publicPrefixes,omitempty"`
	LifecycleRules            []StorageBucketLifecycleRule `json:"lifecycleRules,omitempty"`
	CorsOrigins               []string                     `json:"corsOrigins,omitempty"`
	CacheControlMaxAgeSeconds *int                         `json:"cacheControlMaxAgeSeconds,omitempty"`
	ManifestKey               string                       `json:"manifestKey,omitempty"`
	GitRepositoryUUID         string                       `json:"gitRepositoryUuid,omitempty"`
	AutoCreateDefaultKey      bool                         `json:"autoCreateDefaultKey,omitempty"`
}

// CreateStorageBucketResponse mirrors POST /orgs/:orgUuid/buckets response.
type CreateStorageBucketResponse struct {
	Bucket     StorageBucketView       `json:"bucket"`
	DefaultKey *DefaultBucketKeyResult `json:"defaultKey,omitempty"`
}

// UpdateStorageBucketRequest mirrors PATCH /orgs/:orgUuid/buckets/:bucketUuid body.
type UpdateStorageBucketRequest struct {
	PublicAccess              *string                       `json:"publicAccess,omitempty"`
	PublicPrefixes            *[]string                     `json:"publicPrefixes,omitempty"`
	LifecycleRules            *[]StorageBucketLifecycleRule `json:"lifecycleRules,omitempty"`
	CorsOrigins               *[]string                     `json:"corsOrigins,omitempty"`
	CacheControlMaxAgeSeconds *int                          `json:"cacheControlMaxAgeSeconds,omitempty"`
	ManifestKey               *string                       `json:"manifestKey,omitempty"`
	GitRepositoryUUID         *string                       `json:"gitRepositoryUuid,omitempty"`
}

// UpdateStorageBucketResponse mirrors PATCH /orgs/:orgUuid/buckets/:bucketUuid response.
type UpdateStorageBucketResponse struct {
	Bucket StorageBucketView `json:"bucket"`
}

// CreateBucket creates a storage bucket in the active workspace.
func (c *Client) CreateBucket(ctx context.Context, orgUUID string, req CreateStorageBucketRequest) (*CreateStorageBucketResponse, error) {
	path := fmt.Sprintf("/orgs/%s/buckets", url.PathEscape(orgUUID))
	var out CreateStorageBucketResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// UpdateBucket updates an existing storage bucket in the active workspace.
func (c *Client) UpdateBucket(ctx context.Context, orgUUID, bucketUUID string, req UpdateStorageBucketRequest) (*UpdateStorageBucketResponse, error) {
	path := fmt.Sprintf("/orgs/%s/buckets/%s", url.PathEscape(orgUUID), url.PathEscape(bucketUUID))
	var out UpdateStorageBucketResponse
	if err := c.doAuthenticatedJSON(ctx, http.MethodPatch, path, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteBucket soft-deletes a storage bucket and revokes its active keys.
func (c *Client) DeleteBucket(ctx context.Context, orgUUID, bucketUUID, confirmBucketName string) error {
	path := fmt.Sprintf("/orgs/%s/buckets/%s", url.PathEscape(orgUUID), url.PathEscape(bucketUUID))
	body := map[string]string{
		"confirmBucketName": confirmBucketName,
	}
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, path, body, nil)
}

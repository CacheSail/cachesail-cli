package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

// PodVolumeMount mirrors PodVolumeMount.
type PodVolumeMount struct {
	Service   string `json:"service"`
	MountPath string `json:"mountPath"`
	VolumeKey string `json:"volumeKey"`
}

// PodVolume mirrors PodVolumePublicView.
type PodVolume struct {
	UUID                string           `json:"uuid"`
	OrgUUID             string           `json:"orgUuid"`
	PodUUID             *string          `json:"podUuid"`
	PodName             *string          `json:"podName"`
	PodMode             *string          `json:"podMode"`
	PodStatus           *string          `json:"podStatus"`
	Name                string           `json:"name"`
	DiskName            string           `json:"diskName"`
	Region              string           `json:"region"`
	Zone                string           `json:"zone"`
	DiskType            string           `json:"diskType"`
	SizeGB              int              `json:"sizeGb"`
	Status              string           `json:"status"`
	Mounts              []PodVolumeMount `json:"mounts"`
	LastUsedBytes       *int64           `json:"lastUsedBytes"`
	LastMeasuredAt      *string          `json:"lastMeasuredAt"`
	EstimatedMonthlyUSD *float64         `json:"estimatedMonthlyUsd"`
	CanDelete           bool             `json:"canDelete"`
	DeleteBlockedReason *string          `json:"deleteBlockedReason"`
	CreatedAt           string           `json:"createdAt"`
	UpdatedAt           string           `json:"updatedAt"`
}

// PodVolumeListResponse mirrors GET /orgs/:orgUuid/volumes.
type PodVolumeListResponse struct {
	Volumes             []PodVolume `json:"volumes"`
	TotalCount          int         `json:"totalCount"`
	TotalSizeGB         int         `json:"totalSizeGb"`
	OrphanedCount       int         `json:"orphanedCount"`
	OrphanedSizeGB      int         `json:"orphanedSizeGb"`
	EstimatedMonthlyUSD float64     `json:"estimatedMonthlyUsd"`
}

// ListPodVolumes returns all Pod volumes in an organisation.
func (c *Client) ListPodVolumes(ctx context.Context, orgUUID string) (*PodVolumeListResponse, error) {
	var out PodVolumeListResponse
	path := fmt.Sprintf("/orgs/%s/volumes", url.PathEscape(orgUUID))
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeletePodVolume deletes an orphaned or detached Pod volume.
func (c *Client) DeletePodVolume(ctx context.Context, orgUUID, volumeUUID string) error {
	path := fmt.Sprintf("/orgs/%s/volumes/%s", url.PathEscape(orgUUID), url.PathEscape(volumeUUID))
	return c.doAuthenticatedJSON(ctx, http.MethodDelete, path, nil, nil)
}

// PodVolumeMountMapping mirrors PodVolumeMountMapping.
type PodVolumeMountMapping struct {
	SourceService   string `json:"sourceService"`
	SourceMountPath string `json:"sourceMountPath"`
	TargetService   string `json:"targetService"`
	TargetMountPath string `json:"targetMountPath"`
}

// VolumeMigrationPreflightRequest mirrors POST /orgs/:orgUuid/volume-migrations/preflight.
type VolumeMigrationPreflightRequest struct {
	SourcePodUUID   string                  `json:"sourcePodUuid"`
	TargetPodUUID   string                  `json:"targetPodUuid"`
	MountMappings   []PodVolumeMountMapping `json:"mountMappings"`
	OverwriteTarget bool                    `json:"overwriteTarget"`
}

// VolumeMigrationPreflightCheck mirrors PodVolumeMigrationPreflightCheck.
type VolumeMigrationPreflightCheck struct {
	Code    string `json:"code"`
	Label   string `json:"label"`
	Passed  bool   `json:"passed"`
	Message string `json:"message"`
}

// VolumeMigrationPreflightResult mirrors PodVolumeMigrationPreflightResult.
type VolumeMigrationPreflightResult struct {
	CanStart                          bool                            `json:"canStart"`
	BlockingReasons                   []string                        `json:"blockingReasons"`
	Warnings                          []string                        `json:"warnings"`
	Checks                            []VolumeMigrationPreflightCheck `json:"checks"`
	SourcePodUUID                     string                          `json:"sourcePodUuid"`
	SourcePodName                     string                          `json:"sourcePodName"`
	SourceRegion                      string                          `json:"sourceRegion"`
	TargetPodUUID                     string                          `json:"targetPodUuid"`
	TargetPodName                     string                          `json:"targetPodName"`
	TargetRegion                      string                          `json:"targetRegion"`
	IsCrossRegion                     bool                            `json:"isCrossRegion"`
	EstimatedCrossRegionRateUSDPerGiB *float64                        `json:"estimatedCrossRegionRateUsdPerGib"`
	EstimatedMaxTransferUSD           *float64                        `json:"estimatedMaxTransferUsd"`
	SourceServicesToPause             []string                        `json:"sourceServicesToPause"`
	SourceServicesUnaffected          []string                        `json:"sourceServicesUnaffected"`
	TargetServicesToPause             []string                        `json:"targetServicesToPause"`
	TargetServicesUnaffected          []string                        `json:"targetServicesUnaffected"`
}

// StartVolumeMigrationRequest mirrors POST /orgs/:orgUuid/volume-migrations.
type StartVolumeMigrationRequest struct {
	SourcePodUUID   string                  `json:"sourcePodUuid"`
	TargetPodUUID   string                  `json:"targetPodUuid"`
	MountMappings   []PodVolumeMountMapping `json:"mountMappings"`
	SourcePostAction string                 `json:"sourcePostAction,omitempty"`
	OverwriteTarget bool                    `json:"overwriteTarget"`
}

// PodVolumeMigration mirrors PodVolumeMigrationPublicView.
type PodVolumeMigration struct {
	UUID                 string                  `json:"uuid"`
	OrgUUID              string                  `json:"orgUuid"`
	SourcePodName        *string                 `json:"sourcePodName"`
	SourceRegion         *string                 `json:"sourceRegion"`
	TargetPodName        *string                 `json:"targetPodName"`
	TargetRegion         *string                 `json:"targetRegion"`
	MountMappings        []PodVolumeMountMapping `json:"mountMappings"`
	Status               string                  `json:"status"`
	CurrentStep          *string                 `json:"currentStep"`
	SourcePostAction     string                  `json:"sourcePostAction"`
	OverwriteTarget      bool                    `json:"overwriteTarget"`
	IsCrossRegion        bool                    `json:"isCrossRegion"`
	BytesTransferred     *int64                  `json:"bytesTransferred"`
	SHA256Checksum       *string                 `json:"sha256Checksum"`
	EstimatedTransferUSD *float64                `json:"estimatedTransferUsd"`
	ErrorMessage         *string                 `json:"errorMessage"`
	CanCancel            bool                    `json:"canCancel"`
	CreatedAt            string                  `json:"createdAt"`
	CompletedAt          *string                 `json:"completedAt"`
}

// PreflightVolumeMigration runs migration preflight checks.
func (c *Client) PreflightVolumeMigration(
	ctx context.Context,
	orgUUID string,
	req VolumeMigrationPreflightRequest,
) (*VolumeMigrationPreflightResult, error) {
	var wrap struct {
		Preflight VolumeMigrationPreflightResult `json:"preflight"`
	}
	path := fmt.Sprintf("/orgs/%s/volume-migrations/preflight", url.PathEscape(orgUUID))
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, req, &wrap); err != nil {
		return nil, err
	}
	return &wrap.Preflight, nil
}

// StartVolumeMigration queues an async Pod-to-Pod volume migration.
func (c *Client) StartVolumeMigration(
	ctx context.Context,
	orgUUID string,
	req StartVolumeMigrationRequest,
) (*PodVolumeMigration, error) {
	var wrap struct {
		Migration PodVolumeMigration `json:"migration"`
	}
	path := fmt.Sprintf("/orgs/%s/volume-migrations", url.PathEscape(orgUUID))
	if err := c.doAuthenticatedJSON(ctx, http.MethodPost, path, req, &wrap); err != nil {
		return nil, err
	}
	return &wrap.Migration, nil
}

// ListVolumeMigrations returns volume migrations for an organisation.
func (c *Client) ListVolumeMigrations(ctx context.Context, orgUUID string) ([]PodVolumeMigration, error) {
	var wrap struct {
		Migrations []PodVolumeMigration `json:"migrations"`
	}
	path := fmt.Sprintf("/orgs/%s/volume-migrations", url.PathEscape(orgUUID))
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &wrap); err != nil {
		return nil, err
	}
	return wrap.Migrations, nil
}

// GetVolumeMigration returns a single volume migration by UUID.
func (c *Client) GetVolumeMigration(ctx context.Context, orgUUID, migrationUUID string) (*PodVolumeMigration, error) {
	var wrap struct {
		Migration PodVolumeMigration `json:"migration"`
	}
	path := fmt.Sprintf("/orgs/%s/volume-migrations/%s", url.PathEscape(orgUUID), url.PathEscape(migrationUUID))
	if err := c.doAuthenticatedJSON(ctx, http.MethodGet, path, nil, &wrap); err != nil {
		return nil, err
	}
	return &wrap.Migration, nil
}

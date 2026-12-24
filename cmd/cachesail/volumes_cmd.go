package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cachesail/cachesail-cli/internal/api"
)

func cmdVolumes(args []string) error {
	if len(args) == 0 {
		return cmdVolumesList(nil)
	}
	switch args[0] {
	case "list", "ls":
		return cmdVolumesList(args[1:])
	case "delete", "rm":
		return cmdVolumesDelete(args[1:])
	case "migrate":
		return cmdVolumesMigrate(args[1:])
	case "migrations":
		return cmdVolumesMigrations(args[1:])
	case "-h", "--help", "help":
		printVolumesUsage()
		return nil
	default:
		return fmt.Errorf("unknown volumes subcommand %q (expected list, delete, migrate, or migrations)", args[0])
	}
}

func printVolumesUsage() {
	fmt.Print(`Manage Pod persistent volumes and Pod-to-Pod volume migrations

Usage:
  cachesail volumes list [--json]
  cachesail volumes delete <volume-uuid|pod-name|volume-name> [--yes]
  cachesail volumes migrate --source <pod> --target <pod> --map <srcSvc:srcPath=dstSvc:dstPath> [--overwrite] [--keep-source-stopped] [--yes] [--json]
  cachesail volumes migrations [--json]
`)
}

func cmdVolumesList(args []string) error {
	fs := flag.NewFlagSet("volumes list", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, err := client.ListPodVolumes(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	if len(res.Volumes) == 0 {
		fmt.Printf("No Pod volumes in %s.\n", creds.ActiveOrg.Slug)
		return nil
	}

	fmt.Printf("%-36s  %-22s  %-10s  %-6s  %-18s  %-8s  %s\n", "UUID", "NAME", "STATUS", "SIZE", "POD", "EST/MO", "MOUNTS")
	for _, vol := range res.Volumes {
		podLabel := "—"
		if vol.PodName != nil && *vol.PodName != "" {
			podLabel = *vol.PodName
		}
		estLabel := "—"
		if vol.EstimatedMonthlyUSD != nil {
			estLabel = fmt.Sprintf("$%.2f", *vol.EstimatedMonthlyUSD)
		}
		mountParts := make([]string, 0, len(vol.Mounts))
		for _, m := range vol.Mounts {
			mountParts = append(mountParts, fmt.Sprintf("%s:%s", m.Service, m.MountPath))
		}
		mountsLabel := "—"
		if len(mountParts) > 0 {
			mountsLabel = strings.Join(mountParts, ", ")
		}
		fmt.Printf("%-36s  %-22s  %-10s  %4dGB  %-18s  %-8s  %s\n",
			vol.UUID, vol.Name, strings.ToUpper(vol.Status), vol.SizeGB, podLabel, estLabel, mountsLabel)
	}
	fmt.Printf("\nTotal: %d volume(s), %d GB ($%.2f/mo est.)", res.TotalCount, res.TotalSizeGB, res.EstimatedMonthlyUSD)
	if res.OrphanedCount > 0 {
		fmt.Printf(" · %d orphaned (%d GB) — run `cachesail volumes delete <uuid>` to clean up", res.OrphanedCount, res.OrphanedSizeGB)
	}
	fmt.Println()
	return nil
}

func cmdVolumesDelete(args []string) error {
	fs := flag.NewFlagSet("volumes delete", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	yes := fs.Bool("yes", false, "Skip interactive confirmation prompt")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: cachesail volumes delete <volume-uuid|pod-name|volume-name> [--yes]")
	}
	target := strings.TrimPrefix(strings.TrimSpace(fs.Arg(0)), "pod.")

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	list, err := client.ListPodVolumes(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}

	var matched *api.PodVolume
	for i := range list.Volumes {
		v := &list.Volumes[i]
		if v.UUID == target || v.Name == target || (v.PodName != nil && *v.PodName == target) {
			matched = v
			break
		}
	}
	if matched == nil {
		return fmt.Errorf("no Pod volume matching %q found in %s", target, creds.ActiveOrg.Slug)
	}
	if !matched.CanDelete {
		reason := "volume cannot be deleted in its current state"
		if matched.DeleteBlockedReason != nil && *matched.DeleteBlockedReason != "" {
			reason = *matched.DeleteBlockedReason
		}
		return fmt.Errorf("cannot delete volume %s (%s): %s", matched.Name, matched.UUID, reason)
	}

	if !*yes {
		fmt.Printf("Permanently delete %s (%d GB, %s, GCE disk %s)? Type \"delete\" to confirm: ",
			matched.Name, matched.SizeGB, matched.Region, matched.DiskName)
		reader := bufio.NewReader(os.Stdin)
		line, _ := reader.ReadString('\n')
		if strings.TrimSpace(line) != "delete" {
			return errors.New("aborted")
		}
	}

	if err := client.DeletePodVolume(ctx, creds.ActiveOrg.UUID, matched.UUID); err != nil {
		return err
	}
	fmt.Printf("Deleted Pod volume %s (%s).\n", matched.Name, matched.UUID)
	return nil
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(value string) error {
	*s = append(*s, value)
	return nil
}

func parseMountMapping(raw string) (api.PodVolumeMountMapping, error) {
	parts := strings.SplitN(strings.TrimSpace(raw), "=", 2)
	if len(parts) != 2 {
		return api.PodVolumeMountMapping{}, fmt.Errorf("invalid --map %q (expected srcSvc:srcPath=dstSvc:dstPath)", raw)
	}
	left := strings.SplitN(strings.TrimSpace(parts[0]), ":", 2)
	right := strings.SplitN(strings.TrimSpace(parts[1]), ":", 2)
	if len(left) != 2 || len(right) != 2 || left[0] == "" || left[1] == "" || right[0] == "" || right[1] == "" {
		return api.PodVolumeMountMapping{}, fmt.Errorf("invalid --map %q (expected srcSvc:srcPath=dstSvc:dstPath)", raw)
	}
	return api.PodVolumeMountMapping{
		SourceService:   strings.TrimSpace(left[0]),
		SourceMountPath: strings.TrimSpace(left[1]),
		TargetService:   strings.TrimSpace(right[0]),
		TargetMountPath: strings.TrimSpace(right[1]),
	}, nil
}

func resolvePodUUIDFromVolumes(vols []api.PodVolume, ref string) string {
	clean := strings.TrimPrefix(strings.TrimSpace(ref), "pod.")
	for _, v := range vols {
		if v.PodUUID != nil && *v.PodUUID == clean {
			return *v.PodUUID
		}
		if v.PodName != nil && *v.PodName == clean && v.PodUUID != nil {
			return *v.PodUUID
		}
	}
	return clean
}

func cmdVolumesMigrate(args []string) error {
	fs := flag.NewFlagSet("volumes migrate", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	sourceRef := fs.String("source", "", "Source Pod name or UUID")
	targetRef := fs.String("target", "", "Target Pod name or UUID")
	overwrite := fs.Bool("overwrite", false, "Overwrite existing files in target mount directories")
	keepSourceStopped := fs.Bool("keep-source-stopped", false, "Keep mapped source service container(s) stopped after export")
	yes := fs.Bool("yes", false, "Skip interactive confirmation prompt")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	var mapFlags stringSliceFlag
	fs.Var(&mapFlags, "map", "Mount mapping srcSvc:srcPath=dstSvc:dstPath (repeatable)")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}
	if strings.TrimSpace(*sourceRef) == "" || strings.TrimSpace(*targetRef) == "" || len(mapFlags) == 0 {
		return errors.New("usage: cachesail volumes migrate --source <pod> --target <pod> --map <srcSvc:srcPath=dstSvc:dstPath> [--overwrite] [--keep-source-stopped] [--yes]")
	}

	mappings := make([]api.PodVolumeMountMapping, 0, len(mapFlags))
	for _, raw := range mapFlags {
		m, err := parseMountMapping(raw)
		if err != nil {
			return err
		}
		mappings = append(mappings, m)
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()

	vols, err := client.ListPodVolumes(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	sourceUUID := resolvePodUUIDFromVolumes(vols.Volumes, *sourceRef)
	targetUUID := resolvePodUUIDFromVolumes(vols.Volumes, *targetRef)

	preflight, err := client.PreflightVolumeMigration(ctx, creds.ActiveOrg.UUID, api.VolumeMigrationPreflightRequest{
		SourcePodUUID:   sourceUUID,
		TargetPodUUID:   targetUUID,
		MountMappings:   mappings,
		OverwriteTarget: *overwrite,
	})
	if err != nil {
		return err
	}

	if !*asJSON {
		fmt.Printf("Volume Migration Preflight (%s -> %s)\n", preflight.SourcePodName, preflight.TargetPodName)
		fmt.Printf("  Regions: %s -> %s (cross-region=%v)\n", preflight.SourceRegion, preflight.TargetRegion, preflight.IsCrossRegion)
		fmt.Printf("  Source services paused: %s\n", strings.Join(preflight.SourceServicesToPause, ", "))
		if len(preflight.SourceServicesUnaffected) > 0 {
			fmt.Printf("  Source services unaffected: %s\n", strings.Join(preflight.SourceServicesUnaffected, ", "))
		}
		for _, w := range preflight.Warnings {
			fmt.Printf("  [WARN] %s\n", w)
		}
		if !preflight.CanStart {
			for _, r := range preflight.BlockingReasons {
				fmt.Printf("  [BLOCKED] %s\n", r)
			}
			return errors.New("preflight checks failed")
		}
	} else if !preflight.CanStart {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(preflight)
		return errors.New("preflight checks failed")
	}

	if !*yes {
		fmt.Print("Proceed with volume migration? [y/N]: ")
		reader := bufio.NewReader(os.Stdin)
		line, _ := reader.ReadString('\n')
		ans := strings.ToLower(strings.TrimSpace(line))
		if ans != "y" && ans != "yes" {
			return errors.New("aborted")
		}
	}

	postAction := "restart"
	if *keepSourceStopped {
		postAction = "keep_stopped"
	}

	mig, err := client.StartVolumeMigration(ctx, creds.ActiveOrg.UUID, api.StartVolumeMigrationRequest{
		SourcePodUUID:    sourceUUID,
		TargetPodUUID:    targetUUID,
		MountMappings:    mappings,
		SourcePostAction: postAction,
		OverwriteTarget:  *overwrite,
	})
	if err != nil {
		return err
	}

	if !*asJSON {
		fmt.Printf("Migration %s queued. Waiting for completion...\n", mig.UUID)
	}

	lastStep := ""
	for {
		cur, err := client.GetVolumeMigration(ctx, creds.ActiveOrg.UUID, mig.UUID)
		if err != nil {
			return err
		}
		step := cur.Status
		if cur.CurrentStep != nil && *cur.CurrentStep != "" {
			step = *cur.CurrentStep
		}
		if !*asJSON && step != lastStep {
			fmt.Printf("  [%s] status=%s\n", time.Now().Format("15:04:05"), step)
			lastStep = step
		}
		if cur.Status == "succeeded" || cur.Status == "failed" || cur.Status == "cancelled" {
			if *asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(cur)
			}
			if cur.Status != "succeeded" {
				errMsg := "unknown error"
				if cur.ErrorMessage != nil {
					errMsg = *cur.ErrorMessage
				}
				return fmt.Errorf("volume migration %s %s: %s", cur.UUID, cur.Status, errMsg)
			}
			var bytes int64
			if cur.BytesTransferred != nil {
				bytes = *cur.BytesTransferred
			}
			fmt.Printf("Migration %s succeeded (%d bytes transferred).\n", cur.UUID, bytes)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func cmdVolumesMigrations(args []string) error {
	fs := flag.NewFlagSet("volumes migrations", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	migrations, err := client.ListVolumeMigrations(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(migrations)
	}
	if len(migrations) == 0 {
		fmt.Printf("No volume migrations in %s.\n", creds.ActiveOrg.Slug)
		return nil
	}
	fmt.Printf("%-36s  %-10s  %-18s  %-18s  %-12s  %s\n", "UUID", "STATUS", "SOURCE", "TARGET", "BYTES", "CREATED")
	for _, m := range migrations {
		src := "—"
		if m.SourcePodName != nil {
			src = *m.SourcePodName
		}
		dst := "—"
		if m.TargetPodName != nil {
			dst = *m.TargetPodName
		}
		bytesLabel := "—"
		if m.BytesTransferred != nil {
			bytesLabel = fmt.Sprintf("%d", *m.BytesTransferred)
		}
		fmt.Printf("%-36s  %-10s  %-18s  %-18s  %-12s  %s\n",
			m.UUID, strings.ToUpper(m.Status), src, dst, bytesLabel, m.CreatedAt)
	}
	return nil
}

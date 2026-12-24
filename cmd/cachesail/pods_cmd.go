package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/cachesail/cachesail-cli/internal/api"
	"github.com/cachesail/cachesail-cli/internal/manifest"
)

type multiStringFlag []string

func (m *multiStringFlag) String() string { return strings.Join(*m, ",") }
func (m *multiStringFlag) Set(value string) error {
	*m = append(*m, value)
	return nil
}

func parseTargetFlags(raw []string) ([]manifest.Target, []string, error) {
	if len(raw) == 0 {
		return nil, nil, nil
	}
	targets := make([]manifest.Target, 0, len(raw))
	canonical := make([]string, 0, len(raw))
	seen := make(map[string]bool)
	for _, entry := range raw {
		for _, part := range strings.Split(entry, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			t, err := manifest.ParseTarget(part)
			if err != nil {
				return nil, nil, err
			}
			if !seen[t.Canonical] {
				seen[t.Canonical] = true
				targets = append(targets, t)
				canonical = append(canonical, t.Canonical)
			}
		}
	}
	return targets, canonical, nil
}

func readManifestFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return data, nil
}

func cmdValidate(args []string) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	filePath := fs.String("f", "cachesail.yaml", "Path to cachesail.yaml")
	pipelinesFile := fs.String("pipelines-file", "", "Optional path to cachesail.pipelines.yaml")
	var rawTargets multiStringFlag
	fs.Var(&rawTargets, "target", "Optional resource target (e.g. pod.api, site.web)")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	_, targets, err := parseTargetFlags(rawTargets)
	if err != nil {
		return err
	}
	rawYAML, usedPipelines, err := manifest.LoadAndMergeManifest(*filePath, *pipelinesFile)
	if err != nil {
		return err
	}
	if usedPipelines != "" {
		fmt.Printf("%s Merged pipelines from %s\n", manifest.Colorize("36", "→"), usedPipelines)
	}
	if jobErrs := manifest.ValidateLocalManifestJobs(rawYAML); len(jobErrs) > 0 {
		fmt.Printf("%s Manifest jobs validation failed (%d error(s)):\n", manifest.Colorize("31", "✗"), len(jobErrs))
		for _, e := range jobErrs {
			fmt.Printf("  - %s\n", e)
		}
		return errors.New("manifest jobs validation failed")
	}
	if domainErrs := manifest.ValidateLocalManifestDomains(rawYAML); len(domainErrs) > 0 {
		fmt.Printf("%s Manifest domains validation failed (%d error(s)):\n", manifest.Colorize("31", "✗"), len(domainErrs))
		for _, e := range domainErrs {
			fmt.Printf("  - %s\n", e)
		}
		return errors.New("manifest domains validation failed")
	}
	if obsErrs := manifest.ValidateLocalManifestObservability(rawYAML); len(obsErrs) > 0 {
		fmt.Printf("%s Manifest observability validation failed (%d error(s)):\n", manifest.Colorize("31", "✗"), len(obsErrs))
		for _, e := range obsErrs {
			fmt.Printf("  - %s\n", e)
		}
		return errors.New("manifest observability validation failed")
	}
	if shieldErrs := manifest.ValidateLocalManifestEdgeShield(rawYAML); len(shieldErrs) > 0 {
		fmt.Printf("%s Manifest edge_shield validation failed (%d error(s)):\n", manifest.Colorize("31", "✗"), len(shieldErrs))
		for _, e := range shieldErrs {
			fmt.Printf("  - %s\n", e)
		}
		return errors.New("manifest edge_shield validation failed")
	}
	if bucketErrs := manifest.ValidateLocalManifestBuckets(rawYAML); len(bucketErrs) > 0 {
		fmt.Printf("%s Manifest buckets validation failed (%d error(s)):\n", manifest.Colorize("31", "✗"), len(bucketErrs))
		for _, e := range bucketErrs {
			fmt.Printf("  - %s\n", e)
		}
		return errors.New("manifest buckets validation failed")
	}
	if netErrs := manifest.ValidateLocalManifestPrivateNetwork(rawYAML); len(netErrs) > 0 {
		fmt.Printf("%s Manifest private_network validation failed (%d error(s)):\n", manifest.Colorize("31", "✗"), len(netErrs))
		for _, e := range netErrs {
			fmt.Printf("  - %s\n", e)
		}
		return errors.New("manifest private_network validation failed")
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	if wsErr := manifest.ValidateLocalManifestWorkspace(rawYAML, creds.ActiveOrg.Slug); wsErr != nil {
		return wsErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	plan, err := client.PlanManifest(ctx, creds.ActiveOrg.UUID, string(rawYAML), targets)
	if err != nil {
		return err
	}

	if !plan.Valid {
		fmt.Printf("%s Manifest validation failed (%d error(s)):\n", manifest.Colorize("31", "✗"), len(plan.Issues))
		for _, issue := range plan.Issues {
			fmt.Printf("  - [%s] %s: %s\n", issue.RuleID, issue.Path, issue.Message)
		}
		return errors.New("manifest validation failed")
	}

	blockers := 0
	warnings := 0
	for _, res := range plan.Resources {
		for _, w := range res.Warnings {
			if w.Severity == "blocker" {
				blockers++
				fmt.Printf("  %s %s: %s\n", manifest.Colorize("31", "[BLOCKER]"), res.Target, w.Message)
			} else {
				warnings++
				fmt.Printf("  %s %s: %s\n", manifest.Colorize("33", "[WARN]"), res.Target, w.Message)
			}
		}
	}

	if blockers > 0 {
		return fmt.Errorf("validation found %d blocker(s) across %d resource(s)", blockers, len(plan.Resources))
	}

	fmt.Printf("%s %s is valid (%d resource(s), %d warning(s)).\n",
		manifest.Colorize("32", "✓"), *filePath, len(plan.Resources), warnings)
	return nil
}

func cmdDrift(args []string) int {
	fs := flag.NewFlagSet("drift", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	filePath := fs.String("f", "cachesail.yaml", "Path to cachesail.yaml")
	pipelinesFile := fs.String("pipelines-file", "", "Optional path to cachesail.pipelines.yaml")
	var rawTargets multiStringFlag
	fs.Var(&rawTargets, "target", "Optional resource target (e.g. pod.api, site.web)")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	_, targets, err := parseTargetFlags(rawTargets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	rawYAML, _, err := manifest.LoadAndMergeManifest(*filePath, *pipelinesFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	if wsErr := manifest.ValidateLocalManifestWorkspace(rawYAML, creds.ActiveOrg.Slug); wsErr != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", wsErr)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	plan, err := client.PlanManifest(ctx, creds.ActiveOrg.UUID, string(rawYAML), targets)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	if !plan.Valid {
		for _, issue := range plan.Issues {
			fmt.Fprintf(os.Stderr, "  - [%s] %s: %s\n", issue.RuleID, issue.Path, issue.Message)
		}
		return 1
	}

	for _, res := range plan.Resources {
		switch res.DriftState {
		case "in_sync":
			fmt.Printf("  %s %-22s IN SYNC\n", manifest.Colorize("32", "="), res.Target)
		case "pending_deploy":
			fmt.Printf("  %s %-22s PENDING DEPLOY (config synced, live compute not updated)\n", manifest.Colorize("33", "~"), res.Target)
		case "local_changes":
			fmt.Printf("  %s %-22s DRIFT (local differs from remote desired)\n", manifest.Colorize("33", "~"), res.Target)
		case "new":
			fmt.Printf("  %s %-22s NEW (not yet created in CacheSail)\n", manifest.Colorize("36", "+"), res.Target)
		case "remote_only":
			fmt.Printf("  %s %-22s DRIFT (exists in workspace UI, missing from cachesail.yaml)\n", manifest.Colorize("33", "~"), res.Target)
		case "removed_locally":
			fmt.Printf("  %s %-22s DRIFT (removed locally; will destroy on apply)\n", manifest.Colorize("31", "-"), res.Target)
		}
	}

	if plan.HasDrift {
		fmt.Println("\nDrift detected. Run `cachesail plan` to inspect or `cachesail pull` / `cachesail apply` to reconcile.")
		return 2
	}
	fmt.Println("\nAll checked resources are in sync.")
	return 0
}

func renderPlan(plan *api.PlanManifestResult, filePath string) {
	fmt.Printf("CacheSail Plan — org: %s\n", plan.OrgSlug)
	fmt.Printf("Manifest: %s\n\n", filePath)

	for _, res := range plan.Resources {
		switch res.Action {
		case "create":
			fmt.Printf("  %s %s  %s\n", manifest.Colorize("32", "+"), res.Target, manifest.Colorize("32", "[CREATE]"))
		case "update":
			fmt.Printf("  %s %s  %s  (%s)\n", manifest.Colorize("33", "~"), res.Target, manifest.Colorize("33", "[UPDATE]"), res.DriftState)
			for _, ch := range res.Changes {
				pathLabel := ch.Path
				if pathLabel == "" {
					pathLabel = "(root)"
				}
				switch ch.Type {
				case "added":
					fmt.Printf("      %s %s: %s\n", manifest.Colorize("32", "+"), pathLabel, formatCompactJSON(ch.After))
				case "removed":
					fmt.Printf("      %s %s: %s\n", manifest.Colorize("31", "-"), pathLabel, formatCompactJSON(ch.Before))
				default:
					fmt.Printf("      %s %s: %s -> %s\n", manifest.Colorize("33", "~"), pathLabel, formatCompactJSON(ch.Before), formatCompactJSON(ch.After))
				}
			}
		case "destroy":
			fmt.Printf("  %s %s  %s\n", manifest.Colorize("31", "-"), res.Target, manifest.Colorize("31", "[DESTROY]"))
		default:
			label := "[NO-OP]"
			if res.DriftState == "remote_only" {
				label = "[REMOTE ONLY / DRIFT]"
			} else if res.HasPendingDeploy {
				label = "[NO-OP / PENDING DEPLOY]"
			}
			fmt.Printf("  %s %s  %s\n", manifest.Colorize("36", "="), res.Target, label)
		}

		for _, w := range res.Warnings {
			tag := manifest.Colorize("33", "! WARNING:")
			if w.Severity == "blocker" {
				tag = manifest.Colorize("31", "! BLOCKER:")
			}
			fmt.Printf("      %s %s\n", tag, w.Message)
		}
		fmt.Println("")
	}

	fmt.Printf("Plan: %d to create, %d to update, %d to destroy, %d unchanged. %d warning(s), %d blocker(s).\n",
		plan.Summary.Create, plan.Summary.Update, plan.Summary.Destroy, plan.Summary.Noop, plan.Summary.Warnings, plan.Summary.Blockers)
}

func formatCompactJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	s := string(raw)
	if len(s) > 120 {
		return s[:117] + "..."
	}
	return s
}

func cmdPlan(args []string) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	filePath := fs.String("f", "cachesail.yaml", "Path to cachesail.yaml")
	pipelinesFile := fs.String("pipelines-file", "", "Optional path to cachesail.pipelines.yaml")
	var rawTargets multiStringFlag
	fs.Var(&rawTargets, "target", "Optional resource target (e.g. pod.api, site.web)")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	_, targets, err := parseTargetFlags(rawTargets)
	if err != nil {
		return err
	}
	rawYAML, usedPipelines, err := manifest.LoadAndMergeManifest(*filePath, *pipelinesFile)
	if err != nil {
		return err
	}
	if usedPipelines != "" {
		fmt.Printf("%s Merged pipelines from %s\n", manifest.Colorize("36", "→"), usedPipelines)
	}
	if jobErrs := manifest.ValidateLocalManifestJobs(rawYAML); len(jobErrs) > 0 {
		for _, e := range jobErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest jobs validation failed")
	}
	if domainErrs := manifest.ValidateLocalManifestDomains(rawYAML); len(domainErrs) > 0 {
		for _, e := range domainErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest domains validation failed")
	}
	if obsErrs := manifest.ValidateLocalManifestObservability(rawYAML); len(obsErrs) > 0 {
		for _, e := range obsErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest observability validation failed")
	}
	if shieldErrs := manifest.ValidateLocalManifestEdgeShield(rawYAML); len(shieldErrs) > 0 {
		for _, e := range shieldErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest edge_shield validation failed")
	}
	if bucketErrs := manifest.ValidateLocalManifestBuckets(rawYAML); len(bucketErrs) > 0 {
		for _, e := range bucketErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest buckets validation failed")
	}
	if netErrs := manifest.ValidateLocalManifestPrivateNetwork(rawYAML); len(netErrs) > 0 {
		for _, e := range netErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest private_network validation failed")
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	if wsErr := manifest.ValidateLocalManifestWorkspace(rawYAML, creds.ActiveOrg.Slug); wsErr != nil {
		return wsErr
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	plan, err := client.PlanManifest(ctx, creds.ActiveOrg.UUID, string(rawYAML), targets)
	if err != nil {
		return err
	}
	if !plan.Valid {
		for _, issue := range plan.Issues {
			fmt.Fprintf(os.Stderr, "  - [%s] %s: %s\n", issue.RuleID, issue.Path, issue.Message)
		}
		return errors.New("manifest validation failed")
	}

	renderPlan(plan, *filePath)
	return nil
}

func cmdApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	filePath := fs.String("f", "cachesail.yaml", "Path to cachesail.yaml")
	pipelinesFile := fs.String("pipelines-file", "", "Optional path to cachesail.pipelines.yaml")
	autoApprove := fs.Bool("auto-approve", false, "Skip interactive confirmation prompt")
	deployAfter := fs.Bool("deploy", false, "Trigger deployment immediately after persisting config")
	noWait := fs.Bool("no-wait", false, "Return immediately after triggering deploy without polling steps")
	gitRepoFlag := fs.String("git-repo", "", "Connected Git repository UUID or name for newly created build resources")
	var rawTargets multiStringFlag
	fs.Var(&rawTargets, "target", "Optional resource target (e.g. pod.api, site.web)")
	boolFlags := map[string]bool{"auto-approve": true, "deploy": true, "no-wait": true}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	_, targets, err := parseTargetFlags(rawTargets)
	if err != nil {
		return err
	}
	rawYAML, usedPipelines, err := manifest.LoadAndMergeManifest(*filePath, *pipelinesFile)
	if err != nil {
		return err
	}
	if usedPipelines != "" {
		fmt.Printf("%s Merged pipelines from %s\n", manifest.Colorize("36", "→"), usedPipelines)
	}
	if jobErrs := manifest.ValidateLocalManifestJobs(rawYAML); len(jobErrs) > 0 {
		for _, e := range jobErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest jobs validation failed")
	}
	if domainErrs := manifest.ValidateLocalManifestDomains(rawYAML); len(domainErrs) > 0 {
		for _, e := range domainErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest domains validation failed")
	}
	if obsErrs := manifest.ValidateLocalManifestObservability(rawYAML); len(obsErrs) > 0 {
		for _, e := range obsErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest observability validation failed")
	}
	if shieldErrs := manifest.ValidateLocalManifestEdgeShield(rawYAML); len(shieldErrs) > 0 {
		for _, e := range shieldErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest edge_shield validation failed")
	}
	if bucketErrs := manifest.ValidateLocalManifestBuckets(rawYAML); len(bucketErrs) > 0 {
		for _, e := range bucketErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest buckets validation failed")
	}
	if netErrs := manifest.ValidateLocalManifestPrivateNetwork(rawYAML); len(netErrs) > 0 {
		for _, e := range netErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest private_network validation failed")
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	if wsErr := manifest.ValidateLocalManifestWorkspace(rawYAML, creds.ActiveOrg.Slug); wsErr != nil {
		return wsErr
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	plan, err := client.PlanManifest(ctx, creds.ActiveOrg.UUID, string(rawYAML), targets)
	if err != nil {
		return err
	}
	if !plan.Valid {
		for _, issue := range plan.Issues {
			fmt.Fprintf(os.Stderr, "  - [%s] %s: %s\n", issue.RuleID, issue.Path, issue.Message)
		}
		return errors.New("manifest validation failed")
	}

	renderPlan(plan, *filePath)

	for _, res := range plan.Resources {
		for _, w := range res.Warnings {
			if w.Severity == "blocker" && (w.Code == "MODE_CHANGE_BLOCKED" || w.Code == "BUCKET_REGION_CHANGE_BLOCKED" || (*deployAfter && w.Code == "MISSING_SECRETS")) {
				return fmt.Errorf("apply blocked on %s: %s", res.Target, w.Message)
			}
		}
	}

	if !plan.HasChanges && !*deployAfter {
		fmt.Println("\nNo configuration changes to apply.")
		return nil
	}

	if !*autoApprove {
		fmt.Print("\nApply these changes to CacheSail? [y/N]: ")
		reader := bufio.NewReader(os.Stdin)
		answer, _ := reader.ReadString('\n')
		answer = strings.ToLower(strings.TrimSpace(answer))
		if answer != "y" && answer != "yes" {
			fmt.Println("Apply cancelled.")
			return nil
		}
	}

	var resolvedGitRepoUUID string
	if *gitRepoFlag != "" {
		repos, err := client.ListOrgGitRepositories(ctx, creds.ActiveOrg.UUID)
		if err != nil {
			return err
		}
		for _, r := range repos {
			if r.UUID == *gitRepoFlag || strings.EqualFold(r.Name, *gitRepoFlag) {
				resolvedGitRepoUUID = r.UUID
				break
			}
		}
		if resolvedGitRepoUUID == "" {
			return fmt.Errorf("connected Git repository %q not found in workspace", *gitRepoFlag)
		}
	}

	// Phase 1a: Reconcile workspace-level buckets before pods/sites.
	for _, res := range plan.Resources {
		if res.Kind != "bucket" || res.Action == "noop" {
			continue
		}
		if res.Action == "destroy" {
			if res.ExistingUUID == nil || res.ExistingBucketName == nil {
				return fmt.Errorf("destroy %s: missing remote bucket identifier", res.Target)
			}
			if err := client.DeleteBucket(ctx, creds.ActiveOrg.UUID, *res.ExistingUUID, *res.ExistingBucketName); err != nil {
				return fmt.Errorf("destroy %s: %w", res.Target, err)
			}
			fmt.Printf("%s Destroyed %s (%s)\n", manifest.Colorize("31", "-"), res.Target, *res.ExistingBucketName)
			continue
		}

		specMap, err := manifest.ExtractResourceSpec(rawYAML, res.Kind, res.Name)
		if err != nil {
			return err
		}
		if err := applyBucketResource(ctx, client, creds.ActiveOrg.UUID, res, specMap, resolvedGitRepoUUID); err != nil {
			return err
		}
	}

	appliedTargets := make([]api.PlannedResourceItem, 0, len(plan.Resources))
	for _, res := range plan.Resources {
		if res.Kind == "bucket" || res.Kind == "private_network_policy" {
			continue
		}
		if res.Action == "noop" {
			if *deployAfter && (len(targets) > 0 || res.HasPendingDeploy) {
				appliedTargets = append(appliedTargets, res)
			}
			continue
		}

		specMap, err := manifest.ExtractResourceSpec(rawYAML, res.Kind, res.Name)
		if err != nil {
			return err
		}

		if res.Kind == "pod" {
			if res.Action == "create" {
				created, err := client.CreatePod(ctx, creds.ActiveOrg.UUID, api.CreatePodOrSiteRequest{
					Name:              res.Name,
					SourceMode:        "git",
					GitRepositoryUUID: resolvedGitRepoUUID,
					Spec:              specMap,
				})
				if err != nil {
					return fmt.Errorf("create %s: %w", res.Target, err)
				}
				uuid := created.UUID
				res.ExistingUUID = &uuid
				fmt.Printf("%s Created %s (%s)\n", manifest.Colorize("32", "✓"), res.Target, created.UUID)
			} else if res.ExistingUUID != nil {
				if _, err := client.UpdatePodSpec(ctx, creds.ActiveOrg.UUID, *res.ExistingUUID, specMap); err != nil {
					return fmt.Errorf("update %s: %w", res.Target, err)
				}
				fmt.Printf("%s Updated %s (%s)\n", manifest.Colorize("32", "✓"), res.Target, *res.ExistingUUID)
			}
		} else if res.Kind == "site" {
			if res.Action == "create" {
				created, err := client.CreateSite(ctx, creds.ActiveOrg.UUID, api.CreatePodOrSiteRequest{
					Name:              res.Name,
					SourceMode:        "git",
					GitRepositoryUUID: resolvedGitRepoUUID,
					Spec:              specMap,
				})
				if err != nil {
					return fmt.Errorf("create %s: %w", res.Target, err)
				}
				uuid := created.UUID
				res.ExistingUUID = &uuid
				fmt.Printf("%s Created %s (%s)\n", manifest.Colorize("32", "✓"), res.Target, created.UUID)
			} else if res.ExistingUUID != nil {
				if _, err := client.UpdateSiteSpec(ctx, creds.ActiveOrg.UUID, *res.ExistingUUID, specMap); err != nil {
					return fmt.Errorf("update %s: %w", res.Target, err)
				}
				fmt.Printf("%s Updated %s (%s)\n", manifest.Colorize("32", "✓"), res.Target, *res.ExistingUUID)
			}
		}
		appliedTargets = append(appliedTargets, res)
	}

	// Phase 2b: Reconcile declarative private_network.policies after pods are created/updated.
	if err := applyPrivateNetworkPolicies(ctx, client, creds.ActiveOrg.UUID, rawYAML, plan.Resources); err != nil {
		return err
	}

	if *deployAfter && len(appliedTargets) > 0 {
		for _, res := range appliedTargets {
			if res.ExistingUUID == nil {
				continue
			}
			if err := triggerAndWaitDeploy(ctx, client, creds.ActiveOrg.UUID, res.Kind, res.Name, *res.ExistingUUID, *noWait); err != nil {
				return err
			}
		}
	}

	return nil
}

func cmdPull(args []string) error {
	fs := flag.NewFlagSet("pull", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	outPath := fs.String("o", "cachesail.yaml", "Output path for cachesail.yaml")
	pipelinesFile := fs.String("pipelines-file", "", "Optional path to cachesail.pipelines.yaml")
	dryRun := fs.Bool("dry-run", false, "Print exported YAML to stdout without writing")
	var rawTargets multiStringFlag
	fs.Var(&rawTargets, "target", "Optional resource target to pull (e.g. pod.api)")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"dry-run": true})); err != nil {
		return err
	}

	parsedTargets, canonicalTargets, err := parseTargetFlags(rawTargets)
	if err != nil {
		return err
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	if existingYAML, _, readErr := manifest.LoadAndMergeManifest(*outPath, *pipelinesFile); readErr == nil {
		if wsErr := manifest.ValidateLocalManifestWorkspace(existingYAML, creds.ActiveOrg.Slug); wsErr != nil {
			return wsErr
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	exported, err := client.ExportManifest(ctx, creds.ActiveOrg.UUID, canonicalTargets)
	if err != nil {
		return err
	}
	if exported.ResourceCount == 0 {
		return errors.New("no Pods or Sites exist in the active workspace")
	}

	finalYAML, err := manifest.MergeExportedTargets(*outPath, []byte(exported.YAML), parsedTargets)
	if err != nil {
		return err
	}

	targetPipelinesPath := strings.TrimSpace(*pipelinesFile)
	if targetPipelinesPath == "" {
		siblingPath := filepath.Join(filepath.Dir(*outPath), manifest.DefaultPipelinesFilename)
		if info, statErr := os.Stat(siblingPath); statErr == nil && !info.IsDir() {
			targetPipelinesPath = siblingPath
		}
	}

	var pipeYAML []byte
	if targetPipelinesPath != "" {
		splitMain, splitPipe, hasJobs, splitErr := manifest.SplitManifestForPipelinesFile(finalYAML)
		if splitErr != nil {
			return splitErr
		}
		if hasJobs {
			finalYAML = splitMain
			pipeYAML = splitPipe
		}
	}

	if *dryRun {
		fmt.Print(string(finalYAML))
		if len(pipeYAML) > 0 {
			fmt.Printf("---\n# %s\n%s", targetPipelinesPath, string(pipeYAML))
		}
		return nil
	}

	if err := os.WriteFile(*outPath, finalYAML, 0o644); err != nil {
		return fmt.Errorf("write %s: %w", *outPath, err)
	}
	if len(pipeYAML) > 0 {
		if err := os.WriteFile(targetPipelinesPath, pipeYAML, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", targetPipelinesPath, err)
		}
		fmt.Printf("%s Pulled %d resource(s) from %s into %s (pipelines -> %s).\n",
			manifest.Colorize("32", "✓"), exported.ResourceCount, exported.OrgSlug, *outPath, targetPipelinesPath)
		return nil
	}
	fmt.Printf("%s Pulled %d resource(s) from %s into %s.\n",
		manifest.Colorize("32", "✓"), exported.ResourceCount, exported.OrgSlug, *outPath)
	return nil
}

func cmdDeploy(args []string) error {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	filePath := fs.String("f", "cachesail.yaml", "Path to cachesail.yaml")
	pipelinesFile := fs.String("pipelines-file", "", "Optional path to cachesail.pipelines.yaml")
	noWait := fs.Bool("no-wait", false, "Trigger deploy and return without waiting for job steps")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"no-wait": true})); err != nil {
		return err
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("usage: cachesail deploy <pod.name|site.name> [-f cachesail.yaml] [--no-wait]")
	}
	target, err := manifest.ParseTarget(rest[0])
	if err != nil {
		return err
	}

	rawYAML, usedPipelines, err := manifest.LoadAndMergeManifest(*filePath, *pipelinesFile)
	if err != nil {
		return err
	}
	if usedPipelines != "" {
		fmt.Printf("%s Merged pipelines from %s\n", manifest.Colorize("36", "→"), usedPipelines)
	}
	if jobErrs := manifest.ValidateLocalManifestJobs(rawYAML); len(jobErrs) > 0 {
		for _, e := range jobErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest jobs validation failed")
	}
	if domainErrs := manifest.ValidateLocalManifestDomains(rawYAML); len(domainErrs) > 0 {
		for _, e := range domainErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest domains validation failed")
	}
	if obsErrs := manifest.ValidateLocalManifestObservability(rawYAML); len(obsErrs) > 0 {
		for _, e := range obsErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest observability validation failed")
	}
	if shieldErrs := manifest.ValidateLocalManifestEdgeShield(rawYAML); len(shieldErrs) > 0 {
		for _, e := range shieldErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest edge_shield validation failed")
	}
	if bucketErrs := manifest.ValidateLocalManifestBuckets(rawYAML); len(bucketErrs) > 0 {
		for _, e := range bucketErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest buckets validation failed")
	}
	if netErrs := manifest.ValidateLocalManifestPrivateNetwork(rawYAML); len(netErrs) > 0 {
		for _, e := range netErrs {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
		return errors.New("manifest private_network validation failed")
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	if wsErr := manifest.ValidateLocalManifestWorkspace(rawYAML, creds.ActiveOrg.Slug); wsErr != nil {
		return wsErr
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	plan, err := client.PlanManifest(ctx, creds.ActiveOrg.UUID, string(rawYAML), []string{target.Canonical})
	if err != nil {
		return err
	}
	if !plan.Valid {
		for _, issue := range plan.Issues {
			fmt.Fprintf(os.Stderr, "  - [%s] %s: %s\n", issue.RuleID, issue.Path, issue.Message)
		}
		return errors.New("manifest validation failed")
	}
	if len(plan.Resources) == 0 {
		return fmt.Errorf("target %s not found in plan", target.Canonical)
	}
	res := plan.Resources[0]

	if res.ExistingUUID == nil {
		return fmt.Errorf("%s does not exist in CacheSail yet; run `cachesail apply --target %s --deploy`", target.Canonical, target.Canonical)
	}
	if res.Action != "noop" {
		return fmt.Errorf("drift detected on %s: local %s differs from remote desired state. Run `cachesail apply --target %s` or `cachesail pull --target %s` first",
			target.Canonical, *filePath, target.Canonical, target.Canonical)
	}
	if len(res.MissingSecrets) > 0 {
		return fmt.Errorf("missing secrets for %s: %s. Run `cachesail secrets push` first",
			target.Canonical, strings.Join(res.MissingSecrets, ", "))
	}

	return triggerAndWaitDeploy(ctx, client, creds.ActiveOrg.UUID, res.Kind, res.Name, *res.ExistingUUID, *noWait)
}

func triggerAndWaitDeploy(
	ctx context.Context,
	client *api.Client,
	orgUUID string,
	kind string,
	name string,
	resourceUUID string,
	noWait bool,
) error {
	var run *api.JobRunView
	var err error
	if kind == "pod" {
		run, err = client.DeployPod(ctx, orgUUID, resourceUUID)
	} else {
		run, err = client.DeploySite(ctx, orgUUID, resourceUUID)
	}
	if err != nil {
		return fmt.Errorf("trigger deploy %s.%s: %w", kind, name, err)
	}

	fmt.Printf("Triggered deploy for %s.%s (run %s, status=%s)\n", kind, name, run.UUID, run.Status)
	if noWait {
		return nil
	}

	lastStates := make(map[string]string)
	for {
		select {
		case <-ctx.Done():
			return errors.New("stopped waiting (deploy continues in background)")
		case <-time.After(3 * time.Second):
		}

		current, err := client.GetJobRun(ctx, orgUUID, run.UUID)
		if err != nil {
			return err
		}
		for _, task := range current.Tasks {
			if lastStates[task.TaskKey] != task.Status {
				lastStates[task.TaskKey] = task.Status
				fmt.Printf("  [%s] %-16s (%s) -> %s\n", time.Now().Format("15:04:05"), task.TaskKey, task.Action, task.Status)
				if task.Status == "failed" {
					if taskLogs, logErr := client.GetJobTaskLogs(ctx, orgUUID, run.UUID, task.TaskKey, 40); logErr == nil && len(taskLogs.Entries) > 0 {
						fmt.Printf("    --- %s output ---\n", task.TaskKey)
						for _, entry := range taskLogs.Entries {
							fmt.Printf("    %s\n", entry.Message)
						}
					}
				}
			}
		}

		switch current.Status {
		case "succeeded":
			fmt.Printf("%s Deploy %s.%s succeeded.\n", manifest.Colorize("32", "✓"), kind, name)
			return nil
		case "failed", "cancelled":
			msg := "deploy " + current.Status
			if current.ErrorMessage != nil && *current.ErrorMessage != "" {
				msg += ": " + *current.ErrorMessage
			}
			return errors.New(msg)
		}
	}
}

func cmdPods(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "create":
			return cmdPodsCreate(args[1:])
		case "list", "ls":
			return cmdPodsList(args[1:])
		case "-h", "--help", "help":
			printPodsUsage()
			return nil
		default:
			if !strings.HasPrefix(args[0], "-") {
				return fmt.Errorf("unknown pods subcommand %q (expected list or create)", args[0])
			}
		}
	}
	return cmdPodsList(args)
}

func cmdPodsList(args []string) error {
	fs := flag.NewFlagSet("pods list", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	pods, err := client.ListPods(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	if len(pods) == 0 {
		fmt.Printf("No Pods in %s.\n", creds.ActiveOrg.Slug)
		return nil
	}

	fmt.Printf("%-20s %-10s %-8s %-14s %-10s %-8s %s\n", "NAME", "MODE", "TIER", "RELEASE", "STATUS", "DRIFT", "ENDPOINT")
	for _, p := range pods {
		drift := "clean"
		if p.HasPendingChanges {
			drift = "pending"
		}
		release := "-"
		if p.AppliedReleaseTag != nil && *p.AppliedReleaseTag != "" {
			release = *p.AppliedReleaseTag
		}
		host := "-"
		if p.PublicHostname != nil && *p.PublicHostname != "" {
			host = "https://" + *p.PublicHostname
		}
		fmt.Printf("%-20s %-10s %-8s %-14s %-10s %-8s %s\n", p.Name, p.Mode, p.ComputeTier, release, p.Status, drift, host)
	}
	return nil
}

func cmdSites(args []string) error {
	fs := flag.NewFlagSet("sites", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	sites, err := client.ListSites(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	if len(sites) == 0 {
		fmt.Printf("No Sites in %s.\n", creds.ActiveOrg.Slug)
		return nil
	}

	fmt.Printf("%-20s %-10s %-10s %-8s %s\n", "NAME", "REGION", "STATUS", "DRIFT", "ENDPOINT")
	for _, s := range sites {
		drift := "clean"
		if s.HasPendingChanges {
			drift = "pending"
		}
		host := "-"
		if s.PublicHostname != nil && *s.PublicHostname != "" {
			host = "https://" + *s.PublicHostname
		}
		fmt.Printf("%-20s %-10s %-10s %-8s %s\n", s.Name, s.Region, s.Status, drift, host)
	}
	return nil
}

func cmdDelete(args []string) error {
	fs := flag.NewFlagSet("delete", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	autoApprove := fs.Bool("auto-approve", false, "Skip typing the resource name to confirm")
	noWait := fs.Bool("no-wait", false, "Return immediately without waiting for async decommission")
	boolFlags := map[string]bool{"auto-approve": true, "no-wait": true}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("usage: cachesail delete <pod.name|site.name> [--auto-approve] [--no-wait]")
	}
	target, err := manifest.ParseTarget(rest[0])
	if err != nil {
		return err
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var resourceUUID, status string
	if target.Kind == "pod" {
		pods, err := client.ListPods(ctx, creds.ActiveOrg.UUID)
		if err != nil {
			return err
		}
		for _, p := range pods {
			if p.Name == target.Name {
				resourceUUID = p.UUID
				status = p.Status
				break
			}
		}
	} else {
		sites, err := client.ListSites(ctx, creds.ActiveOrg.UUID)
		if err != nil {
			return err
		}
		for _, s := range sites {
			if s.Name == target.Name {
				resourceUUID = s.UUID
				status = s.Status
				break
			}
		}
	}

	if resourceUUID == "" {
		return fmt.Errorf("%s not found in active workspace %s", target.Canonical, creds.ActiveOrg.Slug)
	}

	if !*autoApprove {
		fmt.Printf("This will permanently decommission %s (status=%s, uuid=%s) and all its compute/storage.\n",
			target.Canonical, status, resourceUUID)
		fmt.Printf("Type %q to confirm: ", target.Name)
		reader := bufio.NewReader(os.Stdin)
		ans, _ := reader.ReadString('\n')
		if strings.TrimSpace(ans) != target.Name {
			fmt.Println("Decommission cancelled.")
			return nil
		}
	}

	var res *api.DeleteResourceResult
	if target.Kind == "pod" {
		res, err = client.DeletePod(ctx, creds.ActiveOrg.UUID, resourceUUID)
	} else {
		res, err = client.DeleteSite(ctx, creds.ActiveOrg.UUID, resourceUUID)
	}
	if err != nil {
		return err
	}

	fmt.Printf("Triggered decommission for %s (status=%s, run=%s)\n", target.Canonical, res.Status, res.JobRunUUID)
	if *noWait || res.JobRunUUID == "" {
		return nil
	}

	lastStates := make(map[string]string)
	for {
		select {
		case <-ctx.Done():
			return errors.New("stopped waiting (decommission continues in background)")
		case <-time.After(3 * time.Second):
		}

		current, err := client.GetJobRun(ctx, creds.ActiveOrg.UUID, res.JobRunUUID)
		if err != nil {
			return err
		}
		for _, task := range current.Tasks {
			if lastStates[task.TaskKey] != task.Status {
				lastStates[task.TaskKey] = task.Status
				fmt.Printf("  [%s] %-16s (%s) -> %s\n", time.Now().Format("15:04:05"), task.TaskKey, task.Action, task.Status)
				if task.Status == "failed" {
					if taskLogs, logErr := client.GetJobTaskLogs(ctx, creds.ActiveOrg.UUID, res.JobRunUUID, task.TaskKey, 40); logErr == nil && len(taskLogs.Entries) > 0 {
						fmt.Printf("    --- %s output ---\n", task.TaskKey)
						for _, entry := range taskLogs.Entries {
							fmt.Printf("    %s\n", entry.Message)
						}
					}
				}
			}
		}

		switch current.Status {
		case "succeeded":
			fmt.Printf("%s Decommissioned %s.\n", manifest.Colorize("32", "✓"), target.Canonical)
			return nil
		case "failed", "cancelled":
			msg := "decommission " + current.Status
			if current.ErrorMessage != nil && *current.ErrorMessage != "" {
				msg += ": " + *current.ErrorMessage
			}
			return errors.New(msg)
		}
	}
}

func toStringSlice(raw any) []string {
	items, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if s, isStr := item.(string); isStr {
			out = append(out, s)
		}
	}
	return out
}

func toLifecycleRules(raw any) []api.StorageBucketLifecycleRule {
	items, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]api.StorageBucketLifecycleRule, 0, len(items))
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		prefix, _ := m["prefix"].(string)
		days, _ := m["expire_after_days"].(int)
		if prefix != "" && days > 0 {
			out = append(out, api.StorageBucketLifecycleRule{
				Prefix:          prefix,
				ExpireAfterDays: days,
			})
		}
	}
	return out
}

func applyBucketResource(
	ctx context.Context,
	client *api.Client,
	orgUUID string,
	res api.PlannedResourceItem,
	specMap map[string]any,
	resolvedGitRepoUUID string,
) error {
	region, _ := specMap["region"].(string)
	publicAccess, _ := specMap["public_access"].(string)
	if publicAccess == "" {
		publicAccess = "none"
	}
	publicPrefixes := toStringSlice(specMap["public_prefixes"])
	if publicPrefixes == nil {
		publicPrefixes = []string{}
	}
	corsOrigins := toStringSlice(specMap["cors_origins"])
	if corsOrigins == nil {
		corsOrigins = []string{}
	}
	lifecycle := toLifecycleRules(specMap["lifecycle"])
	if lifecycle == nil {
		lifecycle = []api.StorageBucketLifecycleRule{}
	}
	cacheControlMaxAge := 3600
	if rawMaxAge, ok := specMap["cache_control_max_age"].(int); ok {
		cacheControlMaxAge = rawMaxAge
	}

	if res.Action == "create" {
		created, err := client.CreateBucket(ctx, orgUUID, api.CreateStorageBucketRequest{
			DisplayName:               res.Name,
			Region:                    region,
			PublicAccess:              publicAccess,
			PublicPrefixes:            publicPrefixes,
			LifecycleRules:            lifecycle,
			CorsOrigins:               corsOrigins,
			CacheControlMaxAgeSeconds: &cacheControlMaxAge,
			ManifestKey:               res.Name,
			GitRepositoryUUID:         resolvedGitRepoUUID,
			AutoCreateDefaultKey:      true,
		})
		if err != nil {
			return fmt.Errorf("create %s: %w", res.Target, err)
		}
		fmt.Printf("%s Created %s (%s, bucketName=%s)\n", manifest.Colorize("32", "✓"), res.Target, created.Bucket.UUID, created.Bucket.BucketName)
		if created.DefaultKey != nil {
			fmt.Println("  Default S3 credentials (save to cachesail.secrets.yaml — shown once):")
			for _, line := range strings.Split(created.DefaultKey.EnvSnippet, "\n") {
				fmt.Printf("    %s\n", line)
			}
		}
		return nil
	}

	if res.ExistingUUID != nil {
		manifestKey := res.Name
		req := api.UpdateStorageBucketRequest{
			PublicAccess:              &publicAccess,
			PublicPrefixes:            &publicPrefixes,
			LifecycleRules:            &lifecycle,
			CorsOrigins:               &corsOrigins,
			CacheControlMaxAgeSeconds: &cacheControlMaxAge,
			ManifestKey:               &manifestKey,
		}
		if resolvedGitRepoUUID != "" {
			req.GitRepositoryUUID = &resolvedGitRepoUUID
		}
		updated, err := client.UpdateBucket(ctx, orgUUID, *res.ExistingUUID, req)
		if err != nil {
			return fmt.Errorf("update %s: %w", res.Target, err)
		}
		fmt.Printf("%s Updated %s (%s, bucketName=%s)\n", manifest.Colorize("32", "✓"), res.Target, updated.Bucket.UUID, updated.Bucket.BucketName)
	}
	return nil
}

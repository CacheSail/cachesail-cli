package main

import (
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

func cmdDomains(args []string) error {
	if len(args) == 0 {
		return cmdDomainsList(nil)
	}
	switch args[0] {
	case "list", "ls":
		return cmdDomainsList(args[1:])
	case "attach":
		return cmdDomainsAttach(args[1:])
	case "detach":
		return cmdDomainsDetach(args[1:])
	case "-h", "--help", "help":
		printDomainsUsage()
		return nil
	default:
		return fmt.Errorf("unknown domains subcommand %q (expected list, attach, or detach)", args[0])
	}
}

func printDomainsUsage() {
	fmt.Print(`Manage and reassign organisation custom domains

Usage:
  cachesail domains list [--json]
  cachesail domains attach <hostname> --to <pod.name|site.name> [--primary] [--json]
  cachesail domains detach <hostname> [--json]
`)
}

func cmdDomainsList(args []string) error {
	fs := flag.NewFlagSet("domains list", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"json": true})); err != nil {
		return err
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, err := client.ListOrgDomains(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	if len(res.Domains) == 0 {
		fmt.Printf("No custom domains in %s.\n", creds.ActiveOrg.Slug)
		return nil
	}

	fmt.Printf("%-30s  %-22s  %-20s  %-10s  %-15s  %-7s  %s\n",
		"HOSTNAME", "TARGET", "STATUS", "SSL", "ROUTING", "PRIMARY", "UUID")
	for _, d := range res.Domains {
		target := "—"
		if d.TargetType != nil && d.TargetName != nil && *d.TargetName != "" {
			target = fmt.Sprintf("%s.%s", *d.TargetType, *d.TargetName)
		}
		primary := "no"
		if d.IsPrimary {
			primary = "yes"
		}
		fmt.Printf("%-30s  %-22s  %-20s  %-10s  %-15s  %-7s  %s\n",
			d.Hostname, target, d.Status, d.SSLStatus, d.RoutingProvider, primary, d.UUID)
	}
	fmt.Printf("\nTotal: %d/%d domain(s) (%d active)\n",
		res.Summary.TotalCount, res.Summary.MaxDomainsPerOrg, res.Summary.ActiveCount)
	return nil
}

func cmdDomainsAttach(args []string) error {
	fs := flag.NewFlagSet("domains attach", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	to := fs.String("to", "", "Target workload (pod.<name> or site.<name>)")
	primary := fs.Bool("primary", false, "Mark this domain as the primary domain on the target")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"primary": true, "json": true})); err != nil {
		return err
	}
	if fs.NArg() < 1 || strings.TrimSpace(*to) == "" {
		return errors.New("usage: cachesail domains attach <hostname> --to <pod.name|site.name> [--primary] [--json]")
	}

	hostname := strings.ToLower(strings.TrimSpace(fs.Arg(0)))
	targetRaw := strings.TrimSpace(*to)

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	domain, err := findOrgDomainByHostname(ctx, client, creds.ActiveOrg.UUID, hostname)
	if err != nil {
		return err
	}

	patchPayload, targetLabel, err := resolveDomainTargetPatch(ctx, client, creds.ActiveOrg.UUID, targetRaw)
	if err != nil {
		return err
	}
	if *primary {
		patchPayload["isPrimary"] = true
	}

	updated, err := client.UpdateOrgDomain(ctx, creds.ActiveOrg.UUID, domain.UUID, patchPayload)
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(updated)
	}

	fmt.Printf("Attached %s -> %s", updated.Hostname, targetLabel)
	if updated.IsPrimary {
		fmt.Print(" (primary)")
	}
	fmt.Println()
	return nil
}

func cmdDomainsDetach(args []string) error {
	fs := flag.NewFlagSet("domains detach", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	asJSON := fs.Bool("json", false, "Output raw JSON")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"json": true})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: cachesail domains detach <hostname> [--json]")
	}

	hostname := strings.ToLower(strings.TrimSpace(fs.Arg(0)))

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	domain, err := findOrgDomainByHostname(ctx, client, creds.ActiveOrg.UUID, hostname)
	if err != nil {
		return err
	}

	payload := map[string]any{
		"appUuid":  nil,
		"podUuid":  nil,
		"siteUuid": nil,
	}
	updated, err := client.UpdateOrgDomain(ctx, creds.ActiveOrg.UUID, domain.UUID, payload)
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(updated)
	}

	fmt.Printf("Detached %s (no target assigned)\n", updated.Hostname)
	return nil
}

func findOrgDomainByHostname(
	ctx context.Context,
	client *api.Client,
	orgUUID string,
	hostname string,
) (*api.OrgDomainPublicView, error) {
	list, err := client.ListOrgDomains(ctx, orgUUID)
	if err != nil {
		return nil, err
	}
	clean := strings.ToLower(strings.TrimSpace(hostname))
	for i := range list.Domains {
		if strings.ToLower(strings.TrimSpace(list.Domains[i].Hostname)) == clean {
			return &list.Domains[i], nil
		}
	}
	return nil, fmt.Errorf("custom domain %q not found in active organisation", clean)
}

func parseDomainTargetRef(raw string) (kind string, name string, err error) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return "", "", errors.New("target cannot be empty (expected pod.<name> or site.<name>)")
	}
	if strings.HasPrefix(clean, "pod.") {
		name = strings.TrimSpace(strings.TrimPrefix(clean, "pod."))
		if name == "" {
			return "", "", errors.New("pod name cannot be empty in --to pod.<name>")
		}
		return "pod", name, nil
	}
	if strings.HasPrefix(clean, "site.") {
		name = strings.TrimSpace(strings.TrimPrefix(clean, "site."))
		if name == "" {
			return "", "", errors.New("site name cannot be empty in --to site.<name>")
		}
		return "site", name, nil
	}
	if strings.Contains(clean, ".") {
		return "", "", fmt.Errorf("unsupported target %q (expected pod.<name> or site.<name>)", clean)
	}
	return "", clean, nil
}

func resolveDomainTargetPatch(
	ctx context.Context,
	client *api.Client,
	orgUUID string,
	targetRaw string,
) (map[string]any, string, error) {
	kind, name, err := parseDomainTargetRef(targetRaw)
	if err != nil {
		return nil, "", err
	}

	var matchedPod *api.PodPublicView
	var matchedSite *api.SitePublicView

	if kind == "" || kind == "pod" {
		pods, err := client.ListPods(ctx, orgUUID)
		if err != nil {
			return nil, "", err
		}
		for i := range pods {
			if pods[i].Name == name || pods[i].UUID == name {
				matchedPod = &pods[i]
				break
			}
		}
	}
	if kind == "" || kind == "site" {
		sites, err := client.ListSites(ctx, orgUUID)
		if err != nil {
			return nil, "", err
		}
		for i := range sites {
			if sites[i].Name == name || sites[i].UUID == name {
				matchedSite = &sites[i]
				break
			}
		}
	}

	if kind == "pod" {
		if matchedPod == nil {
			return nil, "", fmt.Errorf("pod %q not found in active organisation", name)
		}
		return map[string]any{"podUuid": matchedPod.UUID}, "pod." + matchedPod.Name, nil
	}
	if kind == "site" {
		if matchedSite == nil {
			return nil, "", fmt.Errorf("site %q not found in active organisation", name)
		}
		return map[string]any{"siteUuid": matchedSite.UUID}, "site." + matchedSite.Name, nil
	}

	if matchedPod != nil && matchedSite != nil {
		return nil, "", fmt.Errorf("target %q matches both a Pod and a Site; specify pod.%s or site.%s", name, name, name)
	}
	if matchedPod != nil {
		return map[string]any{"podUuid": matchedPod.UUID}, "pod." + matchedPod.Name, nil
	}
	if matchedSite != nil {
		return map[string]any{"siteUuid": matchedSite.UUID}, "site." + matchedSite.Name, nil
	}
	return nil, "", fmt.Errorf("no Pod or Site named %q found in active organisation", name)
}

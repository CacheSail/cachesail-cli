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
	"github.com/cachesail/cachesail-cli/internal/manifest"
)

func cmdPrivateNetwork(args []string) error {
	if len(args) == 0 {
		return cmdPrivateNetworkPolicies([]string{"list"})
	}
	switch args[0] {
	case "policies", "policy":
		return cmdPrivateNetworkPolicies(args[1:])
	case "links", "link":
		return cmdPrivateNetworkLinks(args[1:])
	case "-h", "--help", "help":
		printPrivateNetworkUsage()
		return nil
	default:
		return fmt.Errorf("unknown private-network subcommand %q (expected policies or links)", args[0])
	}
}

func printPrivateNetworkUsage() {
	fmt.Print(`Manage CacheSail Private Network Policies & Links (aliases: net, network)

Usage:
  cachesail private-network policies list [--json]
  cachesail private-network policies create <name> [--description "..."] [--disabled]
  cachesail private-network policies enable <name-or-uuid>
  cachesail private-network policies disable <name-or-uuid>
  cachesail private-network policies delete <name-or-uuid> [--yes]

  cachesail private-network links list [--policy <name-or-uuid>] [--json]
  cachesail private-network links create --policy <name-or-uuid> --from <pods.name> --to <pods.name|databases.name> [--port <n>] [--no-auto-wake]
  cachesail private-network links delete <link-uuid> [--yes]
  cachesail private-network links resync <link-uuid>
`)
}

func cmdPrivateNetworkPolicies(args []string) error {
	if len(args) == 0 {
		return cmdPrivateNetworkPoliciesList(nil)
	}
	switch args[0] {
	case "list", "ls":
		return cmdPrivateNetworkPoliciesList(args[1:])
	case "create", "add":
		return cmdPrivateNetworkPoliciesCreate(args[1:])
	case "enable":
		return cmdPrivateNetworkPoliciesToggle(args[1:], true)
	case "disable":
		return cmdPrivateNetworkPoliciesToggle(args[1:], false)
	case "delete", "rm":
		return cmdPrivateNetworkPoliciesDelete(args[1:])
	case "-h", "--help", "help":
		printPrivateNetworkUsage()
		return nil
	default:
		return fmt.Errorf("unknown policies subcommand %q (expected list, create, enable, disable, or delete)", args[0])
	}
}

func cmdPrivateNetworkLinks(args []string) error {
	if len(args) == 0 {
		return cmdPrivateNetworkLinksList(nil)
	}
	switch args[0] {
	case "list", "ls":
		return cmdPrivateNetworkLinksList(args[1:])
	case "create", "add":
		return cmdPrivateNetworkLinksCreate(args[1:])
	case "delete", "rm":
		return cmdPrivateNetworkLinksDelete(args[1:])
	case "resync":
		return cmdPrivateNetworkLinksResync(args[1:])
	case "-h", "--help", "help":
		printPrivateNetworkUsage()
		return nil
	default:
		return fmt.Errorf("unknown links subcommand %q (expected list, create, delete, or resync)", args[0])
	}
}

func findPolicyByNameOrUUID(policies []api.PrivateAccessPolicyWithLinksView, selector string) (*api.PrivateAccessPolicyWithLinksView, error) {
	trimmed := strings.TrimSpace(selector)
	for i := range policies {
		p := &policies[i]
		if p.Policy.UUID == trimmed || strings.EqualFold(p.Policy.Name, trimmed) {
			return p, nil
		}
	}
	return nil, fmt.Errorf("private access policy %q not found", selector)
}

func cmdPrivateNetworkPoliciesList(args []string) error {
	fs := flag.NewFlagSet("private-network policies list", flag.ContinueOnError)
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

	items, err := client.ListPrivateNetworkPolicies(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	}
	if len(items) == 0 {
		fmt.Printf("No Private Access Policies in %s.\n", creds.ActiveOrg.Slug)
		return nil
	}
	fmt.Printf("%-36s  %-24s  %-9s  %-6s  %s\n", "UUID", "NAME", "STATUS", "LINKS", "DESCRIPTION")
	for _, item := range items {
		status := "enabled"
		if !item.Policy.IsEnabled {
			status = "disabled"
		}
		desc := "—"
		if strings.TrimSpace(item.Policy.Description) != "" {
			desc = item.Policy.Description
		}
		fmt.Printf("%-36s  %-24s  %-9s  %5d  %s\n", item.Policy.UUID, item.Policy.Name, status, len(item.Links), desc)
	}
	return nil
}

func cmdPrivateNetworkPoliciesCreate(args []string) error {
	fs := flag.NewFlagSet("private-network policies create", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	description := fs.String("description", "", "Optional policy description")
	disabled := fs.Bool("disabled", false, "Create policy in disabled state")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"disabled": true})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: cachesail private-network policies create <name> [--description \"...\"] [--disabled]")
	}
	name := strings.TrimSpace(fs.Arg(0))
	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var descPtr *string
	if strings.TrimSpace(*description) != "" {
		d := strings.TrimSpace(*description)
		descPtr = &d
	}
	created, err := client.CreatePrivateNetworkPolicy(ctx, creds.ActiveOrg.UUID, name, descPtr, !*disabled)
	if err != nil {
		return err
	}
	fmt.Printf("%s Created policy %q (%s)\n", manifest.Colorize("32", "✓"), created.Policy.Name, created.Policy.UUID)
	return nil
}

func cmdPrivateNetworkPoliciesToggle(args []string, enable bool) error {
	fs := flag.NewFlagSet("private-network policies toggle", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: cachesail private-network policies <enable|disable> <name-or-uuid>")
	}
	selector := fs.Arg(0)
	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	policies, err := client.ListPrivateNetworkPolicies(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	found, err := findPolicyByNameOrUUID(policies, selector)
	if err != nil {
		return err
	}
	updated, err := client.UpdatePrivateNetworkPolicy(ctx, creds.ActiveOrg.UUID, found.Policy.UUID, nil, &enable)
	if err != nil {
		return err
	}
	state := "enabled"
	if !updated.Policy.IsEnabled {
		state = "disabled"
	}
	fmt.Printf("%s Policy %q is now %s\n", manifest.Colorize("32", "✓"), updated.Policy.Name, state)
	return nil
}

func cmdPrivateNetworkPoliciesDelete(args []string) error {
	fs := flag.NewFlagSet("private-network policies delete", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	yes := fs.Bool("yes", false, "Skip confirmation prompt")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"yes": true})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: cachesail private-network policies delete <name-or-uuid> [--yes]")
	}
	selector := fs.Arg(0)
	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	policies, err := client.ListPrivateNetworkPolicies(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	found, err := findPolicyByNameOrUUID(policies, selector)
	if err != nil {
		return err
	}
	if !*yes {
		fmt.Printf("Delete Private Access Policy %q (%d link(s))? [y/N]: ", found.Policy.Name, len(found.Links))
		reader := bufio.NewReader(os.Stdin)
		answer, _ := reader.ReadString('\n')
		answer = strings.ToLower(strings.TrimSpace(answer))
		if answer != "y" && answer != "yes" {
			fmt.Println("Cancelled.")
			return nil
		}
	}
	if err := client.DeletePrivateNetworkPolicy(ctx, creds.ActiveOrg.UUID, found.Policy.UUID); err != nil {
		return err
	}
	fmt.Printf("%s Deleted policy %q (%s)\n", manifest.Colorize("32", "✓"), found.Policy.Name, found.Policy.UUID)
	return nil
}

func cmdPrivateNetworkLinksList(args []string) error {
	fs := flag.NewFlagSet("private-network links list", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	policyFilter := fs.String("policy", "", "Filter by policy name or UUID")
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

	policies, err := client.ListPrivateNetworkPolicies(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	var links []api.PrivateAccessLinkView
	for _, p := range policies {
		if *policyFilter != "" && p.Policy.UUID != *policyFilter && !strings.EqualFold(p.Policy.Name, *policyFilter) {
			continue
		}
		links = append(links, p.Links...)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(links)
	}
	if len(links) == 0 {
		fmt.Printf("No Private Access Links in %s.\n", creds.ActiveOrg.Slug)
		return nil
	}
	fmt.Printf("%-36s  %-16s  %-22s  %-26s  %-7s  %-8s  %s\n", "UUID", "POLICY", "SOURCE", "TARGET", "PORT", "STATUS", "HOSTNAME")
	for _, l := range links {
		host := "—"
		if l.TargetPrivateHostname != nil && *l.TargetPrivateHostname != "" {
			host = *l.TargetPrivateHostname
		}
		fmt.Printf("%-36s  %-16s  %-22s  %-26s  %5d/%s  %-8s  %s\n",
			l.UUID,
			l.PolicyName,
			fmt.Sprintf("%s.%s", l.SourceKind, l.SourceName),
			fmt.Sprintf("%s.%s", l.TargetKind, l.TargetName),
			l.Port,
			l.Protocol,
			l.SyncStatus,
			host,
		)
	}
	return nil
}

func cmdPrivateNetworkLinksCreate(args []string) error {
	fs := flag.NewFlagSet("private-network links create", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	policySelector := fs.String("policy", "", "Policy name or UUID")
	fromRef := fs.String("from", "", "Source Pod (pods.<name>)")
	toRef := fs.String("to", "", "Target Pod or Database (pods.<name> or databases.<name>)")
	portFlag := fs.Int("port", 0, "TCP port (required for pod targets)")
	noAutoWake := fs.Bool("no-auto-wake", false, "Disable auto-wake of target on source wake/deploy")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"no-auto-wake": true})); err != nil {
		return err
	}
	if strings.TrimSpace(*policySelector) == "" || strings.TrimSpace(*fromRef) == "" || strings.TrimSpace(*toRef) == "" {
		return errors.New("usage: cachesail private-network links create --policy <name-or-uuid> --from <pods.name> --to <pods.name|databases.name> [--port <n>] [--no-auto-wake]")
	}
	srcKind, srcName, _, err := manifest.ParsePrivateNetworkResourceRef(*fromRef)
	if err != nil || srcKind != "pod" {
		return fmt.Errorf("--from must be pods.<name> (got %q)", *fromRef)
	}
	dstKind, dstName, _, err := manifest.ParsePrivateNetworkResourceRef(*toRef)
	if err != nil {
		return fmt.Errorf("--to must be pods.<name> or databases.<name> (got %q)", *toRef)
	}
	if dstKind == "pod" && *portFlag <= 0 {
		return errors.New("--port is required when linking to a Pod")
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	policies, err := client.ListPrivateNetworkPolicies(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	policy, err := findPolicyByNameOrUUID(policies, *policySelector)
	if err != nil {
		return err
	}
	pods, err := client.ListPods(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	podUUIDByName := make(map[string]string, len(pods))
	for _, p := range pods {
		podUUIDByName[strings.ToLower(p.Name)] = p.UUID
	}
	sourceUUID, ok := podUUIDByName[srcName]
	if !ok {
		return fmt.Errorf("source pod %q not found in workspace", srcName)
	}

	var targetUUID string
	if dstKind == "pod" {
		targetUUID, ok = podUUIDByName[dstName]
		if !ok {
			return fmt.Errorf("target pod %q not found in workspace", dstName)
		}
	} else {
		dbs, err := client.ListManagedDatabases(ctx, creds.ActiveOrg.UUID)
		if err != nil {
			return err
		}
		for _, db := range dbs {
			if strings.EqualFold(db.Slug, dstName) {
				targetUUID = db.UUID
				break
			}
		}
		if targetUUID == "" {
			return fmt.Errorf("target database %q not found in workspace", dstName)
		}
	}

	autoWake := !*noAutoWake
	input := api.CreatePrivateNetworkLinkInput{
		SourceKind:     "pod",
		SourceUUID:     sourceUUID,
		TargetKind:     dstKind,
		TargetUUID:     targetUUID,
		AutoWakeTarget: &autoWake,
	}
	if *portFlag > 0 {
		p := *portFlag
		input.Port = &p
	}

	link, err := client.CreatePrivateNetworkLink(ctx, creds.ActiveOrg.UUID, policy.Policy.UUID, input)
	if err != nil {
		return err
	}
	host := ""
	if link.TargetPrivateHostname != nil {
		host = *link.TargetPrivateHostname
	}
	fmt.Printf("%s Created link %s (%s.%s -> %s.%s:%d, status=%s, host=%s)\n",
		manifest.Colorize("32", "✓"), link.UUID, link.SourceKind, link.SourceName, link.TargetKind, link.TargetName, link.Port, link.SyncStatus, host)
	return nil
}

func cmdPrivateNetworkLinksDelete(args []string) error {
	fs := flag.NewFlagSet("private-network links delete", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	yes := fs.Bool("yes", false, "Skip confirmation prompt")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"yes": true})); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: cachesail private-network links delete <link-uuid> [--yes]")
	}
	linkUUID := strings.TrimSpace(fs.Arg(0))
	if !*yes {
		fmt.Printf("Delete Private Access Link %s? [y/N]: ", linkUUID)
		reader := bufio.NewReader(os.Stdin)
		answer, _ := reader.ReadString('\n')
		answer = strings.ToLower(strings.TrimSpace(answer))
		if answer != "y" && answer != "yes" {
			fmt.Println("Cancelled.")
			return nil
		}
	}
	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := client.DeletePrivateNetworkLink(ctx, creds.ActiveOrg.UUID, linkUUID); err != nil {
		return err
	}
	fmt.Printf("%s Deleted link %s\n", manifest.Colorize("32", "✓"), linkUUID)
	return nil
}

func cmdPrivateNetworkLinksResync(args []string) error {
	fs := flag.NewFlagSet("private-network links resync", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: cachesail private-network links resync <link-uuid>")
	}
	linkUUID := strings.TrimSpace(fs.Arg(0))
	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	link, err := client.ResyncPrivateNetworkLink(ctx, creds.ActiveOrg.UUID, linkUUID)
	if err != nil {
		return err
	}
	fmt.Printf("%s Resynced link %s (status=%s)\n", manifest.Colorize("32", "✓"), link.UUID, link.SyncStatus)
	return nil
}

func applyPrivateNetworkPolicies(
	ctx context.Context,
	client *api.Client,
	orgUUID string,
	rawYAML []byte,
	resources []api.PlannedResourceItem,
) error {
	var pending []api.PlannedResourceItem
	for _, res := range resources {
		if res.Kind == "private_network_policy" && (res.Action == "create" || res.Action == "update") {
			pending = append(pending, res)
		}
	}
	if len(pending) == 0 {
		return nil
	}

	pods, err := client.ListPods(ctx, orgUUID)
	if err != nil {
		return fmt.Errorf("list pods for private_network reconciliation: %w", err)
	}
	podByName := make(map[string]api.PodPublicView, len(pods))
	for _, p := range pods {
		podByName[strings.ToLower(p.Name)] = p
	}

	var dbByName map[string]api.ManagedDatabaseSummaryView
	ensureDBs := func() (map[string]api.ManagedDatabaseSummaryView, error) {
		if dbByName != nil {
			return dbByName, nil
		}
		dbs, err := client.ListManagedDatabases(ctx, orgUUID)
		if err != nil {
			return nil, fmt.Errorf("list databases for private_network reconciliation: %w", err)
		}
		dbByName = make(map[string]api.ManagedDatabaseSummaryView, len(dbs))
		for _, db := range dbs {
			dbByName[strings.ToLower(db.Slug)] = db
		}
		return dbByName, nil
	}

	existingPolicies, err := client.ListPrivateNetworkPolicies(ctx, orgUUID)
	if err != nil {
		return fmt.Errorf("list private_network policies: %w", err)
	}
	existingByUUID := make(map[string]api.PrivateAccessPolicyWithLinksView, len(existingPolicies))
	for _, p := range existingPolicies {
		existingByUUID[p.Policy.UUID] = p
	}

	for _, res := range pending {
		spec, err := manifest.ExtractPrivateNetworkPolicySpec(rawYAML, res.Name)
		if err != nil {
			return err
		}

		var policyView *api.PrivateAccessPolicyWithLinksView
		if res.Action == "create" || res.ExistingUUID == nil {
			created, err := client.CreatePrivateNetworkPolicy(ctx, orgUUID, spec.Name, spec.Description, spec.Enabled)
			if err != nil {
				return fmt.Errorf("create %s: %w", res.Target, err)
			}
			policyView = created
			fmt.Printf("%s Created %s (%s)\n", manifest.Colorize("32", "✓"), res.Target, created.Policy.UUID)
		} else {
			desc := ""
			if spec.Description != nil {
				desc = *spec.Description
			}
			enabled := spec.Enabled
			updated, err := client.UpdatePrivateNetworkPolicy(ctx, orgUUID, *res.ExistingUUID, &desc, &enabled)
			if err != nil {
				return fmt.Errorf("update %s: %w", res.Target, err)
			}
			if prev, ok := existingByUUID[*res.ExistingUUID]; ok {
				updated.Links = prev.Links
			}
			policyView = updated
			fmt.Printf("%s Updated %s (%s)\n", manifest.Colorize("32", "✓"), res.Target, updated.Policy.UUID)
		}

		linkKey := func(srcKind, srcUUID, dstKind, dstUUID string, port int) string {
			return fmt.Sprintf("%s:%s|%s:%s|%d", srcKind, srcUUID, dstKind, dstUUID, port)
		}
		existingLinksByKey := make(map[string]api.PrivateAccessLinkView, len(policyView.Links))
		for _, l := range policyView.Links {
			existingLinksByKey[linkKey(l.SourceKind, l.SourceUUID, l.TargetKind, l.TargetUUID, l.Port)] = l
		}

		desiredKeys := make(map[string]bool, len(spec.Links))
		for _, desired := range spec.Links {
			srcPod, ok := podByName[desired.SourceName]
			if !ok {
				return fmt.Errorf("reconcile %s: source pod %q does not exist in workspace yet", res.Target, desired.SourceName)
			}
			var targetUUID string
			var resolvedPort int
			if desired.TargetKind == "pod" {
				dstPod, ok := podByName[desired.TargetName]
				if !ok {
					return fmt.Errorf("reconcile %s: target pod %q does not exist in workspace yet", res.Target, desired.TargetName)
				}
				targetUUID = dstPod.UUID
				if desired.Port == nil {
					return fmt.Errorf("reconcile %s: pod target %q requires port", res.Target, desired.TargetName)
				}
				resolvedPort = *desired.Port
			} else {
				dbs, err := ensureDBs()
				if err != nil {
					return err
				}
				db, ok := dbs[desired.TargetName]
				if !ok {
					return fmt.Errorf("reconcile %s: target database %q does not exist in workspace", res.Target, desired.TargetName)
				}
				targetUUID = db.UUID
				if desired.Port != nil {
					resolvedPort = *desired.Port
				} else {
					resolvedPort = db.Port
				}
			}

			key := linkKey("pod", srcPod.UUID, desired.TargetKind, targetUUID, resolvedPort)
			desiredKeys[key] = true
			if existingLink, exists := existingLinksByKey[key]; exists {
				if existingLink.AutoWakeTarget != desired.AutoWakeTarget {
					if _, err := client.UpdatePrivateNetworkLink(ctx, orgUUID, existingLink.UUID, desired.AutoWakeTarget); err != nil {
						return fmt.Errorf("update link %s in %s: %w", existingLink.UUID, res.Target, err)
					}
					fmt.Printf("  %s Updated link %s -> %s:%d (auto_wake=%v)\n",
						manifest.Colorize("33", "~"), desired.SourceName, desired.TargetName, resolvedPort, desired.AutoWakeTarget)
				}
				continue
			}

			autoWake := desired.AutoWakeTarget
			portCopy := resolvedPort
			createdLink, err := client.CreatePrivateNetworkLink(ctx, orgUUID, policyView.Policy.UUID, api.CreatePrivateNetworkLinkInput{
				SourceKind:     "pod",
				SourceUUID:     srcPod.UUID,
				TargetKind:     desired.TargetKind,
				TargetUUID:     targetUUID,
				Port:           &portCopy,
				AutoWakeTarget: &autoWake,
			})
			if err != nil {
				return fmt.Errorf("create link %s -> %s:%d in %s: %w", desired.SourceName, desired.TargetName, resolvedPort, res.Target, err)
			}
			fmt.Printf("  %s Linked pods.%s -> %ss.%s:%d (status=%s)\n",
				manifest.Colorize("32", "+"), desired.SourceName, desired.TargetKind, desired.TargetName, resolvedPort, createdLink.SyncStatus)
		}

		for key, existingLink := range existingLinksByKey {
			if desiredKeys[key] {
				continue
			}
			if err := client.DeletePrivateNetworkLink(ctx, orgUUID, existingLink.UUID); err != nil {
				return fmt.Errorf("remove link %s from %s: %w", existingLink.UUID, res.Target, err)
			}
			fmt.Printf("  %s Removed link %s.%s -> %s.%s:%d\n",
				manifest.Colorize("31", "-"), existingLink.SourceKind, existingLink.SourceName, existingLink.TargetKind, existingLink.TargetName, existingLink.Port)
		}
	}
	return nil
}

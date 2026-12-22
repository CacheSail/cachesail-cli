package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/cachesail/cachesail-cli/internal/api"
	"github.com/cachesail/cachesail-cli/internal/manifest"
)

func cmdSecrets(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cachesail secrets <validate|push|list|pull> [flags]")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "validate":
		return cmdSecretsValidate(rest)
	case "push":
		return cmdSecretsPush(rest)
	case "list":
		return cmdSecretsList(rest)
	case "pull":
		return cmdSecretsPull(rest)
	default:
		return fmt.Errorf("unknown secrets subcommand %q (expected validate, push, list, or pull)", sub)
	}
}

func cmdSecretsValidate(args []string) error {
	fs := flag.NewFlagSet("secrets validate", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	filePath := fs.String("f", "cachesail.secrets.yaml", "Path to cachesail.secrets.yaml")
	manifestPath := fs.String("manifest", "cachesail.yaml", "Optional cachesail.yaml to cross-check bindings")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	rawSecrets, err := os.ReadFile(*filePath)
	if err != nil {
		return fmt.Errorf("read %s: %w", *filePath, err)
	}

	var expectedOrg string
	if _, creds, _, err := loadOptionalClient(*apiURL); err == nil && creds != nil {
		expectedOrg = creds.ActiveOrg.Slug
	}

	var rawManifest []byte
	if mBytes, mErr := os.ReadFile(*manifestPath); mErr == nil {
		rawManifest = mBytes
	}

	report, err := manifest.ValidateLocalSecretsFile(rawSecrets, expectedOrg, rawManifest)
	if err != nil {
		return err
	}

	if len(report.MissingFromRef) > 0 {
		fmt.Printf("%s %s is missing secrets referenced by %s:\n",
			manifest.Colorize("31", "✗"), *filePath, *manifestPath)
		for _, ref := range report.MissingFromRef {
			fmt.Printf("  - %s\n", ref)
		}
		return errors.New("missing referenced secrets")
	}

	fmt.Printf("%s %s is valid (org=%s, %d group(s), %d secret(s)).\n",
		manifest.Colorize("32", "✓"), *filePath, report.Org, report.GroupCount, report.SecretCount)
	if len(report.UnusedRefs) > 0 {
		fmt.Printf("  Note: %d key(s) in %s are not referenced by %s (%s).\n",
			len(report.UnusedRefs), *filePath, *manifestPath, strings.Join(report.UnusedRefs, ", "))
	}
	return nil
}

func cmdSecretsPush(args []string) error {
	fs := flag.NewFlagSet("secrets push", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	filePath := fs.String("f", "cachesail.secrets.yaml", "Path to cachesail.secrets.yaml")
	allowTracked := fs.Bool("allow-tracked", false, "Allow pushing even if file is tracked by Git (NOT recommended)")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"allow-tracked": true})); err != nil {
		return err
	}

	if !*allowTracked {
		tracked, err := manifest.IsGitTracked(*filePath)
		if err != nil {
			return err
		}
		if tracked {
			return fmt.Errorf("refusing to push: %s is tracked by Git! Add it to .gitignore and run `git rm --cached %s` first",
				*filePath, *filePath)
		}
	}

	rawSecrets, err := os.ReadFile(*filePath)
	if err != nil {
		return fmt.Errorf("read %s: %w", *filePath, err)
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}

	if _, err := manifest.ValidateLocalSecretsFile(rawSecrets, creds.ActiveOrg.Slug, nil); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	res, err := client.BulkImportOrgSecrets(ctx, creds.ActiveOrg.UUID, api.BulkImportOrgSecretsRequest{
		YAML: string(rawSecrets),
	})
	if err != nil {
		return err
	}

	fmt.Printf("%s Encrypted and pushed %d secret(s) across %d group(s) [%s] to %s.\n",
		manifest.Colorize("32", "✓"), res.ImportedCount, len(res.Groups), strings.Join(res.Groups, ", "), creds.ActiveOrg.Slug)
	return nil
}

func cmdSecretsList(args []string) error {
	fs := flag.NewFlagSet("secrets list", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	groupName := fs.String("group", "", "Optional secret group filter")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, err := client.ListOrgSecrets(ctx, creds.ActiveOrg.UUID, *groupName)
	if err != nil {
		return err
	}
	if len(res.Secrets) == 0 {
		fmt.Printf("No secrets stored in %s.\n", res.OrgSlug)
		return nil
	}

	fmt.Printf("%-24s %-28s %-8s %s\n", "GROUP", "KEY", "VERSION", "UPDATED")
	for _, s := range res.Secrets {
		fmt.Printf("%-24s %-28s v%-7d %s\n", s.GroupName, s.KeyName, s.Version, s.UpdatedAt)
	}
	return nil
}

func cmdSecretsPull(args []string) error {
	fs := flag.NewFlagSet("secrets pull", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	outPath := fs.String("o", "cachesail.secrets.yaml", "Output path for cachesail.secrets.yaml")
	groupName := fs.String("group", "", "Optional group name to export")
	force := fs.Bool("force", false, "Overwrite existing output file")
	allowTracked := fs.Bool("allow-tracked", false, "Allow writing to a Git-tracked path (NOT recommended)")
	boolFlags := map[string]bool{"force": true, "allow-tracked": true}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}

	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			return fmt.Errorf("%s already exists; pass --force to overwrite", *outPath)
		}
	}

	if !*allowTracked {
		tracked, err := manifest.IsGitTracked(*outPath)
		if err != nil {
			return err
		}
		if tracked {
			return fmt.Errorf("refusing to write secrets to Git-tracked file %s; add it to .gitignore first", *outPath)
		}
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var groups []string
	if strings.TrimSpace(*groupName) != "" {
		groups = []string{strings.TrimSpace(*groupName)}
	}

	res, err := client.ExportOrgSecrets(ctx, creds.ActiveOrg.UUID, groups)
	if err != nil {
		return err
	}

	if err := manifest.WriteSecretFile(*outPath, []byte(res.YAML)); err != nil {
		return err
	}

	fmt.Printf("%s Pulled %d secret(s) (%d group(s)) from %s into %s (mode 0600).\n",
		manifest.Colorize("32", "✓"), res.SecretCount, res.GroupCount, res.OrgSlug, *outPath)
	return nil
}

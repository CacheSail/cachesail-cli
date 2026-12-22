package main

import (
	"bufio"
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

func cmdRepos(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return cmdReposList(args)
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "list":
		return cmdReposList(rest)
	case "add":
		return cmdReposAdd(rest)
	case "verify":
		return cmdReposVerify(rest)
	case "rotate-key":
		return cmdReposRotateKey(rest)
	case "delete":
		return cmdReposDelete(rest)
	default:
		return fmt.Errorf("unknown repos subcommand %q (expected list, add, verify, rotate-key, or delete)", sub)
	}
}

func cmdReposList(args []string) error {
	fs := flag.NewFlagSet("repos", flag.ContinueOnError)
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

	repos, err := client.ListOrgGitRepositories(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	if len(repos) == 0 {
		fmt.Printf("No connected Git repositories in %s.\n", creds.ActiveOrg.Slug)
		return nil
	}

	fmt.Printf("%-20s %-12s %-10s %-10s %s\n", "NAME", "AUTH", "BRANCH", "VERIFIED", "URL")
	for _, r := range repos {
		verified := "no"
		if r.LastVerifiedAt != nil && *r.LastVerifiedAt != "" {
			verified = "yes"
		}
		fmt.Printf("%-20s %-12s %-10s %-10s %s\n", r.Name, r.AuthMode, r.DefaultBranch, verified, r.RepoURL)
	}
	return nil
}

func resolveOrgRepo(ctx context.Context, client *api.Client, orgUUID, ref string) (*api.OrgGitRepositoryPublicView, error) {
	repos, err := client.ListOrgGitRepositories(ctx, orgUUID)
	if err != nil {
		return nil, err
	}
	for i := range repos {
		if repos[i].UUID == ref || strings.EqualFold(repos[i].Name, ref) {
			return &repos[i], nil
		}
	}
	return nil, fmt.Errorf("connected Git repository %q not found in active workspace", ref)
}

func verifyAndPrintRepo(ctx context.Context, client *api.Client, orgUUID string, repo *api.OrgGitRepositoryPublicView) error {
	res, err := client.VerifyOrgGitRepository(ctx, orgUUID, repo.UUID)
	if err != nil {
		return err
	}
	if !res.Reachable {
		msg := "repository is not reachable"
		if res.ErrorMessage != nil && *res.ErrorMessage != "" {
			msg = *res.ErrorMessage
		}
		return fmt.Errorf("verification failed for %s: %s", repo.Name, msg)
	}
	sha := "HEAD"
	if res.ResolvedHeadSha != nil && len(*res.ResolvedHeadSha) >= 7 {
		sha = (*res.ResolvedHeadSha)[:7]
	}
	fmt.Printf("%s Verified %s (branch=%s, HEAD=%s)\n", manifest.Colorize("32", "✓"), repo.Name, repo.DefaultBranch, sha)
	return nil
}

func cmdReposAdd(args []string) error {
	fs := flag.NewFlagSet("repos add", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	repoURL := fs.String("url", "", "Git repository URL (e.g. git@github.com:org/repo.git)")
	branch := fs.String("branch", "main", "Default branch")
	authMode := fs.String("auth", "deploy_key", "Auth mode: deploy_key or public")
	noVerify := fs.Bool("no-verify", false, "Create repository without running verification immediately")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"no-verify": true})); err != nil {
		return err
	}

	rest := fs.Args()
	if len(rest) == 0 || strings.TrimSpace(*repoURL) == "" {
		return errors.New("usage: cachesail repos add <name> --url <git-url> [--branch main] [--auth deploy_key|public] [--no-verify]")
	}
	name := strings.TrimSpace(rest[0])

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	repo, err := client.CreateOrgGitRepository(ctx, creds.ActiveOrg.UUID, api.CreateOrgGitRepositoryRequest{
		Name:          name,
		RepoURL:       strings.TrimSpace(*repoURL),
		DefaultBranch: strings.TrimSpace(*branch),
		AuthMode:      strings.TrimSpace(*authMode),
	})
	if err != nil {
		return err
	}

	fmt.Printf("%s Connected Git repository %s (%s, auth=%s)\n",
		manifest.Colorize("32", "✓"), repo.Name, repo.UUID, repo.AuthMode)

	if repo.DeployKeyPublic != nil && *repo.DeployKeyPublic != "" {
		fmt.Println("\nAdd this read-only Deploy Key to your Git provider (e.g. GitHub -> Settings -> Deploy keys):")
		fmt.Println("")
		fmt.Println("  " + *repo.DeployKeyPublic)
		fmt.Println("")
		if *noVerify {
			fmt.Printf("Run `cachesail repos verify %s` once the key is added.\n", repo.Name)
			return nil
		}
		fmt.Print("Press Enter once you have added the Deploy Key to verify (or Ctrl-C to verify later): ")
		reader := bufio.NewReader(os.Stdin)
		_, _ = reader.ReadString('\n')
	} else if *noVerify {
		return nil
	}

	vCtx, vCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer vCancel()
	return verifyAndPrintRepo(vCtx, client, creds.ActiveOrg.UUID, repo)
}

func cmdReposVerify(args []string) error {
	fs := flag.NewFlagSet("repos verify", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("usage: cachesail repos verify <name-or-uuid>")
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	repo, err := resolveOrgRepo(ctx, client, creds.ActiveOrg.UUID, rest[0])
	if err != nil {
		return err
	}
	return verifyAndPrintRepo(ctx, client, creds.ActiveOrg.UUID, repo)
}

func cmdReposRotateKey(args []string) error {
	fs := flag.NewFlagSet("repos rotate-key", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	noVerify := fs.Bool("no-verify", false, "Rotate key without prompting to verify immediately")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"no-verify": true})); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("usage: cachesail repos rotate-key <name-or-uuid> [--no-verify]")
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	repo, err := resolveOrgRepo(ctx, client, creds.ActiveOrg.UUID, rest[0])
	if err != nil {
		return err
	}
	rotated, err := client.RotateOrgGitRepositoryKey(ctx, creds.ActiveOrg.UUID, repo.UUID)
	if err != nil {
		return err
	}

	fmt.Printf("%s Rotated Deploy Key for %s.\n", manifest.Colorize("32", "✓"), rotated.Name)
	if rotated.DeployKeyPublic != nil && *rotated.DeployKeyPublic != "" {
		fmt.Println("\nUpdate the Deploy Key on your Git provider with:")
		fmt.Println("")
		fmt.Println("  " + *rotated.DeployKeyPublic)
		fmt.Println("")
		if !*noVerify {
			fmt.Print("Press Enter once updated to verify (or Ctrl-C to verify later): ")
			reader := bufio.NewReader(os.Stdin)
			_, _ = reader.ReadString('\n')
			return verifyAndPrintRepo(ctx, client, creds.ActiveOrg.UUID, rotated)
		}
	}
	return nil
}

func cmdReposDelete(args []string) error {
	fs := flag.NewFlagSet("repos delete", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	autoApprove := fs.Bool("auto-approve", false, "Skip interactive confirmation")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"auto-approve": true})); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("usage: cachesail repos delete <name-or-uuid> [--auto-approve]")
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	repo, err := resolveOrgRepo(ctx, client, creds.ActiveOrg.UUID, rest[0])
	if err != nil {
		return err
	}

	if !*autoApprove {
		fmt.Printf("Delete connected Git repository %s (%s)? [y/N]: ", repo.Name, repo.RepoURL)
		reader := bufio.NewReader(os.Stdin)
		ans, _ := reader.ReadString('\n')
		ans = strings.ToLower(strings.TrimSpace(ans))
		if ans != "y" && ans != "yes" {
			fmt.Println("Cancelled.")
			return nil
		}
	}

	if err := client.DeleteOrgGitRepository(ctx, creds.ActiveOrg.UUID, repo.UUID); err != nil {
		return err
	}
	fmt.Printf("%s Deleted Git repository %s.\n", manifest.Colorize("32", "✓"), repo.Name)
	return nil
}

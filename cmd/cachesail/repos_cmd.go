package main

import (
	"context"
	"flag"
	"fmt"
	"time"
)

func cmdRepos(args []string) error {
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

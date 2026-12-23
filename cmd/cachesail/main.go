package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cachesail/cachesail-cli/internal/api"
	"github.com/cachesail/cachesail-cli/internal/config"
	"github.com/cachesail/cachesail-cli/internal/shell"
	"github.com/cachesail/cachesail-cli/internal/tunnel"
)

var (
	version = "dev"
	commit  = "local"
)

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return 0
	}
	if args[0] == "--version" || args[0] == "-v" || args[0] == "version" {
		fmt.Printf("cachesail %s (%s/%s, commit %s)\n", version, runtime.GOOS, runtime.GOARCH, commit)
		return 0
	}

	subcmd := args[0]
	rest := args[1:]

	var err error
	switch subcmd {
	case "login":
		err = cmdLogin(rest)
	case "logout":
		err = cmdLogout(rest)
	case "whoami":
		err = cmdWhoami(rest)
	case "orgs":
		err = cmdOrgs(rest)
	case "org":
		err = cmdOrg(rest)
	case "apps":
		err = cmdApps(rest)
	case "services":
		err = cmdServices(rest)
	case "tunnel":
		err = cmdTunnel(rest)
	case "shell":
		code, sErr := cmdShell(rest)
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", sErr)
			if code == 0 {
				return 1
			}
		}
		return code
	case "validate":
		err = cmdValidate(rest)
	case "drift":
		return cmdDrift(rest)
	case "plan":
		err = cmdPlan(rest)
	case "apply":
		err = cmdApply(rest)
	case "pull":
		err = cmdPull(rest)
	case "deploy":
		err = cmdDeploy(rest)
	case "delete":
		err = cmdDelete(rest)
	case "pods":
		err = cmdPods(rest)
	case "sites":
		err = cmdSites(rest)
	case "repos":
		err = cmdRepos(rest)
	case "secrets":
		err = cmdSecrets(rest)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command %q.\n\n", subcmd)
		printUsage()
		return 2
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage() {
	fmt.Print(`CacheSail CLI — zero-key access to your deployed containers & databases

Usage:
  cachesail <command> [arguments] [flags]

Commands:
  login                             Sign in via browser device code (~/.cachesail/credentials.json)
  logout                            Revoke active CLI session and remove local credentials
  whoami                            Show active user, role, and organisation
  orgs                              List organisations your account belongs to
  org use <slug-or-uuid>            Switch the active CLI organisation

Declarative Pods, Sites & Secrets:
  validate [-f cachesail.yaml]      Validate manifest, secrets, and Git repo readiness
  drift [-f cachesail.yaml]         Check for local/remote/live drift (exit 0 clean, 2 drift)
  plan [-f cachesail.yaml]          Show field-level diff & warnings before applying
  apply [-f cachesail.yaml]         Persist targeted/changed resources (--deploy to roll out)
  pull [-o cachesail.yaml]          Download canonical remote state into cachesail.yaml
  deploy <pod.name|site.name>       Deploy a target (blocks if drifted or missing secrets)
  delete <pod.name|site.name>       Decommission a Pod or Site (async VM/disk/CDN cleanup)
  pods                              List Pods in the active organisation
  sites                             List Sites in the active organisation
  repos [list|add|verify|rotate-key|delete]
                                    Connect, verify, rotate keys, or remove Git repositories
  secrets <validate|push|list|pull> Manage Workspace Secrets (cachesail.secrets.yaml)

Legacy Lane Access:
  apps                              List legacy applications in the active organisation
  services <app>                    Inspect services & ports discovered for an application
  tunnel <app> --service <svc>      Forward a local TCP port (e.g. 127.0.0.1:5432) to a container
  shell <app> --service <svc>       Open an interactive PTY shell inside a running container
  version                           Print CLI version

Examples:
  cachesail login
  cachesail validate
  cachesail plan --target pod.api
  cachesail apply --target pod.api --deploy
  cachesail secrets push -f cachesail.secrets.yaml
  cachesail deploy pod.api

Environment:
  CACHESAIL_API_URL                 Override Control Plane API URL (default: https://api.cachesail.com)
`)
}

func loadOptionalClient(flagAPIURL string) (*api.Client, *config.Credentials, string, error) {
	credsPath, err := config.DefaultCredentialsPath()
	if err != nil {
		return nil, nil, "", err
	}
	creds, err := config.LoadCredentials(credsPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, nil, credsPath, err
	}
	baseURL := config.ResolveAPIBaseURL(flagAPIURL, creds)
	return api.NewClient(baseURL, credsPath, creds), creds, credsPath, nil
}

func requireAuthenticatedClient(flagAPIURL string) (*api.Client, *config.Credentials, error) {
	client, creds, _, err := loadOptionalClient(flagAPIURL)
	if err != nil {
		return nil, nil, err
	}
	if creds == nil {
		return nil, nil, errors.New("not logged in; run `cachesail login`")
	}
	return client, creds, nil
}

func cmdLogin(args []string) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	noBrowser := fs.Bool("no-browser", false, "Print verification URL instead of launching browser automatically")
	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"no-browser": true})); err != nil {
		return err
	}

	client, _, credsPath, err := loadOptionalClient(*apiURL)
	if err != nil {
		return err
	}

	hostName, _ := os.Hostname()
	clientName := fmt.Sprintf("%s (%s/%s)", hostName, runtime.GOOS, runtime.GOARCH)
	if strings.TrimSpace(hostName) == "" {
		clientName = fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	device, err := client.StartDeviceAuth(ctx, clientName)
	if err != nil {
		return err
	}

	fmt.Printf("\nVerification code: %s\n", device.UserCode)
	fmt.Printf("Approve in browser: %s\n\n", device.VerificationURLComplete)

	if !*noBrowser {
		if openErr := openBrowser(device.VerificationURLComplete); openErr != nil {
			fmt.Fprintf(os.Stderr, "Note: could not open browser automatically (%v). Open the URL above manually.\n", openErr)
		} else {
			fmt.Println("Opened verification URL in your default browser.")
		}
	}

	interval := time.Duration(device.IntervalSeconds) * time.Second
	if interval < 2*time.Second {
		interval = 3 * time.Second
	}
	deadline := time.Now().Add(time.Duration(device.ExpiresInSeconds) * time.Second)
	fmt.Print("Waiting for browser approval...")

	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			fmt.Println("")
			return errors.New("login cancelled")
		case <-time.After(interval):
		}

		res, err := client.PollDeviceToken(ctx, device.DeviceCode)
		if err != nil {
			fmt.Println("")
			return err
		}
		if res.Status == "approved" {
			saved, err := client.SaveTokens(res)
			if err != nil {
				fmt.Println("")
				return err
			}
			fmt.Printf("\n\nSigned in as %s\n", saved.UserEmail)
			fmt.Printf("Active org:  %s (%s, role=%s)\n", saved.ActiveOrg.Name, saved.ActiveOrg.Slug, saved.ActiveOrg.Role)
			fmt.Printf("Credentials: %s (chmod 0600)\n", credsPath)
			return nil
		}
		if res.RetryAfterSec > 0 {
			interval = time.Duration(res.RetryAfterSec) * time.Second
		}
		fmt.Print(".")
	}

	fmt.Println("")
	return errors.New("CLI verification timed out; run `cachesail login` again")
}

func cmdLogout(args []string) error {
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	client, _, credsPath, err := loadOptionalClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := client.Logout(ctx); err != nil {
		return err
	}
	fmt.Printf("Signed out cleanly (removed %s).\n", credsPath)
	return nil
}

func cmdWhoami(args []string) error {
	fs := flag.NewFlagSet("whoami", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	client, _, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	account, err := client.GetMe(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("User:         %s (%s)\n", account.User.Email, account.User.DisplayName)
	fmt.Printf("Active Org:   %s (%s)\n", account.ActiveOrg.Name, account.ActiveOrg.Slug)
	fmt.Printf("Org Role:     %s\n", account.ActiveMembership.Role)
	fmt.Printf("User UUID:    %s\n", account.User.UUID)
	fmt.Printf("Org UUID:     %s\n", account.ActiveOrg.UUID)
	return nil
}

func cmdOrgs(args []string) error {
	fs := flag.NewFlagSet("orgs", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}

	client, _, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	account, err := client.GetMe(ctx)
	if err != nil {
		return err
	}

	fmt.Printf("%-2s %-28s %-24s %-10s %s\n", "", "SLUG", "NAME", "ROLE", "UUID")
	for _, m := range account.Organisations {
		marker := ""
		if m.Org.UUID == account.ActiveOrg.UUID {
			marker = "*"
		}
		fmt.Printf("%-2s %-28s %-24s %-10s %s\n", marker, m.Org.Slug, truncate(m.Org.Name, 23), m.Role, m.Org.UUID)
	}
	return nil
}

func cmdOrg(args []string) error {
	if len(args) < 2 || args[0] != "use" {
		return errors.New("usage: cachesail org use <slug-or-uuid>")
	}
	fs := flag.NewFlagSet("org use", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	if err := fs.Parse(reorderFlagsFirst(args[1:], nil)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: cachesail org use <slug-or-uuid>")
	}
	target := strings.TrimSpace(fs.Arg(0))

	client, _, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	account, err := client.GetMe(ctx)
	if err != nil {
		return err
	}
	var matchedUUID string
	for _, m := range account.Organisations {
		if strings.EqualFold(m.Org.Slug, target) || strings.EqualFold(m.Org.UUID, target) || strings.EqualFold(m.Org.Name, target) {
			matchedUUID = m.Org.UUID
			break
		}
	}
	if matchedUUID == "" {
		return fmt.Errorf("organisation %q not found on your account", target)
	}

	updated, err := client.SwitchOrg(ctx, matchedUUID)
	if err != nil {
		return err
	}
	fmt.Printf("Switched active organisation to %s (%s, role=%s)\n", updated.ActiveOrg.Name, updated.ActiveOrg.Slug, updated.ActiveOrg.Role)
	return nil
}

func cmdApps(args []string) error {
	fs := flag.NewFlagSet("apps", flag.ContinueOnError)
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

	apps, err := client.ListApps(ctx, creds.ActiveOrg.UUID)
	if err != nil {
		return err
	}
	if len(apps) == 0 {
		fmt.Printf("No applications found in organisation %s.\n", creds.ActiveOrg.Slug)
		return nil
	}

	fmt.Printf("%-26s %-20s %-12s %-20s %s\n", "SLUG", "NAME", "STATUS", "REGION", "UUID")
	for _, app := range apps {
		fmt.Printf("%-26s %-20s %-12s %-20s %s\n", app.Slug, truncate(app.Name, 19), app.Status, app.Region, app.UUID)
	}
	return nil
}

func cmdServices(args []string) error {
	fs := flag.NewFlagSet("services", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	if err := fs.Parse(reorderFlagsFirst(args, nil)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: cachesail services <app>")
	}
	appSelector := fs.Arg(0)

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	app, err := client.ResolveApp(ctx, creds.ActiveOrg.UUID, appSelector)
	if err != nil {
		return err
	}
	topo, err := client.GetAppTopology(ctx, creds.ActiveOrg.UUID, app.UUID)
	if err != nil {
		return err
	}

	fmt.Printf("App:     %s (%s)\n", app.Name, app.Slug)
	fmt.Printf("Runtime: %s (status=%s)\n\n", topo.RuntimeKind, topo.RuntimeStatus)
	if len(topo.Services) == 0 {
		fmt.Println("No services discovered yet (deploy or evaluate the app first).")
		return nil
	}

	fmt.Printf("%-22s %-16s %-16s %-14s %s\n", "SERVICE", "ROLE", "PORTS", "HEALTH", "EXPOSURE")
	for _, svc := range topo.Services {
		portParts := make([]string, 0, len(svc.Ports))
		for _, p := range svc.Ports {
			portParts = append(portParts, strconv.Itoa(p))
		}
		if len(portParts) == 0 && svc.EntryPort != nil {
			portParts = append(portParts, strconv.Itoa(*svc.EntryPort))
		}
		portsStr := strings.Join(portParts, ",")
		if portsStr == "" {
			portsStr = "-"
		}
		fmt.Printf("%-22s %-16s %-16s %-14s %s\n", svc.ServiceName, svc.Role, portsStr, svc.HealthStatus, svc.Exposure)
	}
	return nil
}

func cmdTunnel(args []string) error {
	fs := flag.NewFlagSet("tunnel", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	service := fs.String("service", "", "Target container service name (e.g. postgres, redis, api)")
	localPort := fs.Int("port", 0, "Local port to listen on (defaults to remote service port)")
	remotePort := fs.Int("remote-port", 0, "Container TCP port to forward to (auto-detected if omitted)")
	bindHost := fs.String("bind", "127.0.0.1", "Local interface to bind")
	noWake := fs.Bool("no-wake", false, "Fail if the runtime VM is currently sleeping instead of waking it")

	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"no-wake": true})); err != nil {
		return err
	}
	if fs.NArg() < 1 || strings.TrimSpace(*service) == "" {
		return errors.New("usage: cachesail tunnel <pod|app> --service <name> [--port <localPort>] [--remote-port <port>]")
	}
	targetSelector := fs.Arg(0)
	targetService := strings.TrimSpace(*service)

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var (
		displayName        string
		resolvedRemotePort int
		pod                *api.PodPublicView
	)

	if strings.HasPrefix(targetSelector, "pod.") {
		pod, err = client.ResolvePod(ctx, creds.ActiveOrg.UUID, targetSelector)
		if err != nil {
			return err
		}
	} else {
		if resolvedPod, podErr := client.ResolvePod(ctx, creds.ActiveOrg.UUID, targetSelector); podErr == nil {
			pod = resolvedPod
		}
	}

	var app *api.AppView
	if pod != nil {
		displayName = pod.Name
		resolvedRemotePort, err = api.ResolvePodServiceRemotePort(pod, targetService, *remotePort)
		if err != nil {
			return err
		}
	} else {
		app, err = client.ResolveApp(ctx, creds.ActiveOrg.UUID, targetSelector)
		if err != nil {
			return err
		}
		displayName = app.Slug
		topo, topoErr := client.GetAppTopology(ctx, creds.ActiveOrg.UUID, app.UUID)
		if topoErr == nil && topo.RuntimeKind == "static_site" {
			return fmt.Errorf("app %s is a static site (static_gcs) and has no container runtime", app.Slug)
		}
		resolvedRemotePort, err = api.ResolveServiceRemotePort(topo, targetService, *remotePort)
		if err != nil {
			return err
		}
	}

	resolvedLocalPort := *localPort
	if resolvedLocalPort <= 0 {
		resolvedLocalPort = resolvedRemotePort
	}

	// Bind local port BEFORE minting the tunnel ticket or waking the VM.
	listener, err := tunnel.ListenLocal(*bindHost, resolvedLocalPort)
	if err != nil {
		return err
	}
	defer func() { _ = listener.Close() }()

	fmt.Printf("Requesting tunnel to %s/%s (port %d)...\n", displayName, targetService, resolvedRemotePort)
	req := api.CreateTunnelRequest{
		Mode:           "tcp",
		Service:        targetService,
		RemotePort:     &resolvedRemotePort,
		WakeIfSleeping: !*noWake,
	}
	var session *api.TunnelSessionResponse
	if pod != nil {
		session, err = client.CreatePodTunnel(ctx, creds.ActiveOrg.UUID, pod.UUID, req)
	} else {
		session, err = client.CreateLaneTunnel(ctx, creds.ActiveOrg.UUID, app.UUID, req)
	}
	if err != nil {
		return err
	}
	if session.WokeVM {
		fmt.Println("Woke standby runtime VM.")
	}

	return tunnel.Run(ctx, tunnel.Options{
		EdgeWsURL: session.EdgeWsURL,
		Ticket:    session.Ticket,
		Listener:  listener,
		OnReady: func(listenAddr string) {
			host, portStr, splitErr := net.SplitHostPort(listenAddr)
			if splitErr != nil {
				host = *bindHost
				portStr = strconv.Itoa(resolvedLocalPort)
			}
			fmt.Printf("\nTunnel open: %s -> %s / %s:%d\n", listenAddr, displayName, targetService, resolvedRemotePort)
			fmt.Printf("Connect pgAdmin, DBeaver, TablePlus, psql, or redis-cli to %s:%s\n", host, portStr)
			fmt.Printf("Idle timeout: %dm | Max session: %dm | Press Ctrl+C to close\n\n", session.IdleTimeoutSeconds/60, session.MaxDurationSeconds/60)
		},
	})
}

func cmdShell(args []string) (int, error) {
	fs := flag.NewFlagSet("shell", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	service := fs.String("service", "", "Target container service name (e.g. api, postgres, worker)")
	noWake := fs.Bool("no-wake", false, "Fail if the runtime VM is currently in standby instead of waking it")

	if err := fs.Parse(reorderFlagsFirst(args, map[string]bool{"no-wake": true})); err != nil {
		return 2, err
	}
	if fs.NArg() < 1 || strings.TrimSpace(*service) == "" {
		return 2, errors.New("usage: cachesail shell <pod|app> --service <name>")
	}
	targetSelector := fs.Arg(0)
	targetService := strings.TrimSpace(*service)

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return 1, err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()

	var pod *api.PodPublicView
	if strings.HasPrefix(targetSelector, "pod.") {
		pod, err = client.ResolvePod(ctx, creds.ActiveOrg.UUID, targetSelector)
		if err != nil {
			return 1, err
		}
	} else {
		if resolvedPod, podErr := client.ResolvePod(ctx, creds.ActiveOrg.UUID, targetSelector); podErr == nil {
			pod = resolvedPod
		}
	}

	var app *api.AppView
	displayName := ""
	if pod != nil {
		displayName = pod.Name
	} else {
		app, err = client.ResolveApp(ctx, creds.ActiveOrg.UUID, targetSelector)
		if err != nil {
			return 1, err
		}
		displayName = app.Slug
	}

	cols, rows := shell.InitialSize()
	fmt.Fprintf(os.Stderr, "Connecting interactive shell to %s/%s...\n", displayName, targetService)
	req := api.CreateTunnelRequest{
		Mode:           "shell",
		Service:        targetService,
		WakeIfSleeping: !*noWake,
		Cols:           cols,
		Rows:           rows,
	}
	var session *api.TunnelSessionResponse
	if pod != nil {
		session, err = client.CreatePodTunnel(ctx, creds.ActiveOrg.UUID, pod.UUID, req)
	} else {
		session, err = client.CreateLaneTunnel(ctx, creds.ActiveOrg.UUID, app.UUID, req)
	}
	if err != nil {
		return 1, err
	}
	if session.WokeVM {
		fmt.Fprintln(os.Stderr, "Woke standby runtime VM.")
	}

	return shell.Run(ctx, shell.Options{
		EdgeWsURL: session.EdgeWsURL,
		Ticket:    session.Ticket,
	})
}

// reorderFlagsFirst moves positional args after flags so `cachesail tunnel <app> --service postgres` parses naturally with flag.FlagSet.
func reorderFlagsFirst(args []string, boolFlags map[string]bool) []string {
	var flagsPart []string
	var posPart []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posPart = append(posPart, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			flagsPart = append(flagsPart, arg)
			name := strings.TrimLeft(arg, "-")
			if strings.Contains(name, "=") {
				continue
			}
			if !boolFlags[name] && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				i++
				flagsPart = append(flagsPart, args[i])
			}
			continue
		}
		posPart = append(posPart, arg)
	}
	return append(flagsPart, posPart...)
}

func openBrowser(rawURL string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", rawURL).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", rawURL).Start()
	default:
		return exec.Command("xdg-open", rawURL).Start()
	}
}

func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return s[:maxLen]
	}
	return s[:maxLen-3] + "..."
}

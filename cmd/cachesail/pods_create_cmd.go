package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/cachesail/cachesail-cli/internal/api"
	"github.com/cachesail/cachesail-cli/internal/manifest"
)

var (
	podNamePattern    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,47}$`)
	svcNamePattern    = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)
	secretEnvPattern  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	secretPathPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}/[A-Za-z_][A-Za-z0-9_]*$`)
)

type createPodOptions struct {
	Name          string
	Mode          string
	Region        string
	Tier          string
	DiskGB        int
	SleepAfter    string
	Visibility    string
	IngressPort   int
	Domains       []string
	ServiceName   string
	Image         string
	BuildContext  string
	Dockerfile    string
	GitRepo       string
	GitBranch     string
	Command       string
	Ports         []int
	Volumes       []string
	EnvVars       []string
	Secrets       []string
	HealthHTTP    string
	HealthTCP     int
	Logs          bool
	Metrics       bool
	Traces        bool
	BotWakeGuard  bool
	RouteAllow    bool
	Deploy        bool
	NoWait        bool
	AsJSON        bool
}

func printPodsUsage() {
	fmt.Print(`Manage Pods in the active organisation

Usage:
  cachesail pods [list]
  cachesail pods create <name> [flags]

Create Flags:
  --mode <stateless|stateful>        Pod mode (auto-inferred "stateful" if --volume or --disk-gb is set)
  --region <region>                  GCP region (default: australia-southeast1)
  --tier <micro|small|medium|large>  Compute tier (default: micro)
  --disk-gb <int>                    Persistent data disk size in GB (10..2000; defaults to 10 if --volume set)
  --sleep-after <dur>                Idle standby: never, 10m, 15m, 30m, 1h, 6h
  --visibility <private|public>      Network exposure (default: private)
  --ingress-port <port>              Public HTTP ingress port (required when --visibility public)
  --domain <host>                    Custom domain hostname (repeatable)
  --service <name>                   Service name (default: app)
  --image <ref>                      Pre-built container image (e.g. alpine:3.20, rabbitmq:3.13-alpine)
  --build-context <dir>              Build context directory in Git repo (alternative to --image)
  --dockerfile <path>                Optional Dockerfile path inside build context
  --git-repo <name-or-uuid>          Connected Git repository (for --build-context)
  --git-branch <branch>              Optional Git branch override
  --command <cmd>                    Optional container command string
  --port <int>                       Exposed container port (repeatable)
  --volume </abs/path>               Persistent volume mount (repeatable, e.g. /var/lib/rabbitmq)
  --env KEY=VALUE                    Environment variable (repeatable)
  --secret ENV=group/KEY             Workspace secret binding (repeatable)
  --health-http </path>              HTTP readiness probe path
  --health-tcp <port>                TCP readiness probe port
  --logs / --metrics / --traces      Enable observability pillars
  --bot-wake-guard / --route-allowlist
                                     Enable Edge Shield protections
  --deploy                           Deploy immediately after creating the Pod
  --no-wait                          Return immediately after triggering deploy
  --json                             Print JSON response
`)
}

func buildCreatePodRequest(opts createPodOptions, resolvedGitRepoUUID string) (api.CreatePodOrSiteRequest, error) {
	name := strings.TrimSpace(opts.Name)
	if !podNamePattern.MatchString(name) {
		return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid pod name %q: must match ^[a-z][a-z0-9-]{1,47}$", name)
	}

	serviceName := strings.TrimSpace(opts.ServiceName)
	if serviceName == "" {
		serviceName = "app"
	}
	if !svcNamePattern.MatchString(serviceName) {
		return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid service name %q: must match ^[a-z][a-z0-9_-]{0,47}$", serviceName)
	}

	hasImage := strings.TrimSpace(opts.Image) != ""
	hasBuild := strings.TrimSpace(opts.BuildContext) != ""
	if hasImage == hasBuild {
		return api.CreatePodOrSiteRequest{}, errors.New("specify either --image or --build-context (never both or neither)")
	}

	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		if len(opts.Volumes) > 0 || opts.DiskGB > 0 {
			mode = "stateful"
		} else {
			mode = "stateless"
		}
	}
	if mode != "stateless" && mode != "stateful" {
		return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid --mode %q (expected stateless or stateful)", mode)
	}

	diskGB := opts.DiskGB
	if mode == "stateful" {
		if len(opts.Volumes) == 0 {
			return api.CreatePodOrSiteRequest{}, errors.New("stateful Pods require at least one --volume mount (e.g. --volume /data)")
		}
		if diskGB == 0 {
			diskGB = 10
		}
		if diskGB < 10 || diskGB > 2000 {
			return api.CreatePodOrSiteRequest{}, fmt.Errorf("--disk-gb must be between 10 and 2000 (got %d)", diskGB)
		}
	} else if len(opts.Volumes) > 0 || diskGB > 0 {
		return api.CreatePodOrSiteRequest{}, errors.New("stateless Pods cannot declare --volume or --disk-gb")
	}

	region := strings.TrimSpace(opts.Region)
	if region == "" {
		region = "australia-southeast1"
	}
	tier := strings.ToLower(strings.TrimSpace(opts.Tier))
	if tier == "" {
		tier = "micro"
	}
	switch tier {
	case "micro", "small", "medium", "large":
	default:
		return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid --tier %q (expected micro, small, medium, or large)", tier)
	}

	visibility := strings.ToLower(strings.TrimSpace(opts.Visibility))
	if visibility == "" {
		visibility = "private"
	}
	if visibility != "private" && visibility != "public" {
		return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid --visibility %q (expected private or public)", visibility)
	}

	ports := make([]int, 0, len(opts.Ports)+1)
	seenPorts := make(map[int]bool)
	for _, p := range opts.Ports {
		if p < 1 || p > 65535 {
			return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid --port %d (must be 1..65535)", p)
		}
		if !seenPorts[p] {
			seenPorts[p] = true
			ports = append(ports, p)
		}
	}

	if visibility == "public" {
		if opts.IngressPort < 1 || opts.IngressPort > 65535 {
			return api.CreatePodOrSiteRequest{}, errors.New("public Pods require --ingress-port (1..65535)")
		}
		if !seenPorts[opts.IngressPort] {
			seenPorts[opts.IngressPort] = true
			ports = append(ports, opts.IngressPort)
		}
	} else if opts.IngressPort > 0 {
		return api.CreatePodOrSiteRequest{}, errors.New("--ingress-port is only valid when --visibility public")
	}

	svcSpec := map[string]any{}
	if hasImage {
		svcSpec["image"] = strings.TrimSpace(opts.Image)
	} else {
		buildSpec := map[string]any{
			"context": strings.TrimSpace(opts.BuildContext),
		}
		if strings.TrimSpace(opts.Dockerfile) != "" {
			buildSpec["dockerfile"] = strings.TrimSpace(opts.Dockerfile)
		}
		svcSpec["build"] = buildSpec
	}
	if strings.TrimSpace(opts.Command) != "" {
		svcSpec["command"] = strings.TrimSpace(opts.Command)
	}
	if len(ports) > 0 {
		svcSpec["ports"] = ports
	}
	if len(opts.Volumes) > 0 {
		svcSpec["volumes"] = opts.Volumes
	}

	if len(opts.EnvVars) > 0 {
		envMap := make(map[string]string, len(opts.EnvVars))
		for _, entry := range opts.EnvVars {
			eq := strings.IndexByte(entry, '=')
			if eq <= 0 {
				return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid --env %q (expected KEY=VALUE)", entry)
			}
			envMap[entry[:eq]] = entry[eq+1:]
		}
		svcSpec["env"] = envMap
	}

	if len(opts.Secrets) > 0 {
		secMap := make(map[string]string, len(opts.Secrets))
		for _, entry := range opts.Secrets {
			eq := strings.IndexByte(entry, '=')
			if eq <= 0 {
				return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid --secret %q (expected ENV_VAR=group/KEY)", entry)
			}
			k := strings.TrimSpace(entry[:eq])
			v := strings.TrimSpace(entry[eq+1:])
			if !secretEnvPattern.MatchString(k) {
				return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid secret env var %q", k)
			}
			if !secretPathPattern.MatchString(v) {
				return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid secret ref %q (expected group/KEY)", v)
			}
			secMap[k] = v
		}
		svcSpec["secrets"] = secMap
	}

	if strings.TrimSpace(opts.HealthHTTP) != "" {
		probePort := opts.IngressPort
		if probePort == 0 && len(ports) > 0 {
			probePort = ports[0]
		}
		if probePort == 0 {
			return api.CreatePodOrSiteRequest{}, errors.New("--health-http requires --ingress-port or at least one --port")
		}
		svcSpec["healthcheck"] = map[string]any{
			"http": strings.TrimSpace(opts.HealthHTTP),
			"port": probePort,
		}
	} else if opts.HealthTCP > 0 {
		svcSpec["healthcheck"] = map[string]any{
			"tcp": opts.HealthTCP,
		}
	}

	computeSpec := map[string]any{
		"tier": tier,
	}
	if mode == "stateful" {
		computeSpec["disk_gb"] = diskGB
	}

	podSpec := map[string]any{
		"mode":       mode,
		"visibility": visibility,
		"region":     region,
		"compute":    computeSpec,
		"services": map[string]any{
			serviceName: svcSpec,
		},
	}
	if visibility == "public" {
		podSpec["ingress"] = map[string]any{
			"service": serviceName,
			"port":    opts.IngressPort,
		}
	}
	if strings.TrimSpace(opts.SleepAfter) != "" {
		sa := strings.TrimSpace(opts.SleepAfter)
		switch sa {
		case "never", "10m", "15m", "30m", "1h", "6h":
			podSpec["sleep_after"] = sa
		default:
			return api.CreatePodOrSiteRequest{}, fmt.Errorf("invalid --sleep-after %q (expected never, 10m, 15m, 30m, 1h, 6h)", sa)
		}
	}
	if len(opts.Domains) > 0 {
		podSpec["domains"] = opts.Domains
	}
	if opts.Logs || opts.Metrics || opts.Traces {
		obs := map[string]any{}
		if opts.Logs {
			obs["logs"] = true
		}
		if opts.Metrics {
			obs["metrics"] = true
		}
		if opts.Traces {
			obs["traces"] = true
		}
		podSpec["observability"] = obs
	}
	if opts.BotWakeGuard || opts.RouteAllow {
		shield := map[string]any{}
		if opts.BotWakeGuard {
			shield["bot_wake_guard"] = true
		}
		if opts.RouteAllow {
			shield["route_allowlist"] = true
		}
		podSpec["edge_shield"] = shield
	}

	sourceMode := "console"
	if resolvedGitRepoUUID != "" {
		sourceMode = "git"
	}

	return api.CreatePodOrSiteRequest{
		Name:              name,
		SourceMode:        sourceMode,
		GitRepositoryUUID: resolvedGitRepoUUID,
		GitBranch:         strings.TrimSpace(opts.GitBranch),
		Spec:              podSpec,
	}, nil
}

func cmdPodsCreate(args []string) error {
	fs := flag.NewFlagSet("pods create", flag.ContinueOnError)
	apiURL := fs.String("api-url", "", "Control Plane API base URL")
	mode := fs.String("mode", "", "Pod mode: stateless or stateful")
	region := fs.String("region", "australia-southeast1", "GCP region")
	tier := fs.String("tier", "micro", "Compute tier: micro, small, medium, large")
	diskGB := fs.Int("disk-gb", 0, "Persistent disk size in GB (10..2000)")
	sleepAfter := fs.String("sleep-after", "", "Idle sleep timeout: never, 10m, 15m, 30m, 1h, 6h")
	visibility := fs.String("visibility", "private", "Exposure: private or public")
	ingressPort := fs.Int("ingress-port", 0, "Public HTTP ingress port")
	serviceName := fs.String("service", "app", "Primary service name")
	image := fs.String("image", "", "Container image")
	buildContext := fs.String("build-context", "", "Git build context directory")
	dockerfile := fs.String("dockerfile", "", "Dockerfile path inside build context")
	gitRepo := fs.String("git-repo", "", "Connected Git repository UUID or name")
	gitBranch := fs.String("git-branch", "", "Git branch override")
	command := fs.String("command", "", "Optional container command")
	healthHTTP := fs.String("health-http", "", "HTTP healthcheck path")
	healthTCP := fs.Int("health-tcp", 0, "TCP healthcheck port")
	logs := fs.Bool("logs", false, "Enable Logs telemetry")
	metrics := fs.Bool("metrics", false, "Enable Metrics telemetry")
	traces := fs.Bool("traces", false, "Enable Edge Traces")
	botWakeGuard := fs.Bool("bot-wake-guard", false, "Enable Edge Shield bot wake guard")
	routeAllow := fs.Bool("route-allowlist", false, "Enable Edge Shield route allowlist")
	deployAfter := fs.Bool("deploy", false, "Deploy immediately after creating the Pod")
	noWait := fs.Bool("no-wait", false, "Return immediately after triggering deploy")
	asJSON := fs.Bool("json", false, "Output raw JSON")

	var rawPorts, rawVolumes, rawEnvs, rawSecrets, rawDomains multiStringFlag
	fs.Var(&rawPorts, "port", "Container port (repeatable)")
	fs.Var(&rawVolumes, "volume", "Persistent volume mount path (repeatable)")
	fs.Var(&rawEnvs, "env", "Environment variable KEY=VAL (repeatable)")
	fs.Var(&rawSecrets, "secret", "Secret binding ENV=group/KEY (repeatable)")
	fs.Var(&rawDomains, "domain", "Custom domain hostname (repeatable)")

	boolFlags := map[string]bool{
		"logs":            true,
		"metrics":         true,
		"traces":          true,
		"bot-wake-guard":  true,
		"route-allowlist": true,
		"deploy":          true,
		"no-wait":         true,
		"json":            true,
	}
	if err := fs.Parse(reorderFlagsFirst(args, boolFlags)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		printPodsUsage()
		return errors.New("usage: cachesail pods create <name> [flags]")
	}

	parsedPorts := make([]int, 0, len(rawPorts))
	for _, rp := range rawPorts {
		p, err := strconv.Atoi(strings.TrimSpace(rp))
		if err != nil {
			return fmt.Errorf("invalid --port %q: %w", rp, err)
		}
		parsedPorts = append(parsedPorts, p)
	}

	client, creds, err := requireAuthenticatedClient(*apiURL)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var resolvedGitRepoUUID string
	if strings.TrimSpace(*gitRepo) != "" {
		repos, err := client.ListOrgGitRepositories(ctx, creds.ActiveOrg.UUID)
		if err != nil {
			return err
		}
		for _, r := range repos {
			if r.UUID == strings.TrimSpace(*gitRepo) || strings.EqualFold(r.Name, strings.TrimSpace(*gitRepo)) {
				resolvedGitRepoUUID = r.UUID
				break
			}
		}
		if resolvedGitRepoUUID == "" {
			return fmt.Errorf("connected Git repository %q not found in workspace", *gitRepo)
		}
	}

	reqPayload, err := buildCreatePodRequest(createPodOptions{
		Name:         fs.Arg(0),
		Mode:         *mode,
		Region:       *region,
		Tier:         *tier,
		DiskGB:       *diskGB,
		SleepAfter:   *sleepAfter,
		Visibility:   *visibility,
		IngressPort:  *ingressPort,
		Domains:      rawDomains,
		ServiceName:  *serviceName,
		Image:        *image,
		BuildContext: *buildContext,
		Dockerfile:   *dockerfile,
		GitRepo:      *gitRepo,
		GitBranch:    *gitBranch,
		Command:      *command,
		Ports:        parsedPorts,
		Volumes:      rawVolumes,
		EnvVars:      rawEnvs,
		Secrets:      rawSecrets,
		HealthHTTP:   *healthHTTP,
		HealthTCP:    *healthTCP,
		Logs:         *logs,
		Metrics:      *metrics,
		Traces:       *traces,
		BotWakeGuard: *botWakeGuard,
		RouteAllow:   *routeAllow,
		Deploy:       *deployAfter,
		NoWait:       *noWait,
		AsJSON:       *asJSON,
	}, resolvedGitRepoUUID)
	if err != nil {
		return err
	}

	created, err := client.CreatePod(ctx, creds.ActiveOrg.UUID, reqPayload)
	if err != nil {
		return err
	}

	if *asJSON && !*deployAfter {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(created)
	}

	fmt.Printf("%s Created Pod %q (%s)\n", manifest.Colorize("32", "✓"), created.Name, created.UUID)
	fmt.Printf("  mode=%s  visibility=%s  region=%s  tier=%s  source=%s\n",
		created.Mode, created.Visibility, created.Region, created.ComputeTier, created.SourceMode)
	if len(created.Extensions) > 0 {
		extNames := make([]string, 0, len(created.Extensions))
		for _, ext := range created.Extensions {
			if ext.Status == "active" {
				extNames = append(extNames, ext.ID)
			}
		}
		fmt.Printf("  extensions: %s\n", strings.Join(extNames, ", "))
	}

	if *deployAfter {
		if err := triggerAndWaitDeploy(ctx, client, creds.ActiveOrg.UUID, "pod", created.Name, created.UUID, *noWait); err != nil {
			return err
		}
	}

	fmt.Printf("\nTip: run `cachesail pull --target pod.%s` to sync this Pod into cachesail.yaml.\n", created.Name)
	return nil
}

package assets

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type runner struct {
	logger             *logger
	httpClient         *http.Client
	outputDir          string
	workDir            string
	downloadAttempts   int
	downloadRetryDelay time.Duration
	goIndex            int
	zigIndex           int
	garbleIndex        int
	zigMirrors         []string
}

const (
	downloadTimeout         = 15 * time.Minute
	zigMirrorListTimeout    = 30 * time.Second
	defaultDownloadAttempts = 3
	defaultDownloadDelay    = 250 * time.Millisecond
)

type config struct {
	verbose    bool
	quiet      bool
	noColor    bool
	offlineDir string
}

// Run executes the asset generation flow.
func Run(args []string) error {
	cfg, showHelp, err := parseArgs(args)
	if err != nil {
		return err
	}
	if showHelp {
		fmt.Println(usage())
		return nil
	}

	repoRoot, err := findRepoRoot()
	if err != nil {
		return err
	}
	outputDir := filepath.Join(repoRoot, "server", "assets", "fs")
	if err := os.MkdirAll(outputDir, 0o755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	workDir, err := os.MkdirTemp("", "sliver-assets-")
	if err != nil {
		return fmt.Errorf("create work dir: %w", err)
	}

	log := newLogger(cfg.verbose, cfg.quiet, cfg.noColor)
	client := &http.Client{Timeout: downloadTimeout}
	if cfg.offlineDir != "" {
		client.Transport = offlineTransport{dir: cfg.offlineDir}
	}
	r := &runner{
		logger:             log,
		httpClient:         client,
		outputDir:          outputDir,
		workDir:            workDir,
		downloadAttempts:   defaultDownloadAttempts,
		downloadRetryDelay: defaultDownloadDelay,
	}

	log.Header("Sliver Assets")
	log.Meta("Workdir", workDir)
	log.Meta("Output", outputDir)
	if cfg.offlineDir != "" {
		log.Meta("Offline", cfg.offlineDir)
	}

	defer func() {
		log.ClearSection()
		log.Logf("clean up: %s", workDir)
		os.RemoveAll(workDir)
	}()

	if err := r.buildGoAssets(); err != nil {
		return err
	}
	if err := r.buildZigAssets(); err != nil {
		return err
	}
	if err := r.buildGarbleAssets(); err != nil {
		return err
	}

	log.ClearSection()
	log.Logf("")
	log.Successf("Done")

	return nil
}

func parseArgs(args []string) (config, bool, error) {
	cfg := config{}
	showHelp := false

	for idx := 0; idx < len(args); idx++ {
		switch args[idx] {
		case "-v", "--verbose":
			cfg.verbose = true
		case "--no-colors":
			cfg.noColor = true
		case "--quiet":
			cfg.quiet = true
		case "--offline":
			if idx+1 >= len(args) || args[idx+1] == "" || strings.HasPrefix(args[idx+1], "-") {
				return config{}, false, errors.New("--offline needs a directory")
			}
			idx++
			cfg.offlineDir = args[idx]
		case "-h", "--help":
			showHelp = true
		default:
			return config{}, false, fmt.Errorf("unknown argument: %s", args[idx])
		}
	}

	if cfg.quiet {
		cfg.verbose = false
	}

	return cfg, showHelp, nil
}

func usage() string {
	return "Usage: assets [--verbose] [--quiet] [--no-colors] [--offline DIR]\n" +
		"\n" +
		"  --offline DIR   read every download from DIR, by file name, and touch no network"
}

func findRepoRoot() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("get working directory: %w", err)
	}

	dir := cwd
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("unable to locate go.mod from current directory")
		}
		dir = parent
	}
}

func ensureDir(path string) error {
	if path == "" {
		return errors.New("empty directory path")
	}
	return os.MkdirAll(path, 0o755)
}

func trimLeadingDot(path string) string {
	return strings.TrimPrefix(path, "./")
}

package main

import (
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/SobhanYasami/sqlex/internal/config"
	"github.com/SobhanYasami/sqlex/internal/engine"
	"github.com/SobhanYasami/sqlex/internal/tamper"
	"github.com/SobhanYasami/sqlex/internal/union"
	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

var version = "1.3.0"

func main() {
	if err := rootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

func rootCmd() *cobra.Command {
	cfg := config.DefaultConfig()

	var (
		rawHeaders  string
		technique   string
		delay       float64
		timeout     float64
		timeSec     float64
		jitter      float64
		oastTimeout float64
		followRedir string
	)

	cmd := &cobra.Command{
		Use:   "sqlex",
		Short: "Advanced SQL injection detection and exploitation tool",
		Long: color.New(color.FgCyan, color.Bold).Sprint(`
 ██████╗  ██████╗ ██╗     ███████╗██╗  ██╗
██╔════╝ ██╔═══██╗██║     ██╔════╝╚██╗██╔╝
╚█████╗  ██║   ██║██║     █████╗   ╚███╔╝
 ╚═══██╗ ██║▄▄ ██║██║     ██╔══╝   ██╔██╗
██████╔╝ ╚██████╔╝███████╗███████╗██╔╝ ██╗
╚═════╝   ╚══▀▀═╝ ╚══════╝╚══════╝╚═╝  ╚═╝`) +
			fmt.Sprintf("\n                                  v%s\n", version),
		// `sqlex --version` / `-V` prints just the version, which is what a
		// packaging script or a bug report needs.
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if cfg.ListTampers {
				printTampers()
				return nil
			}
			if cfg.URL == "" && cfg.RequestFile == "" && cfg.BulkFile == "" {
				_ = cmd.Help()
				return nil
			}

			// Parse technique
			if technique != "" {
				cfg.Technique = config.ParseTechniques(technique)
			}

			// Second-order evaluation reads state the injected request left on
			// the server. Concurrent workers overwrite each other's stored
			// payload between the write and the read, so every worker scores its
			// probe against someone else's payload and the extracted value comes
			// back quietly wrong. The exchange has to stay serial.
			if cfg.SecondURL != "" && cfg.Threads > 1 {
				fmt.Fprintf(os.Stderr,
					"[WARNING] --second-url requires sequential requests; ignoring --threads %d\n",
					cfg.Threads)
				cfg.Threads = 1
			}

			// Parse durations
			cfg.Delay = time.Duration(delay * float64(time.Second))
			cfg.Timeout = time.Duration(timeout * float64(time.Second))
			cfg.TimeSec = time.Duration(timeSec * float64(time.Second))
			cfg.Jitter = time.Duration(jitter * float64(time.Second))
			cfg.OASTTimeout = time.Duration(oastTimeout * float64(time.Second))

			// Parse headers
			if rawHeaders != "" {
				cfg.Headers = parseHeaders(rawHeaders)
			}

			// Parse follow-redirect
			if followRedir != "" {
				switch strings.ToLower(followRedir) {
				case "true", "yes", "1":
					t := true
					cfg.FollowRedir = &t
				case "false", "no", "0":
					f := false
					cfg.FollowRedir = &f
				}
			}

			// A saved Burp/ZAP request supplies target, body and headers.
			if cfg.RequestFile != "" {
				if err := loadRequestFile(cfg, cfg.RequestFile); err != nil {
					return err
				}
			}

			// Signal context for graceful Ctrl-C
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			engine.Version = version

			// Bulk mode scans each target in turn and reports a per-target
			// verdict; the process exit code reflects the whole batch.
			if cfg.BulkFile != "" {
				targets, err := loadBulkTargets(cfg.BulkFile)
				if err != nil {
					return err
				}
				anyFound := false
				for i, target := range targets {
					fmt.Fprintf(color.Output, "\n[INFO] target %d/%d: %s\n", i+1, len(targets), target)
					sub := *cfg
					sub.URL = target
					eng, err := engine.New(&sub)
					if err != nil {
						fmt.Fprintf(os.Stderr, "[ERROR] %s: %v\n", target, err)
						continue
					}
					if err := eng.Run(ctx); err != nil {
						if ctx.Err() != nil {
							return err
						}
						fmt.Fprintf(os.Stderr, "[ERROR] %s: %v\n", target, err)
						continue
					}
					if eng.Found {
						anyFound = true
					}
				}
				if !anyFound {
					os.Exit(2)
				}
				return nil
			}

			eng, err := engine.New(cfg)
			if err != nil {
				return fmt.Errorf("init: %w", err)
			}
			if err := eng.Run(ctx); err != nil {
				return err
			}
			// Exit 0 on a confirmed finding, 2 on a clean scan: lets sqlex gate
			// a shell pipeline without parsing stdout.
			if !eng.Found {
				os.Exit(2)
			}
			return nil
		},
	}

	// Target
	cmd.SetVersionTemplate("sqlex {{.Version}}\n")

	f := cmd.Flags()
	f.StringVarP(&cfg.URL, "url", "u", "", "Target URL (e.g. 'http://target/page?id=1')")
	f.StringVarP(&cfg.Data, "data", "d", "", "Data string to be sent through POST")
	f.StringVar(&cfg.Cookie, "cookie", "", "HTTP Cookie header value")
	f.StringVarP(&rawHeaders, "headers", "H", "", "Extra HTTP headers (newline-separated)")
	f.StringVar(&cfg.Proxy, "proxy", "", "HTTP proxy (e.g. 'http://127.0.0.1:8080')")
	f.StringVarP(&cfg.RequestFile, "request-file", "r", "", "Load HTTP request from file")
	f.StringVarP(&cfg.BulkFile, "bulk-file", "m", "", "Scan multiple targets from file")

	// Detection
	f.StringVarP(&technique, "technique", "t", "BT", "SQL injection techniques to use (B=boolean, E=error, T=time, O=out-of-band)")
	f.StringVar(&cfg.DBMS, "dbms", "", "Force back-end DBMS (e.g. MySQL)")
	f.IntVar(&cfg.Level, "level", 1, "Level of tests to perform (1-5)")
	f.StringVar(&cfg.Param, "test-parameter", "", "Comma-separated list of parameters to test")
	f.StringVar(&cfg.Prefix, "prefix", "", "Injection payload prefix string")
	f.StringVar(&cfg.Suffix, "suffix", "", "Injection payload suffix string")
	f.StringVar(&cfg.MatchString, "string", "", "String to match when query is evaluated as True")
	f.StringVar(&cfg.NotString, "not-string", "", "String to match when query is evaluated as False")
	f.IntVar(&cfg.Code, "code", 0, "HTTP code to match when query is evaluated as True")
	f.BoolVar(&cfg.TextOnly, "text-only", false, "Compare pages based only on their textual content")

	// Request
	f.Float64Var(&delay, "delay", 0, "Delay in seconds between each HTTP request")
	f.Float64Var(&timeout, "timeout", 30, "Seconds to wait before timeout connection")
	f.Float64Var(&timeSec, "time-sec", 5, "Seconds to delay the response for time-based injection")
	f.IntVar(&cfg.Retry, "retries", 3, "Retries when the connection timeouts")
	f.IntVar(&cfg.Threads, "threads", 1, "Max number of concurrent HTTP requests")
	f.IntVar(&cfg.MaxPayloadLen, "max-payload-len", 0, "Skip payloads longer than N characters (targets that truncate the query they build)")
	f.BoolVar(&cfg.SkipURLEnc, "skip-urlencode", false, "Skip URL encoding of payload data")
	f.StringVar(&cfg.SafeChars, "safe-chars", "", "Skip URL encoding of specific characters in payload")
	f.BoolVar(&cfg.RandomAgent, "random-agent", false, "Use randomly selected HTTP User-Agent header value")
	f.BoolVar(&cfg.MobileAgent, "mobile", false, "Imitate smartphone through HTTP User-Agent")
	f.StringVar(&followRedir, "follow-redirect", "", "Follow HTTP redirects (true/false)")
	f.BoolVar(&cfg.ForceSSL, "force-ssl", false, "Force usage of SSL/HTTPS")

	// Optimization
	f.StringVar(&cfg.FetchUsing, "fetch-using", "", "Fetch data using operator: greater/between/in/equal")

	// Session
	f.StringVar(&cfg.SessionDir, "session-dir", "", "Override session directory path")
	f.BoolVar(&cfg.FlushSession, "flush-session", false, "Flush session files for current target")
	f.BoolVar(&cfg.FreshQueries, "fresh-queries", false, "Ignore query results stored in session file")

	// Enumeration
	f.BoolVar(&cfg.GetBanner, "banner", false, "Retrieve DBMS banner")
	f.BoolVar(&cfg.CurrentUser, "current-user", false, "Retrieve DBMS current user")
	f.BoolVar(&cfg.CurrentDB, "current-db", false, "Retrieve DBMS current database")
	f.BoolVar(&cfg.Hostname, "hostname", false, "Retrieve DBMS server hostname")
	f.BoolVar(&cfg.GetDBs, "dbs", false, "Enumerate DBMS databases")
	f.BoolVar(&cfg.GetTables, "tables", false, "Enumerate DBMS database tables")
	f.BoolVar(&cfg.GetColumns, "columns", false, "Enumerate DBMS database table columns")
	f.BoolVar(&cfg.Dump, "dump", false, "Dump DBMS database table entries")
	f.BoolVar(&cfg.CountOnly, "count", false, "Retrieve number of entries for table(s)")
	f.BoolVar(&cfg.UnionCols, "union-cols", false, "Determine how many columns the vulnerable query returns (UNION attack step 1)")
	f.IntVar(&cfg.UnionColsMax, "union-cols-max", union.DefaultMaxColumns, "Highest column count --union-cols will probe")
	f.BoolVar(&cfg.UnionChar, "union-char", false, "Find which columns carry string data (UNION attack step 2; implies --union-cols)")
	f.StringVar(&cfg.UnionValue, "union-value", "", "String --union-char places in each column (default: a random token)")
	f.BoolVar(&cfg.UnionDump, "union-dump", false, "Read rows of -T/-C out through the UNION in one request (implies --union-char)")
	f.StringVarP(&cfg.DB, "db", "D", "", "DBMS database to enumerate")
	f.StringVarP(&cfg.Table, "table", "T", "", "DBMS database table to enumerate")
	f.StringVarP(&cfg.Columns, "col", "C", "", "DBMS database table column(s) to enumerate")
	f.IntVar(&cfg.StartLimit, "start", 0, "First dump table entry to retrieve")
	f.IntVar(&cfg.StopLimit, "stop", 0, "Last dump table entry to retrieve")

	// Evasion
	f.StringVar(&cfg.Tamper, "tamper", "", "Comma-separated payload tamper scripts (see --list-tampers)")
	f.BoolVar(&cfg.AutoTamper, "auto-tamper", false, "Pick a tamper chain automatically from the detected WAF")
	f.BoolVar(&cfg.ListTampers, "list-tampers", false, "List available tamper scripts and exit")
	f.BoolVar(&cfg.IdentifyWAF, "identify-waf", false, "Fingerprint the WAF/IPS in front of the target")
	f.BoolVar(&cfg.SkipWAF, "skip-waf", false, "Skip WAF fingerprinting")
	f.BoolVar(&cfg.Stealth, "stealth", false, "Slow, jittered, IP-rotating request pacing")
	f.Float64Var(&jitter, "delay-jitter", 0, "Random extra delay (0-N seconds) added to every request")
	f.BoolVar(&cfg.RandomIP, "random-ip", false, "Spoof client-IP headers (X-Forwarded-For et al) per request")

	// Out-of-band
	f.StringVar(&cfg.OASTServer, "oast-server", "", "Self-hosted interactsh server (default: public servers)")
	f.StringVar(&cfg.OASTToken, "oast-token", "", "interactsh authorization token")
	f.StringVar(&cfg.OASTDomain, "oast-domain", "", "Static collaborator domain (manual correlation, no polling)")
	f.Float64Var(&oastTimeout, "oast-timeout", 25, "Seconds to wait for an out-of-band callback")

	// Second-order
	f.StringVar(&cfg.SecondURL, "second-url", "", "URL to fetch and evaluate after each injected request (second-order SQLi)")

	// Reliability
	f.IntVar(&cfg.TimeSamples, "time-samples", 3, "Baseline samples used to model response-time noise")

	// Output
	f.StringVar(&cfg.OutputJSON, "output-json", "", "Append findings as JSON lines to this file")
	f.StringVar(&cfg.ReportFile, "report", "", "Write a submission-ready markdown report to this file")

	// Misc
	f.BoolVarP(&cfg.Batch, "batch", "b", false, "Never ask for user input, use default behaviour")
	f.IntVarP(&cfg.Verbose, "verbose", "v", 1, "Verbosity level (0-6)")
	f.BoolVar(&cfg.SQLShell, "sql-shell", false, "Prompt for an interactive SQL shell")

	return cmd
}

func parseHeaders(raw string) http.Header {
	h := make(http.Header)
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		idx := strings.Index(line, ":")
		if idx < 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		h.Add(k, v)
	}
	return h
}

// printTampers lists every registered tamper script.
func printTampers() {
	entries := tamper.List()
	bold := color.New(color.Bold)
	bold.Fprintf(color.Output, "\n%-30s %-16s %s\n", "NAME", "DBMS", "DESCRIPTION")
	for _, e := range entries {
		dbms := e.DBMS
		if dbms == "" {
			dbms = "any"
		}
		fmt.Fprintf(color.Output, "%-30s %-16s %s\n", e.Name, dbms, e.Desc)
	}
	fmt.Fprintf(color.Output, "\n%d tamper scripts. Chain them in order: --tamper space2comment,randomcase\n\n", len(entries))
}

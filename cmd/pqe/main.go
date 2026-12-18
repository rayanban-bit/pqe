// Command pqe checks whether websites negotiate post-quantum TLS key exchange.
//
//	pqe check example.com github.com:443
//	pqe check -json example.com
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/rayanban-bit/pqe/internal/check"
)

const version = "1.0.0"

func usage() {
	fmt.Fprint(os.Stderr, `pqe - the Qready command-line tool: post-quantum readiness for websites

Usage:
  pqe check [-json] [-timeout 10s] host[:port] ...
  pqe version

Exit codes: 0 all hosts post-quantum, 1 some are not, 2 a host could not be reached.
Fix configs and scan code in the browser: https://rayanban-bit.github.io/pqe/
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version", "-v", "--version":
		fmt.Println("pqe", version)
	case "check":
		os.Exit(runCheck(os.Args[2:]))
	case "help", "-h", "--help":
		usage()
	default:
		// Allow "pqe example.com" as a shortcut for "pqe check example.com".
		os.Exit(runCheck(os.Args[1:]))
	}
}

func runCheck(args []string) int {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print results as JSON")
	timeout := fs.Duration("timeout", 10*time.Second, "connection timeout per host")
	insecure := fs.Bool("insecure", false, "skip certificate verification")
	fs.Usage = usage
	_ = fs.Parse(args)
	if fs.NArg() == 0 {
		usage()
		return 2
	}

	code := 0
	var results []check.Result
	for _, h := range fs.Args() {
		r := check.Host(h, check.Options{Timeout: *timeout, Insecure: *insecure})
		results = append(results, r)
		switch {
		case r.Error != "":
			code = 2
		case !r.PQ && code == 0:
			code = 1
		}
		if !*asJSON {
			printResult(r)
		}
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(results)
	}
	return code
}

func printResult(r check.Result) {
	switch {
	case r.Error != "":
		fmt.Printf("ERROR  %s  %s\n", r.Host, r.Error)
	case r.PQ:
		fmt.Printf("PQ     %s  %s, %s\n", r.Host, r.Group, r.TLSVersion)
	default:
		fmt.Printf("NOT PQ %s  %s, %s\n       %s\n", r.Host, r.Group, r.TLSVersion, r.Advice)
	}
}

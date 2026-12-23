// feniced is the host agent. It runs on the fenice host and manages the VMs.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/plumarius/fenice/internal/version"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "dns-worker" {
		os.Exit(dnsWorker(os.Args[2:]))
	}
	flags := flag.NewFlagSet("feniced", flag.ContinueOnError)
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(os.Args[1:]); errors.Is(err, flag.ErrHelp) {
		return
	} else if err != nil {
		os.Exit(2)
	}

	if *showVersion {
		fmt.Println(version.String("feniced"))
		return
	}
	flags.Usage()
	os.Exit(2)
}

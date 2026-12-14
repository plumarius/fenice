// fenice is the command line client of feniced. It runs on the Mac.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/plumarius/fenice/internal/version"
)

func main() {
	flags := flag.NewFlagSet("fenice", flag.ContinueOnError)
	showVersion := flags.Bool("version", false, "print the version and exit")
	if err := flags.Parse(os.Args[1:]); errors.Is(err, flag.ErrHelp) {
		return
	} else if err != nil {
		os.Exit(2)
	}

	if *showVersion {
		fmt.Println(version.String("fenice"))
		return
	}
	flags.Usage()
	os.Exit(2)
}

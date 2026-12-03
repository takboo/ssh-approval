package main

import (
	"fmt"
	"io"
	"os"
)

var version = "dev"

const usage = `Usage: ssh-approval [--help | --version]

  -h, --help           Show this help
      --version        Print the version (also: ssh-approval version)
`

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, usage)
		return 0
	}
	if len(args) == 1 {
		switch args[0] {
		case "-h", "--help", "help":
			fmt.Fprint(stdout, usage)
			return 0
		case "--version", "version":
			fmt.Fprintln(stdout, "ssh-approval", version)
			return 0
		}
	}
	fmt.Fprintln(stderr, "Invalid arguments. Run ssh-approval --help for usage.")
	return 2
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// Command envelope is the CLI for the Envelope TLS 1.3 project.
package main

import (
	"fmt"
	"os"
)

const usage = `usage: envelope <command> [args]

commands:
  lab [dh|brute|mitm|aead]   L0 crypto lab; no argument runs every part
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "lab":
		err = runLab(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "envelope: unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "envelope:", err)
		os.Exit(1)
	}
}

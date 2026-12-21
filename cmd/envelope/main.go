// Command envelope is the CLI for the Envelope TLS 1.3 project.
package main

import (
	"fmt"
	"os"
)

const usage = `usage: envelope <command> [args]

commands:
  lab [dh|brute|mitm|aead|x25519]   crypto lab; no argument runs every part
  records [-hex] <file|->    parse a captured stream of TLS records and print them
  tap -target host:port      relay TCP and print the TLS records passing through
  sniff <file|->             decode the ClientHello in a saved record stream
  sniff -listen addr         wait for a client, decode its ClientHello, hang up
  keyx                       the key exchange, both ends in one process
  keyx -listen addr          answer a client's ClientHello with a ServerHello
  schedule                   replay RFC 8448's handshake through the key schedule
  decrypt -keylog f c.bin s.bin   decrypt a captured TLS 1.3 connection with its key log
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
	case "records":
		err = runRecords(os.Args[2:])
	case "tap":
		err = runTap(os.Args[2:])
	case "sniff":
		err = runSniff(os.Args[2:])
	case "keyx":
		err = runKeyx(os.Args[2:])
	case "schedule":
		err = runSchedule(os.Args[2:])
	case "decrypt":
		err = runDecrypt(os.Args[2:])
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

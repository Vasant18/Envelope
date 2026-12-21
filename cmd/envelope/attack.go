package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Vasant18/Envelope/attack"
)

// runAttack lists the attacks of the lab and runs them against a live
// connection.
func runAttack(args []string) error {
	if len(args) > 1 {
		return errors.New("usage: envelope attack [name|all]")
	}
	if len(args) == 0 {
		listAttacks(os.Stdout)
		return nil
	}
	env, err := attack.NewEnv()
	if err != nil {
		return err
	}
	return runAttacks(os.Stdout, env, args[0])
}

func listAttacks(w io.Writer) {
	fmt.Fprintln(w, "attacks on a live TLS 1.3 connection (envelope attack <name>, or all):")
	fmt.Fprintln(w)
	for _, s := range attack.All() {
		fmt.Fprintf(w, "  %-20s %s\n", s.Name, s.Title)
	}
}

func runAttacks(w io.Writer, env *attack.Env, which string) error {
	var run []attack.Scenario
	if which == "all" {
		run = attack.All()
	} else {
		s, ok := attack.Find(which)
		if !ok {
			return fmt.Errorf("attack: no scenario named %q (envelope attack lists them)", which)
		}
		run = []attack.Scenario{s}
	}
	counts := map[attack.Verdict]int{}
	for i, s := range run {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "== %s: %s\n", s.Name, s.Title)
		fmt.Fprintf(w, "attack:  %s\n", wrap(s.Attack, 9))
		res, err := s.Run(env)
		if err != nil {
			return fmt.Errorf("attack %s: %w", s.Name, err)
		}
		for _, step := range res.Steps {
			fmt.Fprintf(w, "  %s\n", step)
		}
		fmt.Fprintf(w, "result:  %s\n", res.Verdict)
		fmt.Fprintf(w, "why:     %s\n", wrap(s.Why, 9))
		counts[res.Verdict]++
	}
	if len(run) > 1 {
		fmt.Fprintf(w, "\n%d attacks: %d stopped, %d partly stopped, %d not stopped by TLS\n",
			len(run), counts[attack.Stopped], counts[attack.Partly], counts[attack.NotStopped])
	}
	return nil
}

// wrap breaks text at about 90 columns, indenting continuation lines.
func wrap(text string, indent int) string {
	var out strings.Builder
	line := 0
	pad := strings.Repeat(" ", indent)
	for i, word := range strings.Fields(text) {
		if i > 0 && line+1+len(word) > 90-indent {
			out.WriteString("\n" + pad)
			line = 0
		} else if i > 0 {
			out.WriteByte(' ')
			line++
		}
		out.WriteString(word)
		line += len(word)
	}
	return out.String()
}

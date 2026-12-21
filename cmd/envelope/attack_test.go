package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Vasant18/Envelope/attack"
)

func TestAttackListNamesEveryScenario(t *testing.T) {
	var out bytes.Buffer
	listAttacks(&out)
	for _, s := range attack.All() {
		if !strings.Contains(out.String(), s.Name) || !strings.Contains(out.String(), s.Title) {
			t.Errorf("the list lacks %s", s.Name)
		}
	}
}

func TestAttackRunsOneAndAll(t *testing.T) {
	env, err := attack.NewEnv()
	if err != nil {
		t.Fatal(err)
	}
	var one bytes.Buffer
	if err := runAttacks(&one, env, "replay"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"== replay: Send a record twice", "attack:", "result:  STOPPED", "why:", "bad_record_mac"} {
		if !strings.Contains(one.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, one.String())
		}
	}

	var all bytes.Buffer
	if err := runAttacks(&all, env, "all"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(all.String(), "14 attacks: 12 stopped, 1 partly stopped, 1 not stopped by TLS") {
		t.Errorf("no summary:\n%s", all.String())
	}
	n := len(attack.All())
	if !strings.Contains(all.String(), "NOT STOPPED") || !strings.Contains(all.String(), "PARTLY STOPPED") || strings.Count(all.String(), "== ") != n {
		t.Errorf("expected every scenario and an honest mix of verdicts:\n%s", all.String())
	}

	if err := runAttacks(&bytes.Buffer{}, env, "nonsense"); err == nil || !strings.Contains(err.Error(), "no scenario named") {
		t.Errorf("an unknown scenario: %v", err)
	}
	if err := runAttack([]string{"a", "b"}); err == nil {
		t.Error("two arguments were accepted")
	}
}

func TestWrapKeepsEveryWordAndIndentsTheRest(t *testing.T) {
	text := strings.Repeat("word ", 60)
	got := wrap(text, 9)
	if strings.Join(strings.Fields(got), " ") != strings.Join(strings.Fields(text), " ") {
		t.Error("words were lost or changed")
	}
	for i, line := range strings.Split(got, "\n") {
		if len(line) > 90 {
			t.Errorf("line %d is %d columns", i, len(line))
		}
		if i > 0 && !strings.HasPrefix(line, strings.Repeat(" ", 9)) {
			t.Errorf("line %d is not indented", i)
		}
	}
	if wrap("", 9) != "" || wrap("one", 9) != "one" {
		t.Error("short input")
	}
}

package attack

import (
	"strings"
	"testing"
)

// What each scenario must end in, and a phrase that shows the right defence
// did the stopping.
var expected = map[string]struct {
	verdict Verdict
	phrases []string
}{
	"bit-flip":           {Stopped, []string{"bad_record_mac"}},
	"replay":             {Stopped, []string{"bad_record_mac"}},
	"reorder":            {Stopped, []string{"bad_record_mac"}},
	"drop":               {Stopped, []string{"bad_record_mac", "reads \"one. \""}},
	"truncate":           {Stopped, []string{"truncated", "bad_record_mac"}},
	"transcript-binding": {Stopped, []string{"bad_record_mac"}},
	"downgrade":          {Stopped, []string{"downgrade marker", "protocol_version"}},
	"wrong-name":         {Stopped, []string{"not valid for localhost", "bad_certificate"}},
	"stolen-certificate": {Stopped, []string{"CertificateVerify", "decrypt_error"}},
	"skipped-messages":   {Stopped, []string{"unexpected_message"}},
	"change-cipher-spec": {Stopped, []string{"unexpected_message", "too many change_cipher_spec"}},
	"record-overflow":    {Stopped, []string{"record_overflow"}},
	"stolen-key":         {Partly, []string{"bad_record_mac", "NOT stopped"}},
	"rogue-root":         {NotStopped, []string{"unknown_ca", "NOT stopped"}},
}

func TestEveryScenarioEndsAsTaught(t *testing.T) {
	env, err := NewEnv()
	if err != nil {
		t.Fatal(err)
	}
	all := All()
	if len(all) != len(expected) {
		t.Fatalf("%d scenarios, %d expectations", len(all), len(expected))
	}
	for _, sc := range all {
		t.Run(sc.Name, func(t *testing.T) {
			want, ok := expected[sc.Name]
			if !ok {
				t.Fatal("no expectation for this scenario")
			}
			if sc.Title == "" || sc.Attack == "" || sc.Why == "" || sc.Run == nil {
				t.Fatal("an incomplete scenario")
			}
			res, err := sc.Run(env)
			if err != nil {
				t.Fatal(err)
			}
			text := strings.Join(res.Steps, "\n")
			if res.Verdict != want.verdict {
				t.Errorf("%s, want %s:\n%s", res.Verdict, want.verdict, text)
			}
			for _, p := range want.phrases {
				if !strings.Contains(text, p) {
					t.Errorf("the account lacks %q:\n%s", p, text)
				}
			}
			if len(res.Steps) == 0 {
				t.Error("no steps")
			}
		})
	}
}

func TestScenariosAreNamedOnceAndFound(t *testing.T) {
	seen := map[string]bool{}
	for _, sc := range All() {
		if seen[sc.Name] {
			t.Errorf("%s twice", sc.Name)
		}
		seen[sc.Name] = true
		if got, ok := Find(sc.Name); !ok || got.Title != sc.Title {
			t.Errorf("Find(%q)", sc.Name)
		}
	}
	if _, ok := Find("nonsense"); ok {
		t.Error("found a scenario that does not exist")
	}
}

// The scenarios run against live connections, so run each a few times to
// catch ordering mistakes.
func TestScenariosAreRepeatable(t *testing.T) {
	env, err := NewEnv()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		for _, sc := range All() {
			res, err := sc.Run(env)
			if err != nil || res.Verdict != expected[sc.Name].verdict {
				t.Fatalf("round %d, %s: %v %v", i, sc.Name, res, err)
			}
		}
	}
}

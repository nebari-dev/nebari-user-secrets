package catalog_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// workflow holds the parts of a workflow that decide whether its checks run
// and whether a failure counts. YAML reads the key "on" as true.
type workflow struct {
	On          any                    `json:"true"`
	Permissions any                    `json:"permissions"`
	Defaults    any                    `json:"defaults"`
	Jobs        map[string]workflowJob `json:"jobs"`
}

type workflowJob struct {
	jobGate
	Permissions any `json:"permissions"`
	Defaults    any `json:"defaults"`
	Continue    any `json:"continue-on-error"`
	Steps       []struct {
		Name     string `json:"name"`
		If       string `json:"if"`
		Run      string `json:"run"`
		Shell    string `json:"shell"`
		Continue any    `json:"continue-on-error"`
	} `json:"steps"`
}

// jobGate decides whether a job runs and under which check name. GitHub
// counts a skipped job as passing, and waits forever for a missing name.
type jobGate struct {
	Name  string `json:"name"`
	If    string `json:"if"`
	Needs any    `json:"needs"`
}

const (
	checkTriggers    = `{"merge_group":null,"pull_request":null,"push":{"tags":["v*"]},"workflow_dispatch":null}`
	checkPermissions = `{"contents":"read"}`
	checkDefaults    = `{"run":{"shell":"bash"}}`
)

// checkWorkflows are the jobs behind the required check names
// (docs/architecture/contracts.md, "Required check names").
var checkWorkflows = map[string]map[string]jobGate{
	".github/workflows/ci.yml": {
		"pins":         {},
		"tier1":        {},
		"tier2-e2e":    {},
		"tier2-policy": {Name: "tier2-policy (${{ matrix.k8s }})", Needs: "pins"},
	},
	".github/workflows/journeys.yml": {
		"tier3": {If: "github.event_name != 'pull_request'"},
	},
}

// switchedOff returns every way b lets a required check be skipped, or pass
// although its tests did not. It cannot stop a reviewed change to both files:
// it makes such a change visible.
func switchedOff(b []byte, jobs map[string]jobGate) []string {
	var wf workflow
	if err := yaml.Unmarshal(b, &wf); err != nil {
		return []string{err.Error()}
	}
	var bad []string
	differs := func(what string, got any, want string) {
		if j, err := json.Marshal(got); err != nil || string(j) != want {
			bad = append(bad, fmt.Sprintf("%s: %s, want %s", what, j, want))
		}
	}
	differs("on", wf.On, checkTriggers)
	differs("permissions", wf.Permissions, checkPermissions)
	differs("defaults", wf.Defaults, checkDefaults)
	for id := range wf.Jobs {
		if _, ok := jobs[id]; !ok {
			bad = append(bad, "unknown job "+id)
		}
	}
	for id, want := range jobs {
		job, ok := wf.Jobs[id]
		if !ok {
			bad = append(bad, "no job "+id)
			continue
		}
		if job.jobGate != want {
			bad = append(bad, fmt.Sprintf("job %s: name, if and needs are %+v, want %+v", id, job.jobGate, want))
		}
		if job.Permissions != nil || job.Defaults != nil || job.Continue != nil {
			bad = append(bad, fmt.Sprintf("job %s sets permissions, defaults or continue-on-error", id))
		}
		for _, s := range job.Steps {
			if s.Continue != nil || s.Shell != "" {
				bad = append(bad, fmt.Sprintf("job %s: step %q sets continue-on-error or shell", id, s.Name))
			}
		}
		if id == "pins" { // runs no tests
			continue
		}
		if len(job.Steps) == 0 {
			bad = append(bad, "no steps in job "+id)
			continue
		}
		last := job.Steps[len(job.Steps)-1]
		if last.If != "always()" || !endsWithSummary(last.Run) {
			bad = append(bad, fmt.Sprintf("job %s does not end with a summary that can fail it", id))
		}
	}
	return bad
}

// endsWithSummary reports whether script's exit status is that of a summary
// that requires its checks to pass.
func endsWithSummary(script string) bool {
	const command = "go run ./test/journeys/cmd/summary "
	lines := strings.Split(strings.TrimSpace(script), "\n")
	last := lines[len(lines)-1]
	return strings.HasPrefix(last, command) && !strings.ContainsAny(last, "|&;#") &&
		strings.Contains(script, " --require-pass ") && !strings.Contains(script, "set +") &&
		!strings.Contains(script, "trap ") && !strings.Contains(script, "exit")
}

func TestRequiredChecksCannotBeSwitchedOff(t *testing.T) {
	files := workflowFiles(t, repoRoot(t))
	for path, jobs := range checkWorkflows {
		t.Run(path, func(t *testing.T) {
			for _, e := range switchedOff(files[path], jobs) {
				t.Error(e)
			}
		})
	}
	const ci, tier3 = ".github/workflows/ci.yml", ".github/workflows/journeys.yml"
	const tier1Summary = "go run ./test/journeys/cmd/summary --tier 1"
	edits := []struct{ name, path, old, new string }{
		{"never in the queue", tier3, "event_name != 'pull_request'", "event_name == 'workflow_dispatch'"},
		{"no merge_group trigger", tier3, "  merge_group:\n", ""},
		{"only some paths", ci, "  pull_request:\n", "  pull_request:\n    paths: [x]\n"},
		{"job renamed", tier3, "  tier3:\n", "  tier-3:\n"},
		{"check renamed", tier3, "  tier3:\n", "  tier3:\n    name: other\n"},
		{"job skipped", ci, "  tier1:\n", "  tier1:\n    if: false\n"},
		{"job skipped with another", ci, "  tier1:\n", "  tier1:\n    needs: pins\n"},
		{"job may fail", ci, "  tier1:\n", "  tier1:\n    continue-on-error: true\n"},
		{"write token", tier3, "  contents: read\n", "  contents: write\n"},
		{"write token for a job", tier3, "  tier3:\n", "  tier3:\n    permissions: write-all\n"},
		{"shell without -e", ci, "    shell: bash\n", "    shell: bash {0}\n"},
		{"step may fail", ci, "      - name: E2E tests\n", "      - name: E2E tests\n        continue-on-error: true\n"},
		{"summary may fail", tier3, `cmd/summary "${args[@]}"`, `cmd/summary "${args[@]}" || true`},
		{"summary not last", tier3, `cmd/summary "${args[@]}"`, "cmd/summary \"${args[@]}\"\n          true"},
		{"summary not required", tier3, " --require-pass ", " "},
		{"summary skipped", ci, "if: always()\n        run: >-\n          " + tier1Summary,
			"if: false\n        run: >-\n          " + tier1Summary},
	}
	for _, e := range edits {
		t.Run(e.name, func(t *testing.T) {
			b := string(files[e.path])
			if n := strings.Count(b, e.old); n != 1 {
				t.Fatalf("%q is in %s %d times, want 1", e.old, e.path, n)
			}
			if got := switchedOff([]byte(strings.Replace(b, e.old, e.new, 1)), checkWorkflows[e.path]); len(got) == 0 {
				t.Error("the edit was not noticed")
			}
		})
	}
}

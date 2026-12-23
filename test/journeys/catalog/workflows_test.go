package catalog_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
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
	Env         any                    `json:"env"`
	Jobs        map[string]workflowJob `json:"jobs"`
}

// workflowJob's name, if and needs decide whether it runs and under which
// check name. GitHub counts a skipped job as passing, and waits forever for a
// missing name.
type workflowJob struct {
	Name        string         `json:"name"`
	If          string         `json:"if"`
	Needs       any            `json:"needs"`
	Permissions any            `json:"permissions"`
	Defaults    any            `json:"defaults"`
	Env         any            `json:"env"`
	Continue    any            `json:"continue-on-error"`
	Steps       []workflowStep `json:"steps"`
}

type workflowStep struct {
	Name     string            `json:"name"`
	If       string            `json:"if"`
	Env      map[string]string `json:"env"`
	Run      string            `json:"run"`
	Shell    string            `json:"shell"`
	Dir      string            `json:"working-directory"`
	Continue any               `json:"continue-on-error"`
}

const (
	checkTriggers    = `{"merge_group":null,"pull_request":null,"push":{"tags":["v*"]},"workflow_dispatch":null}`
	checkPermissions = `{"contents":"read"}`
	checkDefaults    = `{"run":{"shell":"bash"}}`
	checkEnv         = `{"COMMIT":"${{ github.sha }}","QUEUE_BASE":"${{ github.event.merge_group.base_sha }}",` +
		`"QUEUE_HEAD":"${{ github.event.merge_group.head_sha }}"}`

	summaryArgs = `--require-pass --commit "$COMMIT" --queue-head "$QUEUE_HEAD" --queue-base "$QUEUE_BASE"`
)

func summaryStep(tier int, results string, env map[string]string) workflowStep {
	return workflowStep{Name: "Summary", If: "always()", Env: env,
		Run: fmt.Sprintf("go run ./test/journeys/cmd/summary --tier %d %s %s", tier, summaryArgs, results)}
}

// checkWorkflows are the jobs behind the required check names
// (docs/architecture/contracts.md, "Required check names"), with the steps
// that run their tests and judge the results, word for word. A deliberate
// change to one of them is made here too.
var checkWorkflows = map[string]map[string]workflowJob{
	".github/workflows/ci.yml": {
		"pins": {},
		"tier1": {Steps: []workflowStep{
			{Name: "Unit and chart tests", Run: "go test ./... -race -cover -count=1 -json | tee unit.json"},
			summaryStep(1, "--results unit.json", nil),
		}},
		"tier2-e2e": {Steps: []workflowStep{
			{Name: "E2E tests", Run: "go test -tags e2e ./test/e2e/... -json -count=1 -timeout 30m | tee e2e.json"},
			{Name: "Integration tests against us-e2e",
				If:  "${{ !cancelled() && steps.up.outcome == 'success' }}",
				Env: map[string]string{"USER_SECRETS_TEST_KUBECONFIG": ".kube/e2e"},
				Run: "go test -tags integration ./internal/... -json -count=1 | tee integration.json"},
			summaryStep(2, "--results e2e.json,integration.json", nil),
		}},
		"tier2-policy": {Name: "tier2-policy (${{ matrix.k8s }})", Needs: "pins", Steps: []workflowStep{
			{Name: "Drop committed transcript", Env: map[string]string{"K8S": "${{ matrix.k8s }}"},
				Run: `rm -f -- "test/policy/results/$K8S.txt"`},
			{Name: "Policy matrix", Env: map[string]string{"K8S_VERSION": "${{ matrix.k8s }}"}, Run: "make policy-test"},
			summaryStep(2, `--policy-results "test/policy/results/$K8S.txt"`, map[string]string{"K8S": "${{ matrix.k8s }}"}),
		}},
	},
	".github/workflows/journeys.yml": {
		"tier3": {If: "github.event_name != 'pull_request'", Steps: []workflowStep{
			{Name: "Journeys", Run: `echo "journeys $(date +%s)" >> "$RUNNER_TEMP/tier3-marks"
# Only the journeys package: the catalog, gate and summary tests under
# test/journeys are Tier 1 and run there.
go test -tags journeys ./test/journeys -json -count=1 -timeout 30m | tee journeys.json`},
			{Name: "Summary", If: "always()",
				Env: map[string]string{
					"NIC_TAG":    "${{ steps.gate.outputs.nic-tag }}",
					"NIC_COMMIT": "${{ steps.gate.outputs.nic-commit }}",
				},
				Run: `args=(--tier 3 --require-pass --commit "$COMMIT" --queue-head "$QUEUE_HEAD" --queue-base "$QUEUE_BASE"
  --results journeys.json --nic-tag "$NIC_TAG" --nic-commit "$NIC_COMMIT")
if [[ -f "$RUNNER_TEMP/tier3-timing.md" ]]; then
  args+=(--timing "$(cat "$RUNNER_TEMP/tier3-timing.md")")
fi
if [[ -f "$RUNNER_TEMP/tier3-resources.md" ]]; then
  args+=(--resources "$(cat "$RUNNER_TEMP/tier3-resources.md")")
fi
go run ./test/journeys/cmd/summary "${args[@]}"`},
		}},
	},
}

// switchedOff returns the ways in which files let a required check be skipped,
// or pass although its tests did not. It runs inside Tier 1, so it cannot stop
// a change that switches Tier 1 itself off, or a change to both sides: the
// review of .github/workflows is the control for those.
func switchedOff(files map[string][]byte) []string {
	var bad []string
	add := func(format string, a ...any) { bad = append(bad, fmt.Sprintf(format, a...)) }
	differs := func(what string, got, want any) {
		w, isJSON := want.(string)
		if !isJSON {
			b, _ := json.Marshal(want)
			w = string(b)
		}
		if g, err := json.Marshal(got); err != nil || !sameJSON(g, w) {
			add("%s: %s, want %s", what, g, w)
		}
	}
	for path := range checkWorkflows {
		if files[path] == nil {
			add("no %s", path)
		}
	}
	for _, path := range slices.Sorted(maps.Keys(files)) {
		var wf workflow
		if err := yaml.Unmarshal(files[path], &wf); err != nil {
			add("%s: %v", path, err)
			continue
		}
		jobs, required := checkWorkflows[path]
		if !required {
			for id, job := range wf.Jobs {
				if takesCheckName(id) || takesCheckName(job.Name) {
					add("%s: job %s (%s) can report under a required check's name", path, id, job.Name)
				}
			}
			continue
		}
		differs(path+" on", wf.On, checkTriggers)
		differs(path+" permissions", wf.Permissions, checkPermissions)
		differs(path+" defaults", wf.Defaults, checkDefaults)
		differs(path+" env", wf.Env, checkEnv)
		differs(path+" jobs", slices.Sorted(maps.Keys(wf.Jobs)), slices.Sorted(maps.Keys(jobs)))
		for id, want := range jobs {
			got := wf.Jobs[id]
			got.Steps = nil
			for i, s := range wf.Jobs[id].Steps {
				s.Run = strings.TrimSpace(s.Run)
				named := slices.ContainsFunc(want.Steps, func(w workflowStep) bool { return w.Name == s.Name })
				if named || i == len(wf.Jobs[id].Steps)-1 && len(want.Steps) > 0 { // the summary comes last
					got.Steps = append(got.Steps, s)
				} else if s.Continue != nil || s.Shell != "" {
					add("%s job %s: step %q sets continue-on-error or shell", path, id, s.Name)
				}
			}
			differs(path+" job "+id, got, want)
		}
	}
	return bad
}

// sameJSON compares after json.Marshal's escaping of &, < and >.
func sameJSON(got []byte, want string) bool {
	var g, w any
	if json.Unmarshal(got, &g) != nil || json.Unmarshal([]byte(want), &w) != nil {
		return false
	}
	a, _ := json.Marshal(g)
	b, _ := json.Marshal(w)
	return string(a) == string(b)
}

// takesCheckName reports whether a job called name could report as a required
// check. A name with an expression could be anything.
func takesCheckName(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(name, "tier") || strings.Contains(name, "${{")
}

func TestRequiredChecksAreNotSwitchedOff(t *testing.T) {
	files := workflowFiles(t, repoRoot(t))
	for _, e := range switchedOff(files) {
		t.Error(e)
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
		{"Go flags for the workflow", tier3, "\nenv:\n", "\nenv:\n  GOFLAGS: -exec=true\n"},
		{"Go flags for a job", ci, "  tier1:\n", "  tier1:\n    env: {GOFLAGS: -exec=true}\n"},
		{"Go flags for a step", ci, "      - name: E2E tests\n",
			"      - name: E2E tests\n        env: {GOFLAGS: -exec=true}\n"},
		{"step may fail", ci, "      - name: E2E tests\n", "      - name: E2E tests\n        continue-on-error: true\n"},
		{"another step may fail", ci, "      - name: Policy matrix versions from ci/pins.env\n",
			"      - name: Policy matrix versions from ci/pins.env\n        continue-on-error: true\n"},
		{"tests may fail", ci, "| tee unit.json", "| tee unit.json || true"},
		{"journeys may fail", tier3, "| tee journeys.json", "| tee journeys.json || true"},
		{"failure lost in the pipe", ci, "run: go test ./... ", "run: set +o pipefail; go test ./... "},
		{"fewer packages", ci, "go test ./... ", "go test ./test/... "},
		{"old transcript kept", ci, "rm -f -- ", "echo "},
		{"summary may fail", tier3, `cmd/summary "${args[@]}"`, `cmd/summary "${args[@]}" || true`},
		{"summary not last", tier3, `cmd/summary "${args[@]}"`, "cmd/summary \"${args[@]}\"\n          true"},
		{"step after the summary", tier3, `cmd/summary "${args[@]}"`,
			"cmd/summary \"${args[@]}\"\n      - name: Clean up\n        run: rm journeys.json"},
		{"summary not required", tier3, " --require-pass ", " "},
		{"summary not required by a later flag", ci, "--results unit.json", "--results unit.json --require-pass=false"},
		{"flag only in a comment", tier3, "args=(--tier 3 --require-pass ", "# --require-pass \n          args=(--tier 3 "},
		{"go replaced", tier3, "args=(--tier 3", "go() { command go \"$@\" || return 0; }\n          args=(--tier 3"},
		{"no check in scope", ci, "--results unit.json", "--results unit.json --policy-results x --results="},
		{"summary skipped", ci, "if: always()\n        run: >-\n          " + tier1Summary,
			"if: false\n        run: >-\n          " + tier1Summary},
	}
	for _, e := range edits {
		t.Run(e.name, func(t *testing.T) {
			b := string(files[e.path])
			if n := strings.Count(b, e.old); n != 1 {
				t.Fatalf("%q is in %s %d times, want 1", e.old, e.path, n)
			}
			edited := maps.Clone(files)
			edited[e.path] = []byte(strings.Replace(b, e.old, e.new, 1))
			if len(switchedOff(edited)) == 0 {
				t.Error("the edit was not noticed")
			}
		})
	}
	others := []struct {
		name, workflow string
		noticed        bool
	}{
		{"job id of a check", "jobs: {tier3: {}}", true},
		{"job name of a check", "jobs: {x: {name: tier1}}", true},
		{"job name of a matrix check", "jobs: {x: {name: tier2-policy (v9.1.1)}}", true},
		{"computed job name", "jobs: {x: {name: '${{ matrix.n }}'}}", true},
		{"another job", "jobs: {release: {name: Release}}", false},
	}
	for _, o := range others {
		t.Run("other workflow: "+o.name, func(t *testing.T) {
			edited := maps.Clone(files)
			edited[".github/workflows/other.yml"] = []byte(o.workflow)
			if got := switchedOff(edited); (len(got) > 0) != o.noticed {
				t.Errorf("switchedOff = %q, want noticed %v", got, o.noticed)
			}
		})
	}
	t.Run("workflow removed", func(t *testing.T) {
		edited := maps.Clone(files)
		delete(edited, tier3)
		if len(switchedOff(edited)) == 0 {
			t.Error("the removal was not noticed")
		}
	})
}

package main

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nebari-dev/nebari-user-secrets/test/journeys/catalog"
)

func TestMergeFilesPolicyResults(t *testing.T) {
	dir := t.TempDir()
	transcript := filepath.Join(dir, "v9.1.0.txt")
	if err := os.WriteFile(transcript, []byte("### v9.1.0\n== a\nPASS  x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "v9.2.0.txt")
	tests := []struct {
		name       string
		list       string
		want       catalog.Results
		wantErr    bool
		wantStderr string
	}{
		{name: "a transcript", list: transcript, want: catalog.Results{"run.sh:a": "pass"}},
		{
			// The tier2-policy job deletes the committed transcript before
			// the matrix runs, so a matrix that never ran leaves no file and
			// its checks show as not run.
			name:       "a missing transcript is no results",
			list:       missing,
			want:       catalog.Results{},
			wantStderr: missing + " not found",
		},
		{
			name:       "a missing transcript beside a present one",
			list:       missing + "," + transcript,
			want:       catalog.Results{"run.sh:a": "pass"},
			wantStderr: missing + " not found",
		},
		{name: "a transcript that cannot be read", list: dir, wantErr: true},
		{name: "no transcripts", list: "", want: catalog.Results{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := catalog.Results{}
			var stderr bytes.Buffer
			err := mergeFiles(got, tt.list, catalog.ParsePolicyTranscript, &stderr)
			if (err != nil) != tt.wantErr {
				t.Fatalf("mergeFiles(%q) error = %v, wantErr %v", tt.list, err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if !maps.Equal(got, tt.want) {
				t.Errorf("mergeFiles(%q) results = %v, want %v", tt.list, got, tt.want)
			}
			if tt.wantStderr == "" && stderr.Len() != 0 {
				t.Errorf("stderr = %q, want empty", stderr.String())
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

// run fails with --require-pass when a covered check of the job's own kind did
// not pass, and only reports it otherwise.
func TestRunRequirePass(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("ci/pins.env", "A=1\n")
	write("test/journeys/catalog.yaml", `platform_checks:
  - {id: P1, tier: 2, status: covered, tests: [TestGo, "run.sh:a"]}
`)
	goPass := write("pass.json", `{"Action":"pass","Test":"TestGo"}`+"\n")
	goSkip := write("skip.json", `{"Action":"skip","Test":"TestGo"}`+"\n")
	otherFailed := write("other.json",
		`{"Action":"pass","Test":"TestGo"}`+"\n"+`{"Action":"fail","Test":"TestOther"}`+"\n")
	noBuild := write("build.json", `{"Action":"pass","Test":"TestGo"}`+"\n"+`{"Action":"fail","Package":"p"}`+"\n")
	policyPass := write("pass.txt", "== a\nPASS  x\n")
	policyNone := write("none.txt", "== a\n")
	t.Chdir(dir)
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	tests := []struct {
		name    string
		args    []string
		wantErr bool
	}{
		{name: "Go tests passed", args: []string{"--require-pass", "--results", goPass}},
		{name: "Go test skipped", args: []string{"--require-pass", "--results", goSkip}, wantErr: true},
		{name: "Go results missing", args: []string{"--require-pass", "--results", "gone.json"}, wantErr: true},
		{name: "a test of no check failed", args: []string{"--require-pass", "--results", otherFailed}, wantErr: true},
		{name: "a package failed", args: []string{"--require-pass", "--results", noBuild}, wantErr: true},
		{name: "policy section passed", args: []string{"--require-pass", "--policy-results", policyPass}},
		{name: "policy section without a check", args: []string{"--require-pass", "--policy-results", policyNone},
			wantErr: true},
		{name: "not required", args: []string{"--results", goSkip}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			err := run(append([]string{"--tier", "2"}, tt.args...), &out, &bytes.Buffer{})
			if (err != nil) != tt.wantErr {
				t.Fatalf("run() error = %v, wantErr %v", err, tt.wantErr)
			}
			if !strings.Contains(out.String(), "| P1 | covered |") {
				t.Errorf("the summary was not written:\n%s", out.String())
			}
		})
	}
}

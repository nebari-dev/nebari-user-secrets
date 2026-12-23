// Package gate finds the NIC release Tier 3 installs: the latest one, which
// must contain the commit that added the cluster CA.
package gate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ReleaseAPI is the slice of the GitHub API the gate needs.
type ReleaseAPI interface {
	// LatestRelease returns the latest release's tag and the commit it points at.
	LatestRelease(ctx context.Context) (tag, commit string, err error)
	// Contains reports whether tag contains commit.
	Contains(ctx context.Context, tag, commit string) (bool, error)
}

// Release is the NIC release to install.
type Release struct {
	Tag, Commit string
}

var (
	commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// Any other name makes the deploy action build that ref from source instead
	// of downloading a release and checking its attestation.
	tagRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
)

// GitHubOutput renders r as $GITHUB_OUTPUT lines. It rejects a tag or commit
// that is not vX.Y.Z or 40 lowercase hex digits, so an API value
// cannot add or override output lines.
func (r Release) GitHubOutput() (string, error) {
	if !tagRE.MatchString(r.Tag) {
		return "", fmt.Errorf("release tag %q is not vX.Y.Z", r.Tag)
	}
	if !commitRE.MatchString(r.Commit) {
		return "", fmt.Errorf("release commit %q is not 40 lowercase hex digits", r.Commit)
	}
	return fmt.Sprintf("nic-tag=%s\nnic-commit=%s\n", r.Tag, r.Commit), nil
}

// Latest returns the latest release, or an error if it does not contain
// required: Tier 3 never passes by skipping. A failing call is retried up to
// attempts times, sleeping backoff times the attempt number between tries.
func Latest(ctx context.Context, api ReleaseAPI, required string, attempts int,
	backoff time.Duration) (Release, error) {
	var r Release
	err := retry(ctx, attempts, backoff, func() error {
		var err error
		r.Tag, r.Commit, err = api.LatestRelease(ctx)
		return err
	})
	if err != nil {
		return Release{}, fmt.Errorf("latest release: %w", err)
	}
	var contains bool
	err = retry(ctx, attempts, backoff, func() error {
		var err error
		contains, err = api.Contains(ctx, r.Tag, required)
		return err
	})
	if err != nil {
		return Release{}, fmt.Errorf("compare %s...%s: %w", required, r.Tag, err)
	}
	if !contains {
		return Release{}, fmt.Errorf("latest release %s does not contain the required commit %s", r.Tag, required)
	}
	return r, nil
}

func retry(ctx context.Context, attempts int, backoff time.Duration, f func() error) error {
	if attempts < 1 {
		attempts = 1
	}
	var err error
	for i := 1; i <= attempts; i++ {
		if err = f(); err == nil {
			return nil
		}
		if i == attempts {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(i) * backoff):
		}
	}
	return err
}

// GitHubAPI implements ReleaseAPI over the GitHub REST API.
type GitHubAPI struct {
	c       *http.Client
	baseURL string
	repo    string
	token   string
}

// NewGitHubAPI returns a client for repo ("owner/name") at baseURL. The token
// is sent as a bearer token and never logged.
func NewGitHubAPI(c *http.Client, baseURL, repo, token string) *GitHubAPI {
	return &GitHubAPI{c: c, baseURL: strings.TrimRight(baseURL, "/"), repo: repo, token: token}
}

// LatestRelease implements ReleaseAPI.
func (g *GitHubAPI) LatestRelease(ctx context.Context) (string, string, error) {
	var rel struct {
		TagName string `json:"tag_name"`
	}
	if err := g.get(ctx, "/repos/"+g.repo+"/releases/latest", &rel); err != nil {
		return "", "", err
	}
	if rel.TagName == "" {
		return "", "", fmt.Errorf("latest release has no tag_name")
	}
	var c struct {
		SHA string `json:"sha"`
	}
	if err := g.get(ctx, "/repos/"+g.repo+"/commits/"+url.PathEscape(rel.TagName), &c); err != nil {
		return "", "", err
	}
	if c.SHA == "" {
		return "", "", fmt.Errorf("commit for tag %s has no sha", rel.TagName)
	}
	return rel.TagName, c.SHA, nil
}

// Contains implements ReleaseAPI: compare commit...tag reports the tag as
// ahead of (or identical to) the commit when it contains it.
func (g *GitHubAPI) Contains(ctx context.Context, tag, commit string) (bool, error) {
	var cmp struct {
		Status string `json:"status"`
	}
	path := "/repos/" + g.repo + "/compare/" + url.PathEscape(commit) + "..." + url.PathEscape(tag) + "?per_page=1"
	if err := g.get(ctx, path, &cmp); err != nil {
		return false, err
	}
	switch cmp.Status {
	case "ahead", "identical":
		return true, nil
	case "behind", "diverged":
		return false, nil
	}
	return false, fmt.Errorf("unexpected compare status %q", cmp.Status)
}

func (g *GitHubAPI) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if g.token != "" {
		req.Header.Set("Authorization", "Bearer "+g.token)
	}
	resp, err := g.c.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		return fmt.Errorf("GET %s: %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

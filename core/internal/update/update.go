// Package update checks GitHub Releases for a newer app version.
// Download mirrors (Enzonic/pluwen) are tried by the UI layer using the
// same asset names; this package only resolves version + asset URLs.
package update

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The release check uses the same safe client as component downloads
// (SafeDialContext, Proxy nil, https-only redirects, hard timeout) so a
// hung or hostile network cannot wedge or reroute the UI request;
// callers may additionally pass a deadline context. Built per call so
// the test transport override is honoured.

// ValidOwnerRepo reports whether s is exactly "owner/repo" with GitHub-legal
// characters. Anything else (path traversal, query smuggling, full URLs) is
// rejected before it can reach the request URL.
func ValidOwnerRepo(s string) bool {
	owner, repo, ok := strings.Cut(s, "/")
	if !ok || owner == "" || repo == "" || strings.Contains(repo, "/") {
		return false
	}
	for _, part := range []string{owner, repo} {
		if part == "." || part == ".." {
			return false
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
				c == '-' || c == '_' || c == '.') {
				return false
			}
		}
	}
	return true
}

type Release struct {
	Tag     string            `json:"tag"`
	Name    string            `json:"name"`
	Notes   string            `json:"notes"`
	Assets  map[string]string `json:"assets"`
	HTMLURL string            `json:"html_url"`
}

// CheckGitHub returns the newest stable release. Use CheckGitHubChannel
// with includePrerelease=true when the user opts into preview builds.
func CheckGitHub(ctx context.Context, ownerRepo string) (*Release, error) {
	return CheckGitHubChannel(ctx, ownerRepo, false)
}

func CheckGitHubChannel(ctx context.Context, ownerRepo string, includePrerelease bool) (*Release, error) {
	if !ValidOwnerRepo(ownerRepo) {
		return nil, fmt.Errorf("仓库名不合法（应为 owner/repo）: %q", ownerRepo)
	}
	owner, repo, _ := strings.Cut(ownerRepo, "/")
	reqURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases?per_page=30",
		url.PathEscape(owner), url.PathEscape(repo))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := newSafeClient(20 * time.Second).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub Releases HTTP %d", resp.StatusCode)
	}
	var raw []struct {
		TagName    string `json:"tag_name"`
		Name       string `json:"name"`
		Body       string `json:"body"`
		HTMLURL    string `json:"html_url"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
		Assets     []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&raw); err != nil {
		return nil, err
	}
	// Pick the highest version, not merely the first listed: the API orders
	// by creation time, so a hotfix to an old line must not shadow a newer
	// release, and beta.10 must outrank beta.2 (see Compare).
	var best *Release
	for _, r := range raw {
		if r.Draft || (r.Prerelease && !includePrerelease) {
			continue
		}
		rel := &Release{Tag: r.TagName, Name: r.Name, Notes: r.Body, Assets: map[string]string{}}
		if validateHTTPSURL(r.HTMLURL) == nil {
			rel.HTMLURL = r.HTMLURL
		}
		for _, a := range r.Assets {
			// Only https public asset URLs are ever handed to the
			// downloader/UI; anything else from the API is dropped.
			if a.Name != "" && validateHTTPSURL(a.URL) == nil {
				rel.Assets[a.Name] = a.URL
			}
		}
		if best == nil || Compare(rel.Tag, best.Tag) > 0 {
			best = rel
		}
	}
	if best == nil {
		return nil, fmt.Errorf("没有可用发布")
	}
	return best, nil
}

// IsNewer reports whether candidate is a newer version than current.
// Comparison is numeric per dotted segment, including prerelease segments:
// beta.10 > beta.2 (plain string order would get this wrong), and a release
// outranks its prereleases (1.0.0 > 1.0.0-beta.10 > 1.0.0-alpha.1).
// A leading "v" and "+build" metadata are ignored.
func IsNewer(current, candidate string) bool {
	return Compare(candidate, current) > 0
}

// Compare returns -1, 0 or 1 as a is older than, equal to, or newer than b.
func Compare(a, b string) int {
	ap, apre := normalize(a)
	bp, bpre := normalize(b)
	return compareVersions(ap, apre, bp, bpre)
}

func normalize(v string) (parts []int, pre string) {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	if i := strings.Index(v, "+"); i >= 0 { // build metadata never orders
		v = v[:i]
	}
	if i := strings.Index(v, "-"); i >= 0 {
		pre = v[i+1:]
		v = v[:i]
	}
	for _, p := range strings.Split(v, ".") {
		parts = append(parts, parseVersionSegment(p))
	}
	return
}

func compareVersions(aParts []int, aPre string, bParts []int, bPre string) int {
	n := len(aParts)
	if len(bParts) > n {
		n = len(bParts)
	}
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(aParts) {
			av = aParts[i]
		}
		if i < len(bParts) {
			bv = bParts[i]
		}
		if av != bv {
			if av > bv {
				return 1
			}
			return -1
		}
	}
	if aPre == bPre {
		return 0
	}
	if aPre == "" { // release > prerelease
		return 1
	}
	if bPre == "" {
		return -1
	}
	as := strings.Split(aPre, ".")
	bs := strings.Split(bPre, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		if c := comparePreSegment(as[i], bs[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(as) > len(bs):
		return 1
	case len(as) < len(bs):
		return -1
	}
	return 0
}

// comparePreSegment orders one prerelease segment: numeric segments compare
// numerically (10 > 2) and sort before alphanumeric ones (semver rule);
// alphanumeric segments compare lexically (alpha < beta < rc).
func comparePreSegment(a, b string) int {
	an, aerr := parseUint(a)
	bn, berr := parseUint(b)
	switch {
	case aerr == nil && berr == nil:
		switch {
		case an > bn:
			return 1
		case an < bn:
			return -1
		}
		return 0
	case aerr == nil:
		return -1
	case berr == nil:
		return 1
	case a > b:
		return 1
	case a < b:
		return -1
	}
	return 0
}

// parseVersionSegment parses a leading numeric run, clamped so a huge
// segment from a hostile tag cannot overflow and wrap to a small value.
func parseVersionSegment(p string) int {
	const clamp = 1 << 30
	n := 0
	for _, c := range p {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
		if n > clamp {
			return clamp
		}
	}
	return n
}

func parseUint(s string) (uint64, error) {
	if s == "" {
		return 0, fmt.Errorf("empty")
	}
	var n uint64
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("not numeric")
		}
		if n > (1<<64-1-9)/10 { // clamp instead of wrapping
			return 1<<64 - 1, nil
		}
		n = n*10 + uint64(c-'0')
	}
	return n, nil
}

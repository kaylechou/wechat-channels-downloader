// Package capture parses WeChat Channels detail responses (web and LiteApp
// shapes) into normalized media items.
//
// Hardening: JSON is decoded with UseNumber so decodeKey is parsed as an
// exact integer (never float64); a generic "key" field is not a decodeKey;
// media URLs must be https on an allowed Tencent CDN host (a ".mp4"
// substring in a query string captures nothing); walk depth/node count and
// the Store size are capped.
package capture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type Spec struct {
	Width    int    `json:"width,omitempty"`
	Height   int    `json:"height,omitempty"`
	Bitrate  int    `json:"bitrate,omitempty"`
	URL      string `json:"url,omitempty"`
	SpecID   string `json:"spec_id,omitempty"`
	FileSize int64  `json:"file_size,omitempty"`
}

type Item struct {
	ID         string    `json:"id"`
	Title      string    `json:"title"`
	Author     string    `json:"author,omitempty"`
	CoverURL   string    `json:"cover_url,omitempty"`
	MediaURL   string    `json:"media_url"`
	DecodeKey  uint64    `json:"decode_key,omitempty"`
	HasKey     bool      `json:"has_key"`
	FileSize   int64     `json:"file_size,omitempty"`
	Specs      []Spec    `json:"specs,omitempty"`
	SourceHost string    `json:"source_host,omitempty"`
	CapturedAt time.Time `json:"captured_at"`
}

var (
	urlKeys   = []string{"url", "mediaUrl", "media_url", "videoUrl", "video_url", "playUrl", "play_url", "downloadUrl"}
	keyKeys   = []string{"decodeKey", "decode_key", "decodekey"} // NOT generic "key"
	titleKeys = []string{"title", "desc", "description", "caption", "objectDesc", "feedTitle"}
	coverKeys = []string{"coverUrl", "cover_url", "thumbUrl", "thumb_url", "cover", "poster"}
	sizeKeys  = []string{"fileSize", "file_size", "filesize", "size"}
)

// allowedMediaSuffixes mirrors rules' media roots; capture must not depend
// on a (possibly hot-updated) rule file to decide what is a media URL.
var allowedMediaSuffixes = []string{"video.qq.com", "weixin.qq.com", "qpic.cn", "qlogo.cn"}

// ValidMediaURL reports whether raw is an https URL on an allowed CDN host.
func ValidMediaURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.User != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" || net.ParseIP(host) != nil {
		return false
	}
	if p := u.Port(); p != "" && p != "443" {
		return false
	}
	for _, suf := range allowedMediaSuffixes {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return true
		}
	}
	// finder.video.qq.com etc. are covered by video.qq.com above.
	return false
}

func looksLikeMediaURL(raw string) bool {
	if !ValidMediaURL(raw) {
		return false
	}
	u, _ := url.Parse(raw)
	p := strings.ToLower(u.Path)
	// Host alone is not enough: require a media-looking path/query so a
	// generic page URL on a CDN host (or a generic "key" field) captures
	// nothing.
	return strings.HasSuffix(p, ".mp4") ||
		strings.Contains(p, "stodownload") ||
		u.Query().Get("encfilekey") != ""
}

const (
	maxWalkDepth = 64
	maxWalkNodes = 200000
	maxItems     = 1000
)

// ParseJSON extracts media items from an arbitrary detail-response JSON body.
func ParseJSON(body []byte, sourceHost string) ([]Item, error) {
	if len(body) > 16<<20 {
		return nil, fmt.Errorf("响应过大，拒绝解析")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root any
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	var items []Item
	nodes := 0
	var walk func(node any, ctx map[string]string, depth int)
	walk = func(node any, ctx map[string]string, depth int) {
		nodes++
		if depth > maxWalkDepth || nodes > maxWalkNodes || len(items) >= maxItems {
			return
		}
		switch v := node.(type) {
		case map[string]any:
			next := cloneCtx(ctx)
			for _, k := range titleKeys {
				if s, ok := v[k].(string); ok && s != "" && next["title"] == "" {
					next["title"] = capRunes(s, 500)
				}
			}
			if s, ok := v["nickname"].(string); ok && next["author"] == "" {
				next["author"] = capRunes(s, 200)
			}
			if c := firstString(v, coverKeys); c != "" && next["cover"] == "" && ValidMediaURL(c) {
				next["cover"] = c
			}
			if it, ok := mediaItem(v, next, sourceHost); ok {
				items = append(items, it)
			}
			for _, child := range v {
				walk(child, next, depth+1)
			}
		case []any:
			for _, child := range v {
				walk(child, ctx, depth+1)
			}
		}
	}
	walk(root, map[string]string{}, 0)
	// Drop spec sub-entries also picked up as standalone items.
	specURLs := map[string]bool{}
	for _, it := range items {
		for _, sp := range it.Specs {
			if sp.URL != "" && sp.URL != it.MediaURL {
				specURLs[sp.URL] = true
			}
		}
	}
	filtered := items[:0]
	for _, it := range items {
		if specURLs[it.MediaURL] && !it.HasKey {
			continue
		}
		filtered = append(filtered, it)
	}
	items = filtered
	// De-duplicate by media URL, keeping/updating to the keyed entry.
	seen := map[string]int{}
	out := items[:0]
	for _, it := range items {
		if idx, dup := seen[it.MediaURL]; dup {
			if it.HasKey && (!out[idx].HasKey || out[idx].DecodeKey != it.DecodeKey) {
				out[idx] = it
			}
			continue
		}
		seen[it.MediaURL] = len(out)
		out = append(out, it)
	}
	return out, nil
}

func mediaItem(m map[string]any, ctx map[string]string, host string) (Item, bool) {
	rawURL := firstString(m, urlKeys)
	if rawURL == "" || !ValidMediaURL(rawURL) {
		return Item{}, false
	}
	key, hasKey := decodeKeyOf(m)
	specs := specsOf(m)
	if !hasKey && len(specs) == 0 && !looksLikeMediaURL(rawURL) {
		return Item{}, false
	}
	title := ctx["title"]
	if title == "" {
		title = "视频号视频"
	}
	return Item{
		ID:         shortID(rawURL),
		Title:      title,
		Author:     ctx["author"],
		CoverURL:   ctx["cover"],
		MediaURL:   rawURL,
		DecodeKey:  key,
		HasKey:     hasKey,
		FileSize:   int64Of(m, sizeKeys),
		Specs:      specs,
		SourceHost: host,
		CapturedAt: time.Now(),
	}, true
}

// parseExactUint accepts only a plain non-negative decimal integer that
// fits uint64. Floats ("1.5", "1e3"), negatives and overflow are rejected
// instead of being silently distorted through float64.
func parseExactUint(s string) (uint64, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 20 {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == 0 {
		return 0, false
	}
	return n, true
}

func decodeKeyOf(m map[string]any) (uint64, bool) {
	for _, k := range keyKeys {
		switch v := m[k].(type) {
		case json.Number:
			if n, ok := parseExactUint(v.String()); ok {
				return n, true
			}
		case string:
			if n, ok := parseExactUint(v); ok {
				return n, true
			}
		case float64:
			// Only reachable for hand-built maps; accept only values a
			// float64 can represent exactly as an integer.
			if v > 0 && v == float64(uint64(v)) && v < 1<<53 {
				return uint64(v), true
			}
		}
	}
	return 0, false
}

func specsOf(m map[string]any) []Spec {
	for _, k := range []string{"spec", "specs", "specList", "spec_list", "videoQuality", "qualities"} {
		arr, ok := m[k].([]any)
		if !ok {
			continue
		}
		var out []Spec
		for _, e := range arr {
			em, ok := e.(map[string]any)
			if !ok {
				continue
			}
			s := Spec{
				Width:    intOf(em, "width"),
				Height:   intOf(em, "height"),
				Bitrate:  intOf(em, "bitrate"),
				URL:      firstString(em, urlKeys),
				FileSize: int64Of(em, sizeKeys),
			}
			if s.URL == "" {
				s.URL = firstString(em, []string{"specUrl", "spec_url"})
			}
			if s.URL != "" && !ValidMediaURL(s.URL) {
				s.URL = ""
			}
			if id := firstString(em, []string{"specId", "spec_id", "id"}); id != "" {
				s.SpecID = capRunes(id, 64)
			}
			out = append(out, s)
			if len(out) >= 32 {
				break
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func firstString(m map[string]any, keys []string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func int64Of(m map[string]any, keys []string) int64 {
	for _, k := range keys {
		switch v := m[k].(type) {
		case json.Number:
			if n, ok := parseExactUint(v.String()); ok && n <= 1<<62 {
				return int64(n)
			}
		case string:
			if n, ok := parseExactUint(v); ok && n <= 1<<62 {
				return int64(n)
			}
		case float64:
			if v > 0 && v == float64(int64(v)) && v < 1<<53 {
				return int64(v)
			}
		}
	}
	return 0
}

func intOf(m map[string]any, k string) int {
	n := int64Of(m, []string{k})
	if n > 1<<31-1 {
		return 0
	}
	return int(n)
}

func capRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max])
}

func cloneCtx(c map[string]string) map[string]string {
	n := make(map[string]string, len(c))
	for k, v := range c {
		n[k] = v
	}
	return n
}

func shortID(s string) string {
	h := uint64(1469598103934665603)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return fmt.Sprintf("%012x", h&0xffffffffffff)
}

// MaxStoreItems caps the capture list; oldest entries are evicted.
const MaxStoreItems = 500
const maxSubscribers = 64

// Store is a concurrency-safe, size-capped capture list.
type Store struct {
	mu    sync.Mutex
	items []Item
	byID  map[string]int
	subs  []chan Item
}

func NewStore() *Store { return &Store{byID: map[string]int{}} }

func (s *Store) Add(items []Item) []Item {
	s.mu.Lock()
	var added []Item
	for _, it := range items {
		if idx, ok := s.byID[it.ID]; ok {
			// Same URL with a new/changed decodeKey must update, not be
			// dropped as a duplicate.
			if it.HasKey && (!s.items[idx].HasKey || s.items[idx].DecodeKey != it.DecodeKey) {
				s.items[idx] = it
				added = append(added, it)
			}
			continue
		}
		s.byID[it.ID] = len(s.items)
		s.items = append(s.items, it)
		added = append(added, it)
	}
	for len(s.items) > MaxStoreItems {
		drop := len(s.items) - MaxStoreItems
		s.items = append([]Item(nil), s.items[drop:]...)
		s.byID = make(map[string]int, len(s.items))
		for i, it := range s.items {
			s.byID[it.ID] = i
		}
	}
	subs := append([]chan Item(nil), s.subs...)
	s.mu.Unlock()
	for _, it := range added {
		for _, ch := range subs {
			select {
			case ch <- it:
			default:
			}
		}
	}
	return added
}

func (s *Store) List() []Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Item(nil), s.items...)
}

func (s *Store) Get(id string) (Item, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.byID[id]
	if !ok {
		return Item{}, false
	}
	return s.items[idx], true
}

// Delete removes one capture by id (UI delete-record). Returns false
// when the id is unknown.
func (s *Store) Delete(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx, ok := s.byID[id]
	if !ok {
		return false
	}
	s.items = append(s.items[:idx], s.items[idx+1:]...)
	s.byID = make(map[string]int, len(s.items))
	for i, it := range s.items {
		s.byID[it.ID] = i
	}
	return true
}

// Subscribe returns a channel, or nil when the subscriber cap is reached.
func (s *Store) Subscribe() <-chan Item {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.subs) >= maxSubscribers {
		return nil
	}
	ch := make(chan Item, 16)
	s.subs = append(s.subs, ch)
	return ch
}

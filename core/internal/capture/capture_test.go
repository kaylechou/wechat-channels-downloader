package capture

import "testing"

func TestParseDetail(t *testing.T) {
	body := []byte(`{"data":{"object":{"objectDesc":{"desc":"测试标题","media":[
		{"url":"https://finder.video.qq.com/251/20302/stodownload?encfilekey=abc","decodeKey":2136343393,
		 "spec":[{"width":720,"height":1280,"url":"https://finder.video.qq.com/x"}]}]},
		"contact":{"nickname":"作者甲"}}}}`)
	items, err := ParseJSON(body, "channels.weixin.qq.com")
	if err != nil || len(items) != 1 {
		t.Fatalf("items=%v err=%v", items, err)
	}
	it := items[0]
	if !it.HasKey || it.DecodeKey != 2136343393 || it.Title != "测试标题" || len(it.Specs) != 1 {
		t.Fatalf("bad item %+v", it)
	}
}

func TestParseIgnoresNonMedia(t *testing.T) {
	items, _ := ParseJSON([]byte(`{"a":{"url":"https://example.com/page"}}`), "x")
	if len(items) != 0 {
		t.Fatalf("expected none, got %v", items)
	}
}

func TestDecodeKeyExactInteger(t *testing.T) {
	// 2^64-1 must survive exactly (float64 would round it).
	items, err := ParseJSON([]byte(`{"media":[{"url":"https://finder.video.qq.com/v.mp4","decodeKey":18446744073709551615}]}`), "h")
	if err != nil || len(items) != 1 || items[0].DecodeKey != 18446744073709551615 {
		t.Fatalf("max uint64 key distorted: %+v err=%v", items, err)
	}
	// Negative / fractional / exponent / overflow keys are not keys.
	for _, bad := range []string{`-5`, `1.5`, `1e3`, `18446744073709551616`, `"12x"`, `"-9"`} {
		body := []byte(`{"media":[{"url":"https://finder.video.qq.com/v.mp4","decodeKey":` + bad + `}]}`)
		items, _ := ParseJSON(body, "h")
		if len(items) == 1 && items[0].HasKey {
			t.Errorf("bad decodeKey %s accepted as %d", bad, items[0].DecodeKey)
		}
	}
	// Generic "key" is not a decodeKey.
	items, _ = ParseJSON([]byte(`{"media":[{"url":"https://finder.video.qq.com/page","key":12345}]}`), "h")
	if len(items) != 0 {
		t.Fatalf("generic key misrecognized: %+v", items)
	}
	// String key + FileSize parsing.
	items, _ = ParseJSON([]byte(`{"media":[{"url":"https://finder.video.qq.com/v.mp4","decodeKey":"2136343393","fileSize":9876543210,"spec":[{"url":"https://finder.video.qq.com/s.mp4","file_size":"12345"}]}]}`), "h")
	if len(items) != 1 || items[0].DecodeKey != 2136343393 || items[0].FileSize != 9876543210 ||
		len(items[0].Specs) != 1 || items[0].Specs[0].FileSize != 12345 {
		t.Fatalf("string key/FileSize parse bad: %+v", items)
	}
}

func TestCaptureRejectsLookalikeURLs(t *testing.T) {
	for _, u := range []string{
		"https://evil.com/v.mp4",
		"https://finder.video.qq.com.evil.com/v.mp4",
		"http://finder.video.qq.com/v.mp4",
		"https://evil.com/page?x=.mp4",
		"https://127.0.0.1/v.mp4",
	} {
		body := []byte(`{"media":[{"url":"` + u + `","decodeKey":42}]}`)
		if items, _ := ParseJSON(body, "h"); len(items) != 0 {
			t.Errorf("lookalike URL captured: %s -> %+v", u, items)
		}
	}
}

func TestStoreCapAndKeyUpdate(t *testing.T) {
	s := NewStore()
	mk := func(id string, key uint64) Item {
		return Item{ID: id, MediaURL: "https://finder.video.qq.com/" + id, DecodeKey: key, HasKey: key != 0}
	}
	s.Add([]Item{mk("a", 0)})
	added := s.Add([]Item{mk("a", 777)}) // same URL, new key: must update
	if len(added) != 1 {
		t.Fatalf("key update not reported: %v", added)
	}
	if it, ok := s.Get("a"); !ok || it.DecodeKey != 777 {
		t.Fatalf("key not updated: %+v", it)
	}
	added = s.Add([]Item{mk("a", 888)}) // changed key again
	if it, _ := s.Get("a"); it.DecodeKey != 888 || len(added) != 1 {
		t.Fatalf("changed key not updated: %+v added=%v", it, added)
	}
	for i := 0; i < MaxStoreItems+50; i++ {
		s.Add([]Item{mk(string(rune('a'))+itoa(i), 1)})
	}
	if len(s.List()) > MaxStoreItems {
		t.Fatalf("store over cap: %d", len(s.List()))
	}
	if _, ok := s.Get("a"); ok {
		t.Fatal("oldest entries should be evicted")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

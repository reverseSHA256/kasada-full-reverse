package main

import "testing"

func TestDefaultPageURL(t *testing.T) {
	cases := map[string]string{
		"https://sso.secureserver.net/a/b/fp?x-kpsdk-v=j-1.2.1001": "https://sso.secureserver.net/login?app=email&realm=pass",
		"https://k.twitchcdn.net/x/y/fp?x-kpsdk-v=j":               "https://www.twitch.tv/",
		// Unknown site: fall back to the fp origin (same-origin embed).
		"https://kasada.example.com/id/fp?x-kpsdk-v=j": "https://kasada.example.com/",
		"not a url": "",
		"":          "",
	}
	for in, want := range cases {
		if got := defaultPageURL(in); got != want {
			t.Errorf("defaultPageURL(%q) = %q, want %q", in, got, want)
		}
	}
}

package main

import (
	"testing"

	fhttp "github.com/bogdanfinn/fhttp"
)

// Real Chrome 155 on twitch (NetLog 2026-10-26): KP_UIDz is set without
// SameSite (Lax) and KP_UIDz-ssn with SameSite=None; from the cross-site
// k.twitchcdn.net iframe Chrome sends only KP_UIDz-ssn.
func TestLiveCrossSiteCookieFilterKeepsOnlySameSiteNone(t *testing.T) {
	c := &liveBrowserClient{sameSiteNone: map[string]bool{}}
	c.learnSameSite([]*fhttp.Cookie{
		{Name: "KP_UIDz", Value: "a"},
		{Name: "KP_UIDz-ssn", Value: "b", SameSite: fhttp.SameSiteNoneMode, Secure: true},
	})
	keep := c.crossSiteAllowed("KP_UIDz-ssn")
	drop := c.crossSiteAllowed("KP_UIDz")
	if !keep || drop {
		t.Fatalf("keep ssn=%v, keep KP_UIDz=%v; want true,false", keep, drop)
	}
}

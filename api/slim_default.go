//go:build !bundle

package main

// slimOnly: the one-file exe (tag bundle) answers only the /token shape.
const slimOnly = false

// defaultSiteConfig is the site of /ct and /token when CT_CONFIG is unset
// (run from api/). Docker sets CT_CONFIG per container.
const defaultSiteConfig = "../config/sso.json"

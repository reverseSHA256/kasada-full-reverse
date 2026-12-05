package main

// The Mac as real Google Chrome 157.0.8103.51 reports it (2026-11-16/17).
//
// The package-level tables were measured on Chrome 155 and 156. Chrome on this
// Mac auto-updated to 157, and build j-1.2.992 began rejecting the old Mac
// body on sso (remaining.md §11.108). Two measurements of the SAME browser
// drive this file, as CLAUDE.md §8 requires:
//
//   - its own decrypted /tl body on sso (config/devices/mac-chrome/netlog-solve,
//     NetLog, no CDP) — the authority for what Kasada receives;
//   - the capture page (config/devices/mac-chrome/capture, -mode phone-capture) for
//     the full lists a body only samples; livemacdata.go is generated from it
//     (-mode phone-tables -input config/devices/mac-chrome/capture -scenario Mac).
//
// The capture was taken through the nodriver MCP at the user's explicit
// request ("use chrome mcp", 2026-11-17): real installed Chrome, no automation
// flags, navigator.webdriver false, secure context.
func liveApplyMac(liveSession) {
	// Window names: 157 adds CanvasPaintEvent, ElementGeometryUpdateEvent,
	// ElementImage and TrustedHTMLParserOptions (the same four Edge 157 has)
	// and moves some names; the enumerable lists are unchanged (237 keys,
	// same order).
	liveRetable(liveMacIframeOwnOrder, liveMacIframeKeys, liveMacShapeExtra, liveMacStyleKeys,
		func(list []string) []string { return list })
	// Request init members: 157 has no adAuctionHeaders (Chrome's body rows
	// 56 and 158; the phone and Edge already drop it).
	liveRequestInitMembers = liveMobileWithout(liveRequestInitMembers, map[string]bool{"adAuctionHeaders": true})
}

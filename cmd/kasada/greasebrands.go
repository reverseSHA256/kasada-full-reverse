package main

import "strconv"

// greasedBrands is Chromium's brand list for one major version, in the order
// the browser sends it (components/embedder_support/user_agent_utils.cc,
// seed = major). Checked against real 155, 156, 157 (greasebrands_test.go).
func greasedBrands(major int, brand string) [][2]string {
	chars := []string{" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"}
	vers := []string{"8", "99", "24"}
	orders := [6][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	v := strconv.Itoa(major)
	o := orders[major%6]
	out := make([][2]string, 3)
	out[o[0]] = [2]string{"Not" + chars[major%11] + "A" + chars[(major+1)%11] + "Brand", vers[major%3]}
	out[o[1]] = [2]string{"Chromium", v}
	out[o[2]] = [2]string{brand, v}
	return out
}

// secCHUA is the sec-ch-ua header value.
func secCHUA(major int, brand string) string {
	s := ""
	for i, b := range greasedBrands(major, brand) {
		if i > 0 {
			s += ", "
		}
		s += `"` + b[0] + `";v="` + b[1] + `"`
	}
	return s
}

// uaBrandsDom is navigator.userAgentData.brands in the fixture's shape.
func uaBrandsDom(major int, brand string) []any {
	out := []any{}
	for _, b := range greasedBrands(major, brand) {
		out = append(out, domObj{{"brand", b[0]}, {"version", b[1]}})
	}
	return out
}

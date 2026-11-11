// SPDX-License-Identifier: AGPL-3.0-only AND BSD-2-Clause
// Copyright (C) 2026 Shyhyyev Shyhy

package vulns

import (
	"fmt"
	"math"
	"strings"
)

// CVSS v4.0 scoring, ported from FIRST's reference calculator
// (github.com/FIRSTdotorg/cvss-v4-calculator: cvss_score.js, cvss_lookup.js,
// max_composed.js, max_severity.js). Copyright (c) 2023 FIRST.ORG, Inc.,
// Red Hat, and contributors; BSD-2-Clause, full text in LICENSES/BSD-2-Clause.txt.
//
// v4.0 has no formula. Each vector falls into one of 270 "macrovectors"
// (equivalence classes EQ1-EQ6) with an expert-assigned score; the vector's
// score is that, lowered by how far it sits below the most severe vector of
// its class, measured against the next lower class.

// cvss4Values lists the allowed values of each metric; the first group is
// mandatory. X means "not defined".
var cvss4Values = map[string]string{
	"AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
	"VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN",
	"E":  "XAPU",
	"CR": "XHML", "IR": "XHML", "AR": "XHML",
	"MAV": "XNALP", "MAC": "XLH", "MAT": "XNP", "MPR": "XNLH", "MUI": "XNPA",
	"MVC": "XHLN", "MVI": "XHLN", "MVA": "XHLN", "MSC": "XHLN", "MSI": "XSHLN", "MSA": "XSHLN",
	// Supplemental metrics: allowed, but they don't change the score.
	"S": "XNP", "AU": "XNY", "R": "XAUI", "V": "XDC", "RE": "XLMH", "U": "X",
}

var cvss4Mandatory = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}

// CVSS4Score computes the score of a CVSS v4.0 vector such as
// "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" (9.3).
// Threat and environmental metrics are honoured when present, so the result
// is CVSS-B, -BT, -BE or -BTE, whichever the vector describes.
func CVSS4Score(vector string) (float64, error) {
	parts := strings.Split(vector, "/")
	if len(parts) == 0 || parts[0] != "CVSS:4.0" {
		return 0, fmt.Errorf("not a CVSS v4.0 vector: %q", vector)
	}
	sel := map[string]string{}
	for _, p := range parts[1:] {
		k, v, ok := strings.Cut(p, ":")
		allowed, known := cvss4Values[k]
		if !ok || !known || len(v) != 1 || !strings.Contains(allowed, v) {
			return 0, fmt.Errorf("bad metric %q in %q", p, vector)
		}
		if _, dup := sel[k]; dup {
			return 0, fmt.Errorf("metric %s repeated in %q", k, vector)
		}
		sel[k] = v
	}
	for _, k := range cvss4Mandatory {
		if sel[k] == "" {
			return 0, fmt.Errorf("missing %s in %q", k, vector)
		}
	}
	return cvss4(sel), nil
}

// m is the effective value of a metric: a modified (M*) metric overrides
// the base one; undefined E, CR, IR, AR count as their worst case.
func cvss4m(sel map[string]string, metric string) string {
	v := sel[metric]
	switch metric {
	case "E":
		if v == "" || v == "X" {
			return "A"
		}
	case "CR", "IR", "AR":
		if v == "" || v == "X" {
			return "H"
		}
	}
	if mv := sel["M"+metric]; mv != "" && mv != "X" {
		return mv
	}
	return v
}

func cvss4Macro(sel map[string]string) [6]int {
	m := func(k string) string { return cvss4m(sel, k) }
	var eq [6]int
	switch {
	case m("AV") == "N" && m("PR") == "N" && m("UI") == "N":
		eq[0] = 0
	case (m("AV") == "N" || m("PR") == "N" || m("UI") == "N") && m("AV") != "P":
		eq[0] = 1
	default:
		eq[0] = 2
	}
	if m("AC") != "L" || m("AT") != "N" {
		eq[1] = 1
	}
	switch {
	case m("VC") == "H" && m("VI") == "H":
		eq[2] = 0
	case m("VC") == "H" || m("VI") == "H" || m("VA") == "H":
		eq[2] = 1
	default:
		eq[2] = 2
	}
	switch {
	case m("MSI") == "S" || m("MSA") == "S":
		eq[3] = 0
	case m("SC") == "H" || m("SI") == "H" || m("SA") == "H":
		eq[3] = 1
	default:
		eq[3] = 2
	}
	switch m("E") {
	case "P":
		eq[4] = 1
	case "U":
		eq[4] = 2
	}
	if !(m("CR") == "H" && m("VC") == "H" || m("IR") == "H" && m("VI") == "H" || m("AR") == "H" && m("VA") == "H") {
		eq[5] = 1
	}
	return eq
}

func macroKey(eq [6]int) string {
	return fmt.Sprintf("%d%d%d%d%d%d", eq[0], eq[1], eq[2], eq[3], eq[4], eq[5])
}

// Severity levels used for distances; lower is more severe.
var cvss4Levels = map[string]map[string]float64{
	"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
	"PR": {"N": 0.0, "L": 0.1, "H": 0.2},
	"UI": {"N": 0.0, "P": 0.1, "A": 0.2},
	"AC": {"L": 0.0, "H": 0.1},
	"AT": {"N": 0.0, "P": 0.1},
	"VC": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VI": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VA": {"H": 0.0, "L": 0.1, "N": 0.2},
	"SC": {"H": 0.1, "L": 0.2, "N": 0.3},
	"SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"CR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"IR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

// The most severe vectors of each class (max_composed.js).
var cvss4MaxEQ1 = map[int][]string{0: {"AV:N/PR:N/UI:N/"}, 1: {"AV:A/PR:N/UI:N/", "AV:N/PR:L/UI:N/", "AV:N/PR:N/UI:P/"}, 2: {"AV:P/PR:N/UI:N/", "AV:A/PR:L/UI:P/"}}
var cvss4MaxEQ2 = map[int][]string{0: {"AC:L/AT:N/"}, 1: {"AC:H/AT:N/", "AC:L/AT:P/"}}
var cvss4MaxEQ3EQ6 = map[int]map[int][]string{
	0: {0: {"VC:H/VI:H/VA:H/CR:H/IR:H/AR:H/"}, 1: {"VC:H/VI:H/VA:L/CR:M/IR:M/AR:H/", "VC:H/VI:H/VA:H/CR:M/IR:M/AR:M/"}},
	1: {0: {"VC:L/VI:H/VA:H/CR:H/IR:H/AR:H/", "VC:H/VI:L/VA:H/CR:H/IR:H/AR:H/"}, 1: {"VC:L/VI:H/VA:L/CR:H/IR:M/AR:H/", "VC:L/VI:H/VA:H/CR:H/IR:M/AR:M/", "VC:H/VI:L/VA:H/CR:M/IR:H/AR:M/", "VC:H/VI:L/VA:L/CR:M/IR:H/AR:H/", "VC:L/VI:L/VA:H/CR:H/IR:H/AR:M/"}},
	2: {1: {"VC:L/VI:L/VA:L/CR:H/IR:H/AR:H/"}},
}
var cvss4MaxEQ4 = map[int][]string{0: {"SC:H/SI:S/SA:S/"}, 1: {"SC:H/SI:H/SA:H/"}, 2: {"SC:L/SI:L/SA:L/"}}
var cvss4MaxEQ5 = map[int][]string{0: {"E:A/"}, 1: {"E:P/"}, 2: {"E:U/"}}

// Depth of each class, in severity steps (max_severity.js).
var cvss4MaxSeverity = struct {
	eq1, eq2, eq4 map[int]float64
	eq3eq6        map[int]map[int]float64
}{
	eq1:    map[int]float64{0: 1, 1: 4, 2: 5},
	eq2:    map[int]float64{0: 1, 1: 2},
	eq3eq6: map[int]map[int]float64{0: {0: 7, 1: 6}, 1: {0: 8, 1: 8}, 2: {1: 10}},
	eq4:    map[int]float64{0: 6, 1: 5, 2: 4},
}

func parseMetrics(s string) map[string]string {
	out := map[string]string{}
	for _, p := range strings.Split(strings.TrimSuffix(s, "/"), "/") {
		k, v, _ := strings.Cut(p, ":")
		out[k] = v
	}
	return out
}

// cvss4 mirrors cvss_score() step by step, including its operation order,
// so floating-point results match the reference.
func cvss4(sel map[string]string) float64 {
	m := func(k string) string { return cvss4m(sel, k) }
	if m("VC") == "N" && m("VI") == "N" && m("VA") == "N" && m("SC") == "N" && m("SI") == "N" && m("SA") == "N" {
		return 0
	}
	eq := cvss4Macro(sel)
	value := cvss4Lookup[macroKey(eq)]

	lower := func(i, by int) (float64, bool) {
		e := eq
		e[i] += by
		v, ok := cvss4Lookup[macroKey(e)]
		return v, ok
	}
	scoreEQ1, okEQ1 := lower(0, 1)
	scoreEQ2, okEQ2 := lower(1, 1)
	var scoreEQ3EQ6 float64
	var okEQ3EQ6 bool
	switch e3, e6 := eq[2], eq[5]; {
	case e3 == 1 && e6 == 1, e3 == 0 && e6 == 1:
		scoreEQ3EQ6, okEQ3EQ6 = lower(2, 1)
	case e3 == 1 && e6 == 0:
		scoreEQ3EQ6, okEQ3EQ6 = lower(5, 1)
	case e3 == 0 && e6 == 0:
		left, okL := lower(5, 1)
		right, okR := lower(2, 1)
		if okL && okR && left > right { // JS: undefined > x is false, so a missing right wins
			scoreEQ3EQ6, okEQ3EQ6 = left, true
		} else {
			scoreEQ3EQ6, okEQ3EQ6 = right, okR
		}
	default: // 21 → 32 doesn't exist
		e := eq
		e[2]++
		e[5]++
		scoreEQ3EQ6, okEQ3EQ6 = cvss4Lookup[macroKey(e)]
	}
	scoreEQ4, okEQ4 := lower(3, 1)
	_, okEQ5 := lower(4, 1)

	// The most severe vector of the class that this one is at or below.
	var dist map[string]float64
	for _, a := range cvss4MaxEQ1[eq[0]] {
		for _, b := range cvss4MaxEQ2[eq[1]] {
			for _, c := range cvss4MaxEQ3EQ6[eq[2]][eq[5]] {
				for _, d := range cvss4MaxEQ4[eq[3]] {
					for _, e := range cvss4MaxEQ5[eq[4]] {
						top := parseMetrics(a + b + c + d + e)
						dist = map[string]float64{}
						negative := false
						for metric, levels := range cvss4Levels {
							dist[metric] = levels[m(metric)] - levels[top[metric]]
							if dist[metric] < 0 {
								negative = true
							}
						}
						if !negative {
							goto found
						}
					}
				}
			}
		}
	}
found: // as in the reference, the last candidate's distances stand if none fits
	distEQ1 := dist["AV"] + dist["PR"] + dist["UI"]
	distEQ2 := dist["AC"] + dist["AT"]
	distEQ3EQ6 := dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"]
	distEQ4 := dist["SC"] + dist["SI"] + dist["SA"]

	const step = 0.1
	maxEQ1 := cvss4MaxSeverity.eq1[eq[0]] * step
	maxEQ2 := cvss4MaxSeverity.eq2[eq[1]] * step
	maxEQ3EQ6 := cvss4MaxSeverity.eq3eq6[eq[2]][eq[5]] * step
	maxEQ4 := cvss4MaxSeverity.eq4[eq[3]] * step

	n := 0
	var sum [5]float64
	if okEQ1 {
		n++
		sum[0] = (value - scoreEQ1) * (distEQ1 / maxEQ1)
	}
	if okEQ2 {
		n++
		sum[1] = (value - scoreEQ2) * (distEQ2 / maxEQ2)
	}
	if okEQ3EQ6 {
		n++
		sum[2] = (value - scoreEQ3EQ6) * (distEQ3EQ6 / maxEQ3EQ6)
	}
	if okEQ4 {
		n++
		sum[3] = (value - scoreEQ4) * (distEQ4 / maxEQ4)
	}
	if okEQ5 {
		n++ // EQ5's proportion is always 0
	}
	if n > 0 {
		value -= (sum[0] + sum[1] + sum[2] + sum[3] + sum[4]) / float64(n)
	}
	value = math.Max(0, math.Min(10, value))
	return math.Floor(value*10+0.5) / 10 // JS Math.round
}

// cvss4Lookup is cvss_lookup.js: the score of every macrovector.
var cvss4Lookup = map[string]float64{
	"000000": 10, "000001": 9.9, "000010": 9.8, "000011": 9.5, "000020": 9.5, "000021": 9.2,
	"000100": 10, "000101": 9.6, "000110": 9.3, "000111": 8.7, "000120": 9.1, "000121": 8.1,
	"000200": 9.3, "000201": 9, "000210": 8.9, "000211": 8, "000220": 8.1, "000221": 6.8,
	"001000": 9.8, "001001": 9.5, "001010": 9.5, "001011": 9.2, "001020": 9, "001021": 8.4,
	"001100": 9.3, "001101": 9.2, "001110": 8.9, "001111": 8.1, "001120": 8.1, "001121": 6.5,
	"001200": 8.8, "001201": 8, "001210": 7.8, "001211": 7, "001220": 6.9, "001221": 4.8,
	"002001": 9.2, "002011": 8.2, "002021": 7.2, "002101": 7.9, "002111": 6.9, "002121": 5,
	"002201": 6.9, "002211": 5.5, "002221": 2.7, "010000": 9.9, "010001": 9.7, "010010": 9.5,
	"010011": 9.2, "010020": 9.2, "010021": 8.5, "010100": 9.5, "010101": 9.1, "010110": 9,
	"010111": 8.3, "010120": 8.4, "010121": 7.1, "010200": 9.2, "010201": 8.1, "010210": 8.2,
	"010211": 7.1, "010220": 7.2, "010221": 5.3, "011000": 9.5, "011001": 9.3, "011010": 9.2,
	"011011": 8.5, "011020": 8.5, "011021": 7.3, "011100": 9.2, "011101": 8.2, "011110": 8,
	"011111": 7.2, "011120": 7, "011121": 5.9, "011200": 8.4, "011201": 7, "011210": 7.1,
	"011211": 5.2, "011220": 5, "011221": 3, "012001": 8.6, "012011": 7.5, "012021": 5.2,
	"012101": 7.1, "012111": 5.2, "012121": 2.9, "012201": 6.3, "012211": 2.9, "012221": 1.7,
	"100000": 9.8, "100001": 9.5, "100010": 9.4, "100011": 8.7, "100020": 9.1, "100021": 8.1,
	"100100": 9.4, "100101": 8.9, "100110": 8.6, "100111": 7.4, "100120": 7.7, "100121": 6.4,
	"100200": 8.7, "100201": 7.5, "100210": 7.4, "100211": 6.3, "100220": 6.3, "100221": 4.9,
	"101000": 9.4, "101001": 8.9, "101010": 8.8, "101011": 7.7, "101020": 7.6, "101021": 6.7,
	"101100": 8.6, "101101": 7.6, "101110": 7.4, "101111": 5.8, "101120": 5.9, "101121": 5,
	"101200": 7.2, "101201": 5.7, "101210": 5.7, "101211": 5.2, "101220": 5.2, "101221": 2.5,
	"102001": 8.3, "102011": 7, "102021": 5.4, "102101": 6.5, "102111": 5.8, "102121": 2.6,
	"102201": 5.3, "102211": 2.1, "102221": 1.3, "110000": 9.5, "110001": 9, "110010": 8.8,
	"110011": 7.6, "110020": 7.6, "110021": 7, "110100": 9, "110101": 7.7, "110110": 7.5,
	"110111": 6.2, "110120": 6.1, "110121": 5.3, "110200": 7.7, "110201": 6.6, "110210": 6.8,
	"110211": 5.9, "110220": 5.2, "110221": 3, "111000": 8.9, "111001": 7.8, "111010": 7.6,
	"111011": 6.7, "111020": 6.2, "111021": 5.8, "111100": 7.4, "111101": 5.9, "111110": 5.7,
	"111111": 5.7, "111120": 4.7, "111121": 2.3, "111200": 6.1, "111201": 5.2, "111210": 5.7,
	"111211": 2.9, "111220": 2.4, "111221": 1.6, "112001": 7.1, "112011": 5.9, "112021": 3,
	"112101": 5.8, "112111": 2.6, "112121": 1.5, "112201": 2.3, "112211": 1.3, "112221": 0.6,
	"200000": 9.3, "200001": 8.7, "200010": 8.6, "200011": 7.2, "200020": 7.5, "200021": 5.8,
	"200100": 8.6, "200101": 7.4, "200110": 7.4, "200111": 6.1, "200120": 5.6, "200121": 3.4,
	"200200": 7, "200201": 5.4, "200210": 5.2, "200211": 4, "200220": 4, "200221": 2.2,
	"201000": 8.5, "201001": 7.5, "201010": 7.4, "201011": 5.5, "201020": 6.2, "201021": 5.1,
	"201100": 7.2, "201101": 5.7, "201110": 5.5, "201111": 4.1, "201120": 4.6, "201121": 1.9,
	"201200": 5.3, "201201": 3.6, "201210": 3.4, "201211": 1.9, "201220": 1.9, "201221": 0.8,
	"202001": 6.4, "202011": 5.1, "202021": 2, "202101": 4.7, "202111": 2.1, "202121": 1.1,
	"202201": 2.4, "202211": 0.9, "202221": 0.4, "210000": 8.8, "210001": 7.5, "210010": 7.3,
	"210011": 5.3, "210020": 6, "210021": 5, "210100": 7.3, "210101": 5.5, "210110": 5.9,
	"210111": 4, "210120": 4.1, "210121": 2, "210200": 5.4, "210201": 4.3, "210210": 4.5,
	"210211": 2.2, "210220": 2, "210221": 1.1, "211000": 7.5, "211001": 5.5, "211010": 5.8,
	"211011": 4.5, "211020": 4, "211021": 2.1, "211100": 6.1, "211101": 5.1, "211110": 4.8,
	"211111": 1.8, "211120": 2, "211121": 0.9, "211200": 4.6, "211201": 1.8, "211210": 1.7,
	"211211": 0.7, "211220": 0.8, "211221": 0.2, "212001": 5.3, "212011": 2.4, "212021": 1.4,
	"212101": 2.4, "212111": 1.2, "212121": 0.5, "212201": 1, "212211": 0.3, "212221": 0.1,
}

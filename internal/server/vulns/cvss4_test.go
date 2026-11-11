// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package vulns

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestCVSS4AgainstReference compares with scores from FIRST's JS calculator:
// a sample in testdata, or a full run with CVSS4_REFERENCE=path ("vector
// score" lines). All 104,976 base vectors plus 100,000 random vectors with
// threat and environmental metrics matched when this was written.
func TestCVSS4AgainstReference(t *testing.T) {
	path := os.Getenv("CVSS4_REFERENCE")
	if path == "" {
		path = "testdata/cvss4_reference.txt"
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n, bad := 0, 0
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "#") {
			continue
		}
		v, s, _ := strings.Cut(sc.Text(), " ")
		want, _ := strconv.ParseFloat(s, 64)
		got, err := CVSS4Score(v)
		n++
		if err != nil || got != want {
			bad++
			if bad <= 20 {
				t.Errorf("%s: got %v (%v), want %v", v, got, err, want)
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d vectors in %s", n, path)
	}
	t.Logf("%d vectors, %d mismatches", n, bad)
}

func TestCVSS4Examples(t *testing.T) {
	for v, want := range map[string]float64{
		// Base (CVSS-B)
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N": 9.3,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H": 10,
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N": 0,
		// Supplemental metrics change nothing.
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/S:P/AU:Y/U:X": 9.3,
	} {
		if got := cvss4Must(t, v); got != want {
			t.Errorf("%s = %v, want %v", v, got, want)
		}
	}
	if eu := cvss4Must(t, "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U"); eu >= 9.3 {
		t.Errorf("E:U should lower the score, got %v", eu)
	}
	for _, bad := range []string{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N",           // SA missing
		"CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",      // X not allowed in base
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:Q",  // bad value
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/ZZ:A", // unknown metric
		"CVSS:4.0/AV:N/AV:L/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", // repeated
	} {
		if _, err := CVSS4Score(bad); err == nil {
			t.Errorf("%s: want error", bad)
		}
	}
}

func cvss4Must(t *testing.T, v string) float64 {
	t.Helper()
	s, err := CVSS4Score(v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

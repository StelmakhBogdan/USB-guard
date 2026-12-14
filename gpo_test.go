package main

import (
	"strings"
	"testing"
)

func TestPolRoundTrip(t *testing.T) {
	foreign := []polEntry{
		polDWORD(`Software\Policies\Microsoft\Windows\Explorer`, "NoAutoplay", 1),
		polSZ(polDenyKey, "**delvals.", " "),
		polSZ(polDenyKey, "1", `PCI\VEN_1234`),
		polDWORD(polRestrKey, "DenyDeviceIDs", 1),
	}
	got, err := decodePol(encodePol(foreign))
	if err != nil || len(got) != 4 || got[2].String() != `PCI\VEN_1234` || got[0].String() != "1" {
		t.Fatalf("round trip: %v %+v", err, got)
	}
	m := mergePol(got, true, []string{`USB\VID_0781&PID_5567\SER1`, `USBSTOR\DISK\SER1&0`})
	if !polHasOurs(m) {
		t.Fatal("no deny")
	}
	var deny, allow []string
	explorer := false
	for _, e := range m {
		switch {
		case e.Key == polDenyKey && !strings.HasPrefix(e.Value, "**"):
			deny = append(deny, e.String())
		case e.Key == polAllowKey && !strings.HasPrefix(e.Value, "**"):
			allow = append(allow, e.String())
		case e.Value == "NoAutoplay":
			explorer = true
		}
	}
	if len(deny) != 2 || deny[0] != DenyID || deny[1] != `PCI\VEN_1234` || len(allow) != 2 || !explorer {
		t.Fatalf("merge: deny=%v allow=%v explorer=%v", deny, allow, explorer)
	}
	// повторне злиття не дублює
	m2 := mergePol(m, true, []string{`USB\VID_0781&PID_5567\SER1`, `USBSTOR\DISK\SER1&0`})
	if string(encodePol(m)) != string(encodePol(m2)) {
		t.Fatal("merge not idempotent")
	}
	// вимкнення: стороння заборона лишається, наша зникає
	off := mergePol(m2, false, nil)
	if polHasOurs(off) {
		t.Fatal("ours left after disable")
	}
	keep := false
	for _, e := range off {
		if e.Key == polDenyKey && e.String() == `PCI\VEN_1234` {
			keep = true
		}
		if e.Key == polAllowKey {
			t.Fatal("allow left")
		}
	}
	if !keep {
		t.Fatal("foreign deny lost")
	}
	if _, err := decodePol([]byte("garbage!")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestGptIni(t *testing.T) {
	out := bumpGptIni("[General]\r\ngPCFunctionalityVersion=2\r\ngPCMachineExtensionNames=[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]\r\nVersion=65539\r\n")
	if !strings.Contains(out, "Version=131075") || !strings.Contains(out, "gPCFunctionalityVersion=2") ||
		!strings.Contains(out, "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}][{42B5FAAE") {
		t.Fatal(out)
	}
	if o := bumpGptIni(""); !strings.Contains(o, "Version=65536") || !strings.HasPrefix(o, "[General]") {
		t.Fatal(o)
	}
	if o := bumpGptIni(out); strings.Count(o, "35378EAC") != 1 || !strings.Contains(o, "Version=196611") {
		t.Fatal(o)
	}
}

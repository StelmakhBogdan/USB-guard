//go:build !windows || mock

package main

import (
	"strings"
	"testing"
	"time"
)

func TestPassword(t *testing.T) {
	setSecret("")
	if !verifyPassword("Sziadmin") || verifyPassword("sziadmin") || verifyPassword("") || !passwordIsDefault() {
		t.Fatal("default password")
	}
	if setPassword("12345") != ErrWeakPw {
		t.Fatal("weak accepted")
	}
	if err := setPassword("Секрет-2026"); err != nil {
		t.Fatal(err)
	}
	h := getSecret()
	if strings.Contains(h, "Секрет") || len(strings.Split(h, ":")) != 2 {
		t.Fatal("hash format: " + h)
	}
	if verifyPassword("Sziadmin") || !verifyPassword("Секрет-2026") || passwordIsDefault() {
		t.Fatal("changed password")
	}
	var g loginGuard
	for i := 0; i < maxFailures-1; i++ {
		if g.check("bad") != ErrBadPassword {
			t.Fatal("expected bad password")
		}
	}
	if g.check("bad") != ErrLocked || g.check("Секрет-2026") != ErrLocked {
		t.Fatal("expected lockout")
	}
	g.until = time.Now()
	if g.check("Секрет-2026") != nil {
		t.Fatal("unlock after timeout")
	}
	setSecret("")
}

func TestEvents(t *testing.T) {
	mockEvents = nil
	d := &UsbDevice{InstanceID: `USB\VID_1\X`, Model: "SanDisk", Serial: "X", VidPid: "0781:5567"}
	event("WARN", EvBlocked, "USB storage device blocked: %s", d.DescribeEN())
	if len(mockEvents) != 1 || !strings.Contains(mockEvents[0], "WARN 110 USB storage device blocked: SanDisk (S/N: X") {
		t.Fatal(mockEvents)
	}
}

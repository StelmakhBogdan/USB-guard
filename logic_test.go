package main

import "testing"

func TestLogic(t *testing.T) {
	if len(cp1251) != 128 {
		t.Fatalf("cp1251 len %d", len(cp1251))
	}
	if decodeText([]byte{0xCF, 0xF0, 0xE8, 0xE2, 0xB3, 0xF2}) != "Привіт" {
		t.Fatal("cp1251 decode: " + decodeText([]byte{0xCF, 0xF0, 0xE8, 0xE2, 0xB3, 0xF2}))
	}
	u16 := []byte{0xFF, 0xFE, 'A', 0, ';', 0, 0x1F, 0x04}
	if decodeText(u16) != "A;П" {
		t.Fatal("utf16")
	}
	es := parseImport([]byte("# c\r\nSerial\r\n4C53;San Disk\r\n\"ABC\",x\r\nXYZ\tтаб\r\n"))
	if len(es) != 3 || es[0].Value != "4C53" || es[0].Comment != "San Disk" || es[1].Value != "ABC" || es[2].Comment != "таб" {
		t.Fatalf("%+v", es)
	}
	d := &UsbDevice{InstanceID: `USB\VID_0781&PID_5567&MI_00\7&ABC&0&0000`}
	finishDevice(d, `USB\VID_0781&PID_5567\SER123`, []string{`USBSTOR\DISK&VEN_SAN&PROD_X\SER123&0`}, []string{""}, nil)
	if d.Serial != "SER123" || d.ParentID == "" || d.Model != "SAN X" || d.VidPid != "0781:5567" {
		t.Fatalf("%+v", d)
	}
	g := &UsbDevice{InstanceID: `USB\VID_1234&PID_5678\6&1A2B3C4D&0&3`}
	finishDevice(g, "", nil, nil, []string{"Generic USB Device"})
	if g.Serial != "" || g.Key() != g.InstanceID || g.Model != "Generic" {
		t.Fatalf("%+v", g)
	}
	if !entryMatches(Entry{Value: "ser123"}, d) || !entryMatches(Entry{Value: g.InstanceID}, g) {
		t.Fatal("match")
	}
}

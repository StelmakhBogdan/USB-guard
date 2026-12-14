//go:build !windows || mock

package main

// Імітація Windows для перевірки інтерфейсу та логіки на інших ОС (не входить у Windows-збірку).

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	mockMu      sync.Mutex
	mockEnabled bool
	mockAllow   = map[string]bool{}
	mockDevs    = []*UsbDevice{
		{InstanceID: `USB\VID_0781&PID_5567\4C530001231105117385`, Present: true, Working: true,
			Children: []string{`USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER_BLADE&REV_1.00\4C530001231105117385&0`}},
		{InstanceID: `USB\VID_0951&PID_1666\E0D55EA573DCF450E9A8013A`, Present: true, Working: true,
			Children: []string{`USBSTOR\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_PMAP\E0D55EA573DCF450E9A8013A&0`}},
		{InstanceID: `USB\VID_04E8&PID_4001\S6PNNS0T123456A`, Present: true, Working: true,
			Children: []string{`SCSI\DISK&VEN_SAMSUNG&PROD_PSSD_T7\7&2B3C&0&000000`}},
		{InstanceID: `USB\VID_1234&PID_5678\6&1A2B3C4D&0&3`, Present: true, Working: true,
			Children: []string{`USBSTOR\DISK&VEN_GENERIC&PROD_FLASH_DISK&REV_8.07\7&3AE1&0&0`}},
	}
	mockDisks = map[string]diskInfo{
		`USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER_BLADE&REV_1.00\4C530001231105117385&0`:          {Model: "SanDisk Cruzer Blade USB Device", Size: float64(15634997248), Letters: "E:"},
		`USBSTOR\DISK&VEN_KINGSTON&PROD_DATATRAVELER_3.0&REV_PMAP\E0D55EA573DCF450E9A8013A&0`: {Model: "Kingston DataTraveler 3.0 USB Device", Size: float64(31004295168), Letters: "F:"},
		`SCSI\DISK&VEN_SAMSUNG&PROD_PSSD_T7\7&2B3C&0&000000`:                                  {Model: "Samsung PSSD T7 SCSI Disk Device", Size: float64(1000204886016), Letters: "G: H:"},
		`USBSTOR\DISK&VEN_GENERIC&PROD_FLASH_DISK&REV_8.07\7&3AE1&0&0`:                        {Model: "Generic Flash Disk USB Device", Size: float64(8053063680), Letters: "I:"},
	}
)

func enumerateUsbStorage(presentOnly, light bool) []*UsbDevice {
	mockMu.Lock()
	defer mockMu.Unlock()
	var out []*UsbDevice
	for _, m := range mockDevs {
		d := &UsbDevice{InstanceID: m.InstanceID, Present: m.Present, Working: m.Working, Problem: m.Problem}
		if !light {
			finishDevice(d, "", m.Children, nil, []string{"USB Mass Storage Device"})
		}
		out = append(out, d)
	}
	return out
}

func queryDisks() map[string]diskInfo {
	out := map[string]diskInfo{}
	for k, v := range mockDisks {
		out[strings.ToUpper(k)] = v
	}
	return out
}

func uninstallDevice(id string) bool {
	mockMu.Lock()
	defer mockMu.Unlock()
	for _, m := range mockDevs {
		if m.InstanceID == id {
			if mockEnabled && !mockAllow[strings.ToUpper(id)] {
				m.Working, m.Problem = false, 28
			} else {
				m.Working, m.Problem = true, 0
			}
			return true
		}
	}
	return false
}

func rescanDevices()            {}
func systemDrive() string       { return "C:" }
func getEnabled() bool          { mockMu.Lock(); defer mockMu.Unlock(); return mockEnabled }
func setEnabled(on bool) error  { mockMu.Lock(); mockEnabled = on; mockMu.Unlock(); return nil }
func policyActive() bool        { return getEnabled() }
func lockEnforceGlobal() func() { return func() {} }
func acquireAgentMutex() bool   { return true }
func agentStatus() string {
	if getEnabled() {
		return "running"
	}
	return "none"
}
func installAgent() error         { return nil }
func removeAgent()                {}
func isAdmin() bool               { return true }
func messageBox(t string, w bool) { fmt.Println(t) }
func runElevated(a string) error  { return fmt.Errorf("n/a") }
func openUI(url string)           { fmt.Println("UI:", url) }

func applyPolicy(ids []string) error {
	mockMu.Lock()
	defer mockMu.Unlock()
	mockAllow = map[string]bool{}
	for _, id := range ids {
		mockAllow[strings.ToUpper(id)] = true
	}
	return nil
}

func removePolicy() { applyPolicy(nil) }

func dataDir() string {
	d := filepath.Join(os.TempDir(), "usbguard-mock")
	return d
}

func ensureDataDir() { os.MkdirAll(dataDir(), 0755) }

const devModeAllowed = true

var mockNotify = defaultNotify()

func getNotify() NotifySettings         { mockMu.Lock(); defer mockMu.Unlock(); return mockNotify }
func setNotify(ns NotifySettings) error { mockMu.Lock(); mockNotify = ns; mockMu.Unlock(); return nil }
func runNotify(p string)                {}
func notifyUsers(t, m, d string) error {
	logf("INFO", "[імітація toast] %s | %s | %s", t, m, d)
	return nil
}

var mockLang = "uk"

func getLang() string  { return mockLang }
func setLang(l string) { mockLang = l }
func gpoDir() string   { return filepath.Join(dataDir(), "GroupPolicy") }

var mockCfg = map[string]interface{}{}

func writeEvent(level string, id uint32, msg string) {
	logMu.Lock()
	mockEvents = append(mockEvents, fmt.Sprintf("%s %d %s", level, id, msg))
	logMu.Unlock()
}

var mockEvents []string

func getConfigString(n string) string {
	mockMu.Lock()
	defer mockMu.Unlock()
	s, _ := mockCfg[n].(string)
	return s
}
func setConfigString(n, v string) error { mockMu.Lock(); mockCfg[n] = v; mockMu.Unlock(); return nil }
func getConfigDword(n string) uint32 {
	mockMu.Lock()
	defer mockMu.Unlock()
	v, _ := mockCfg[n].(uint32)
	return v
}
func setConfigDword(n string, v uint32) error {
	mockMu.Lock()
	mockCfg[n] = v
	mockMu.Unlock()
	return nil
}
func gpupdateAsync() {}

var mockSecret string

func getSecret() string        { mockMu.Lock(); defer mockMu.Unlock(); return mockSecret }
func setSecret(v string) error { mockMu.Lock(); mockSecret = v; mockMu.Unlock(); return nil }

func removeAllConfig() []string {
	os.RemoveAll(dataDir())
	mockMu.Lock()
	mockCfg = map[string]interface{}{}
	mockSecret = ""
	mockNotify = defaultNotify()
	mockLang = "uk"
	mockMu.Unlock()
	return nil
}

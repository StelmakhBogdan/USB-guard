//go:build windows && !mock

package main

// Windows Event Log: журнал «Application», джерело «USBGuard».
// Як файл повідомлень використовується системний EventCreate.exe (ID 1–1000 = «%1»),
// тож Event Viewer показує текст події без попередження «опис не знайдено».

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

var (
	pRegisterEventSource   = modAdvapi.NewProc("RegisterEventSourceW")
	pReportEvent           = modAdvapi.NewProc("ReportEventW")
	pDeregisterEventSource = modAdvapi.NewProc("DeregisterEventSource")
	eventSourceReady       bool
)

const eventSourceName = "USBGuard"

func ensureEventSource() {
	if eventSourceReady {
		return
	}
	hk, err := regCreate(`SYSTEM\CurrentControlSet\Services\EventLog\Application\` + eventSourceName)
	if err != nil {
		return
	}
	defer regClose(hk)
	u := []uint16(syscall.StringToUTF16(`%SystemRoot%\System32\EventCreate.exe`))
	pRegSetValueEx.Call(hk, up(u16("EventMessageFile")), 0, 2 /* REG_EXPAND_SZ */, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)*2))
	regSetDword(hk, "TypesSupported", 7)
	eventSourceReady = true
}

// writeEvent: level "INFO" | "WARN" | "ERROR".
func writeEvent(level string, id uint32, msg string) {
	ensureEventSource()
	h, _, _ := pRegisterEventSource.Call(0, up(u16(eventSourceName)))
	if h == 0 {
		return
	}
	defer pDeregisterEventSource.Call(h)
	typ := uintptr(4) // EVENTLOG_INFORMATION_TYPE
	switch level {
	case "WARN":
		typ = 2
	case "ERROR":
		typ = 1
	}
	if len(msg) > 30000 {
		msg = msg[:30000]
	}
	strs := []*uint16{u16(msg)}
	pReportEvent.Call(h, typ, 0, uintptr(id), 0, 1, 0, uintptr(unsafe.Pointer(&strs[0])), 0)
}

func getConfigString(name string) string {
	hk, err := regOpen(configKey, false)
	if err != nil {
		return ""
	}
	defer regClose(hk)
	s, _ := regGetString(hk, name)
	return s
}

func setConfigString(name, v string) error {
	hk, err := regCreate(configKey)
	if err != nil {
		return err
	}
	defer regClose(hk)
	return regSetString(hk, name, v)
}

func getConfigDword(name string) uint32 {
	hk, err := regOpen(configKey, false)
	if err != nil {
		return 0
	}
	defer regClose(hk)
	v, _ := regGetDword(hk, name)
	return v
}

func setConfigDword(name string, v uint32) error {
	hk, err := regCreate(configKey)
	if err != nil {
		return err
	}
	defer regClose(hk)
	return regSetDword(hk, name, v)
}

// gpupdateAsync — фонове оновлення групової політики (не обов'язкове: політика вже діє).
func gpupdateAsync() {
	go hiddenCmd("gpupdate", "/target:computer", "/wait:0").Run()
}

// Хеш пароля: окремий файл з доступом лише для SYSTEM і Адміністраторів
// (на відміну від HKLM\SOFTWARE, який можуть читати звичайні користувачі).
func secretPath() string { return filepath.Join(dataDir(), "auth.dat") }

func getSecret() string {
	b, err := os.ReadFile(secretPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func setSecret(v string) error {
	ensureDataDir()
	p := secretPath()
	if v == "" {
		return os.Remove(p)
	}
	if err := os.WriteFile(p, []byte(v), 0600); err != nil {
		return err
	}
	return hiddenCmd("icacls", p, "/inheritance:r",
		"/grant:r", "*S-1-5-18:F", "/grant:r", "*S-1-5-32-544:F").Run()
}

// removeAllConfig — видалення файлів і ключів реєстру програми (після unblockAll).
func removeAllConfig() []string {
	var errs []string
	regDeleteKey(configKey)
	regDeleteKey(`SYSTEM\CurrentControlSet\Services\EventLog\Application\` + eventSourceName)
	pRegDeleteKeyEx.Call(hkcu, up(u16(`Software\Classes\AppUserModelId\`+toastAUMID)), keyWow64_64, 0)
	if la := os.Getenv("LOCALAPPDATA"); la != "" {
		os.RemoveAll(filepath.Join(la, "USBGuard"))
	}
	if err := os.RemoveAll(dataDir()); err != nil {
		errs = append(errs, dataDir()+": "+err.Error())
	}
	dir := installDir()
	exe, _ := os.Executable()
	running := strings.HasPrefix(strings.ToLower(exe), strings.ToLower(dir+`\`))
	if running || os.RemoveAll(dir) != nil {
		// файл ще використовується (агент завершується або вікно запущене звідти) — видаляємо із затримкою
		c := hiddenCmd("cmd.exe")
		c.SysProcAttr.CmdLine = `cmd.exe /c ping 127.0.0.1 -n 6 >nul & rmdir /s /q "` + dir + `"`
		if err := c.Start(); err != nil {
			errs = append(errs, dir+": "+err.Error())
		}
	}
	return errs
}

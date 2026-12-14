//go:build windows && !mock

package main

// Сповіщення Windows (toast) у сеансі користувача.
// Агент працює від SYSTEM у сеансі 0, тому запускає «USBGuard.exe --notify» в кожному
// активному сеансі користувача (WTSQueryUserToken + CreateProcessAsUser).

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

//go:embed assets/toast.png
var toastPNG []byte

const (
	hkcu       = 0x80000001
	toastAUMID = "USBGuard.Notify"
)

var (
	modWtsapi      = syscall.NewLazyDLL("wtsapi32.dll")
	modUserenv     = syscall.NewLazyDLL("userenv.dll")
	pWTSEnum       = modWtsapi.NewProc("WTSEnumerateSessionsW")
	pWTSFree       = modWtsapi.NewProc("WTSFreeMemory")
	pWTSQueryToken = modWtsapi.NewProc("WTSQueryUserToken")
	pCreateEnv     = modUserenv.NewProc("CreateEnvironmentBlock")
	pDestroyEnv    = modUserenv.NewProc("DestroyEnvironmentBlock")
	pCreateProcAs  = modAdvapi.NewProc("CreateProcessAsUserW")
)

type wtsSessionInfo struct {
	SessionID      uint32
	WinStationName *uint16
	State          uint32
}

func isSystemProcess() bool {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return false
	}
	s, _ := u.User.Sid.String()
	return s == "S-1-5-18"
}

func notifyUsers(title, text, device string) error {
	b, _ := json.Marshal(notifyPayload{Title: title, Text: text, Device: device})
	payload := base64.RawURLEncoding.EncodeToString(b)
	exe, _ := os.Executable()

	if !isSystemProcess() { // вікно програми працює в сеансі користувача — запускаємо напряму
		return exec.Command(exe, "--notify", payload).Start()
	}

	var info *wtsSessionInfo
	var count uint32
	if r, _, e := pWTSEnum.Call(0, 0, 1, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&count))); r == 0 {
		return e
	}
	defer pWTSFree.Call(uintptr(unsafe.Pointer(info)))
	n := 0
	for _, s := range unsafe.Slice(info, count) {
		if s.State != 0 || s.SessionID == 0 { // лише WTSActive, не сеанс 0
			continue
		}
		var tok syscall.Token
		if r, _, _ := pWTSQueryToken.Call(uintptr(s.SessionID), uintptr(unsafe.Pointer(&tok))); r == 0 {
			continue
		}
		var env uintptr
		pCreateEnv.Call(uintptr(unsafe.Pointer(&env)), uintptr(tok), 0)
		var si syscall.StartupInfo
		si.Cb = uint32(unsafe.Sizeof(si))
		si.Desktop = u16(`winsta0\default`)
		var pi syscall.ProcessInformation
		cmd := u16(fmt.Sprintf(`"%s" --notify %s`, exe, payload))
		r, _, _ := pCreateProcAs.Call(uintptr(tok), 0, uintptr(unsafe.Pointer(cmd)), 0, 0, 0,
			0x400|0x08000000, env, 0, uintptr(unsafe.Pointer(&si)), uintptr(unsafe.Pointer(&pi)))
		if env != 0 {
			pDestroyEnv.Call(env)
		}
		tok.Close()
		if r != 0 {
			syscall.CloseHandle(pi.Process)
			syscall.CloseHandle(pi.Thread)
			n++
		}
	}
	if n == 0 {
		return errNoSessions
	}
	return nil
}

const psToast = `$ErrorActionPreference='Stop'
$null=[Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime]
$null=[Windows.Data.Xml.Dom.XmlDocument,Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime]
$x=New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml($env:UG_TOAST_XML)
$t=New-Object Windows.UI.Notifications.ToastNotification $x
try{[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:UG_TOAST_APP).Show($t)}
catch{[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe').Show($t)}`

func xmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;").Replace(s)
}

// runNotify виконується від імені користувача: реєструє назву/іконку і показує toast.
func runNotify(payload string) {
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return
	}
	var p notifyPayload
	if json.Unmarshal(b, &p) != nil {
		return
	}
	dir := filepath.Join(os.Getenv("LOCALAPPDATA"), "USBGuard")
	os.MkdirAll(dir, 0755)
	icon := filepath.Join(dir, "toast.png")
	if st, err := os.Stat(icon); err != nil || st.Size() != int64(len(toastPNG)) {
		os.WriteFile(icon, toastPNG, 0644)
	}
	// Реєстрація відправника сповіщень (назва «USB Guard» та іконка) — HKCU, без ярликів.
	var hk uintptr
	if r, _, _ := pRegCreateKeyEx.Call(hkcu, up(u16(`Software\Classes\AppUserModelId\`+toastAUMID)), 0, 0, 0,
		keyAllAccess, 0, uintptr(unsafe.Pointer(&hk)), 0); r == 0 {
		regSetString(hk, "DisplayName", "USBGuard")
		regSetString(hk, "IconUri", icon)
		regSetString(hk, "IconBackgroundColor", "FF0E2040")
		regClose(hk)
	}
	iconURI := "file:///" + strings.ReplaceAll(strings.ReplaceAll(icon, `\`, "/"), " ", "%20")
	x := `<toast duration="long"><visual><binding template="ToastGeneric">` +
		`<image placement="appLogoOverride" src="` + xmlEsc(iconURI) + `"/>` +
		`<text>` + xmlEsc(p.Title) + `</text><text>` + xmlEsc(p.Text) + `</text>`
	if p.Device != "" {
		x += `<text placement="attribution">` + xmlEsc(p.Device) + `</text>`
	}
	x += `</binding></visual><audio src="ms-winsoundevent:Notification.Default"/></toast>`

	u := utf16.Encode([]rune(psToast))
	raw := make([]byte, len(u)*2)
	for i, c := range u {
		raw[2*i], raw[2*i+1] = byte(c), byte(c>>8)
	}
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	cmd := hiddenCmd(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(raw))
	cmd.Env = append(os.Environ(), "UG_TOAST_XML="+x, "UG_TOAST_APP="+toastAUMID)
	cmd.Run()
}

func regGetString(hk uintptr, name string) (string, bool) {
	var typ, size uint32
	if r, _, _ := pRegQueryValEx.Call(hk, up(u16(name)), 0, uintptr(unsafe.Pointer(&typ)), 0, uintptr(unsafe.Pointer(&size))); r != 0 || typ != regSZ || size == 0 {
		return "", false
	}
	buf := make([]byte, size)
	if r, _, _ := pRegQueryValEx.Call(hk, up(u16(name)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size))); r != 0 {
		return "", false
	}
	return first(bytesToStrings(buf[:size])), true
}

func getLang() string {
	if hk, err := regOpen(configKey, false); err == nil {
		defer regClose(hk)
		if s, ok := regGetString(hk, "Lang"); ok && (s == "uk" || s == "en") {
			return s
		}
	}
	return "uk"
}

func setLang(l string) {
	if hk, err := regCreate(configKey); err == nil {
		regSetString(hk, "Lang", l)
		regClose(hk)
	}
}

func getNotify() NotifySettings {
	ns := defaultNotify()
	hk, err := regOpen(configKey, false)
	if err != nil {
		return ns
	}
	defer regClose(hk)
	if v, ok := regGetDword(hk, "NotifyEnabled"); ok {
		ns.Enabled = v == 1
	}
	if s, ok := regGetString(hk, "NotifyTitle"); ok {
		ns.Title = s
	}
	if s, ok := regGetString(hk, "NotifyText"); ok {
		ns.Text = s
	}
	return ns
}

func setNotify(ns NotifySettings) error {
	hk, err := regCreate(configKey)
	if err != nil {
		return err
	}
	defer regClose(hk)
	v := uint32(0)
	if ns.Enabled {
		v = 1
	}
	if err := regSetDword(hk, "NotifyEnabled", v); err != nil {
		return err
	}
	if err := regSetString(hk, "NotifyTitle", ns.Title); err != nil {
		return err
	}
	return regSetString(hk, "NotifyText", ns.Text)
}

//go:build windows && !mock

package main

// Виклики WinAPI напряму (лише стандартна бібліотека Go, без сторонніх модулів).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

var (
	modSetupapi = syscall.NewLazyDLL("setupapi.dll")
	modCfgmgr   = syscall.NewLazyDLL("cfgmgr32.dll")
	modNewdev   = syscall.NewLazyDLL("newdev.dll")
	modAdvapi   = syscall.NewLazyDLL("advapi32.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")

	pGetClassDevs   = modSetupapi.NewProc("SetupDiGetClassDevsW")
	pEnumDevInfo    = modSetupapi.NewProc("SetupDiEnumDeviceInfo")
	pDestroyList    = modSetupapi.NewProc("SetupDiDestroyDeviceInfoList")
	pGetInstanceID  = modSetupapi.NewProc("SetupDiGetDeviceInstanceIdW")
	pGetRegProp     = modSetupapi.NewProc("SetupDiGetDeviceRegistryPropertyW")
	pGetDevProp     = modSetupapi.NewProc("SetupDiGetDevicePropertyW")
	pCreateList     = modSetupapi.NewProc("SetupDiCreateDeviceInfoList")
	pOpenDevInfo    = modSetupapi.NewProc("SetupDiOpenDeviceInfoW")
	pDiUninstall    = modNewdev.NewProc("DiUninstallDevice")
	pCMStatus       = modCfgmgr.NewProc("CM_Get_DevNode_Status")
	pCMLocate       = modCfgmgr.NewProc("CM_Locate_DevNodeW")
	pCMReenumerate  = modCfgmgr.NewProc("CM_Reenumerate_DevNode")
	pRegCreateKeyEx = modAdvapi.NewProc("RegCreateKeyExW")
	pRegOpenKeyEx   = modAdvapi.NewProc("RegOpenKeyExW")
	pRegCloseKey    = modAdvapi.NewProc("RegCloseKey")
	pRegSetValueEx  = modAdvapi.NewProc("RegSetValueExW")
	pRegQueryValEx  = modAdvapi.NewProc("RegQueryValueExW")
	pRegEnumValue   = modAdvapi.NewProc("RegEnumValueW")
	pRegDeleteValue = modAdvapi.NewProc("RegDeleteValueW")
	pRegDeleteKeyEx = modAdvapi.NewProc("RegDeleteKeyExW")
	pIsUserAnAdmin  = modShell32.NewProc("IsUserAnAdmin")
	pShellExecute   = modShell32.NewProc("ShellExecuteW")
	pCreateMutex    = modKernel32.NewProc("CreateMutexW")
	pOpenMutex      = modKernel32.NewProc("OpenMutexW")
	pReleaseMutex   = modKernel32.NewProc("ReleaseMutex")
	pWaitForSingle  = modKernel32.NewProc("WaitForSingleObject")
	pCloseHandle    = modKernel32.NewProc("CloseHandle")
	pMessageBox     = modUser32.NewProc("MessageBoxW")
)

const (
	digcfPresent    = 0x02
	digcfAllClasses = 0x04
	spdrpCompatIDs  = 0x02
	dnHasProblem    = 0x00000400
	invalidHandle   = ^uintptr(0)

	hklm          = 0x80000002
	keyRead       = 0x20019
	keyAllAccess  = 0xF003F
	keyWow64_64   = 0x0100
	regSZ         = 1
	regDWORD      = 4
	regMultiSZ    = 7
	errNoMoreItem = 259

	configKey = `SOFTWARE\UsbGuard`
	restrKey  = `SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`
)

type spDevinfoData struct {
	CbSize    uint32
	ClassGuid [16]byte
	DevInst   uint32
	Reserved  uintptr
}

type devpropkey struct {
	Fmtid [16]byte
	Pid   uint32
}

func mkKey(g string, pid uint32) devpropkey {
	var k devpropkey
	var d1 uint32
	var d2, d3 uint16
	var rest [8]byte
	fmt.Sscanf(g[0:8], "%08x", &d1)
	fmt.Sscanf(g[9:13], "%04x", &d2)
	fmt.Sscanf(g[14:18], "%04x", &d3)
	hex := g[19:23] + g[24:]
	for i := 0; i < 8; i++ {
		fmt.Sscanf(hex[i*2:i*2+2], "%02x", &rest[i])
	}
	k.Fmtid[0], k.Fmtid[1], k.Fmtid[2], k.Fmtid[3] = byte(d1), byte(d1>>8), byte(d1>>16), byte(d1>>24)
	k.Fmtid[4], k.Fmtid[5] = byte(d2), byte(d2>>8)
	k.Fmtid[6], k.Fmtid[7] = byte(d3), byte(d3>>8)
	copy(k.Fmtid[8:], rest[:])
	k.Pid = pid
	return k
}

var (
	keyFriendlyName  = mkKey("a45c254e-df1c-4efd-8020-67d146a850e0", 14)
	keyDeviceDesc    = mkKey("a45c254e-df1c-4efd-8020-67d146a850e0", 2)
	keyParent        = mkKey("4340a6c5-93fa-4706-972c-7b648008a5a7", 8)
	keyChildren      = mkKey("4340a6c5-93fa-4706-972c-7b648008a5a7", 9)
	keyLastKnownPar  = mkKey("83da6326-97a6-4088-9453-a1923f573b29", 10)
	keyBusReportDesc = mkKey("540b947e-8b40-45bc-a8a2-6a0b894cbda2", 4)
)

func u16(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }
func up(p *uint16) uintptr { return uintptr(unsafe.Pointer(p)) }

func bytesToStrings(b []byte) []string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	var out []string
	start := 0
	for i := 0; i <= len(u); i++ {
		if i == len(u) || u[i] == 0 {
			if i > start {
				out = append(out, string(utf16.Decode(u[start:i])))
			}
			start = i + 1
		}
	}
	return out
}

func newDI() spDevinfoData {
	var di spDevinfoData
	di.CbSize = uint32(unsafe.Sizeof(di))
	return di
}

func instanceID(h uintptr, di *spDevinfoData) string {
	buf := make([]uint16, 1024)
	r, _, _ := pGetInstanceID.Call(h, uintptr(unsafe.Pointer(di)), uintptr(unsafe.Pointer(&buf[0])), 1024, 0)
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

func regPropStrings(h uintptr, di *spDevinfoData, prop uint32) []string {
	var req, typ uint32
	pGetRegProp.Call(h, uintptr(unsafe.Pointer(di)), uintptr(prop), uintptr(unsafe.Pointer(&typ)), 0, 0, uintptr(unsafe.Pointer(&req)))
	if req == 0 {
		return nil
	}
	buf := make([]byte, req)
	r, _, _ := pGetRegProp.Call(h, uintptr(unsafe.Pointer(di)), uintptr(prop), uintptr(unsafe.Pointer(&typ)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(req), uintptr(unsafe.Pointer(&req)))
	if r == 0 {
		return nil
	}
	return bytesToStrings(buf)
}

func devProp(h uintptr, di *spDevinfoData, key devpropkey) []string {
	var req, typ uint32
	pGetDevProp.Call(h, uintptr(unsafe.Pointer(di)), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&typ)),
		0, 0, uintptr(unsafe.Pointer(&req)), 0)
	if req == 0 {
		return nil
	}
	buf := make([]byte, req)
	r, _, _ := pGetDevProp.Call(h, uintptr(unsafe.Pointer(di)), uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&typ)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(req), uintptr(unsafe.Pointer(&req)), 0)
	if r == 0 || (typ != 0x12 && typ != 0x2012) { // DEVPROP_TYPE_STRING / STRING_LIST
		return nil
	}
	return bytesToStrings(buf)
}

func first(s []string) string {
	if len(s) > 0 {
		return s[0]
	}
	return ""
}

func withDevice(id string, fn func(h uintptr, di *spDevinfoData) bool) bool {
	h, _, _ := pCreateList.Call(0, 0)
	if h == 0 || h == invalidHandle {
		return false
	}
	defer pDestroyList.Call(h)
	di := newDI()
	r, _, _ := pOpenDevInfo.Call(h, up(u16(id)), 0, 0, uintptr(unsafe.Pointer(&di)))
	if r == 0 {
		return false
	}
	return fn(h, &di)
}

func propByInstance(id string, key devpropkey) string {
	out := ""
	withDevice(id, func(h uintptr, di *spDevinfoData) bool { out = first(devProp(h, di, key)); return true })
	return out
}

func uninstallDevice(id string) bool {
	return withDevice(id, func(h uintptr, di *spDevinfoData) bool {
		var reboot int32
		r, _, _ := pDiUninstall.Call(0, h, uintptr(unsafe.Pointer(di)), 0, uintptr(unsafe.Pointer(&reboot)))
		return r != 0
	})
}

func rescanDevices() {
	var root uint32
	if r, _, _ := pCMLocate.Call(uintptr(unsafe.Pointer(&root)), 0, 0); r == 0 {
		pCMReenumerate.Call(uintptr(root), 0)
	}
}

// enumerateUsbStorage — усі USB-вузли з сумісним ID USB\Class_08.
// presentOnly=false — також раніше підключені (історія); light=true — без моделі/дітей.
func enumerateUsbStorage(presentOnly, light bool) []*UsbDevice {
	flags := uintptr(digcfAllClasses)
	if presentOnly {
		flags |= digcfPresent
	}
	h, _, _ := pGetClassDevs.Call(0, up(u16("USB")), 0, flags)
	if h == 0 || h == invalidHandle {
		return nil
	}
	defer pDestroyList.Call(h)
	var out []*UsbDevice
	for i := 0; ; i++ {
		di := newDI()
		if r, _, _ := pEnumDevInfo.Call(h, uintptr(i), uintptr(unsafe.Pointer(&di))); r == 0 {
			break
		}
		match := false
		for _, c := range regPropStrings(h, &di, spdrpCompatIDs) {
			if strings.EqualFold(c, DenyID) {
				match = true
				break
			}
		}
		if !match {
			continue
		}
		d := &UsbDevice{InstanceID: instanceID(h, &di)}
		var st, pr uint32
		cr, _, _ := pCMStatus.Call(uintptr(unsafe.Pointer(&st)), uintptr(unsafe.Pointer(&pr)), uintptr(di.DevInst), 0)
		d.Present = cr == 0
		if d.Present {
			d.Problem = pr
			d.Working = st&dnHasProblem == 0 && pr == 0
		}
		if !light {
			parent := first(devProp(h, &di, keyParent))
			if parent == "" {
				parent = first(devProp(h, &di, keyLastKnownPar))
			}
			children := devProp(h, &di, keyChildren)
			names := make([]string, len(children))
			for j, ch := range children {
				names[j] = propByInstance(ch, keyFriendlyName)
			}
			fb := []string{first(devProp(h, &di, keyBusReportDesc)), first(devProp(h, &di, keyFriendlyName)),
				first(devProp(h, &di, keyDeviceDesc))}
			finishDevice(d, parent, children, names, fb)
		}
		out = append(out, d)
	}
	return out
}

// ---------------------------------------------------------------- WMI через вбудований PowerShell

const psDisks = `[Console]::OutputEncoding=[Text.Encoding]::UTF8
$r=@()
foreach($d in Get-CimInstance Win32_DiskDrive){
 $l=@()
 foreach($p in Get-CimAssociatedInstance -InputObject $d -ResultClassName Win32_DiskPartition){
  foreach($v in Get-CimAssociatedInstance -InputObject $p -ResultClassName Win32_LogicalDisk){$l+=$v.DeviceID}}
 $r+=[pscustomobject]@{Pnp=$d.PNPDeviceID;Model=$d.Model;Size=$d.Size;Letters=($l -join ' ')}
}
ConvertTo-Json -InputObject $r -Compress`

func hiddenCmd(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func queryDisks() map[string]diskInfo {
	out := map[string]diskInfo{}
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	b, err := hiddenCmd(ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psDisks).Output()
	if err != nil {
		return out
	}
	b = []byte(strings.TrimSpace(strings.TrimPrefix(string(b), "\uFEFF")))
	var list []diskInfo
	if len(b) > 0 && b[0] == '{' {
		var one diskInfo
		if json.Unmarshal(b, &one) == nil {
			list = append(list, one)
		}
	} else {
		json.Unmarshal(b, &list)
	}
	for _, d := range list {
		if d.Pnp != "" {
			out[strings.ToUpper(d.Pnp)] = d
		}
	}
	return out
}

func systemDrive() string {
	if s := os.Getenv("SystemDrive"); s != "" {
		return s
	}
	return "C:"
}

// ---------------------------------------------------------------- реєстр

func regCreate(path string) (uintptr, error) {
	var hk uintptr
	r, _, _ := pRegCreateKeyEx.Call(hklm, up(u16(path)), 0, 0, 0, keyAllAccess|keyWow64_64, 0, uintptr(unsafe.Pointer(&hk)), 0)
	if r != 0 {
		return 0, syscall.Errno(r)
	}
	return hk, nil
}

func regOpen(path string, write bool) (uintptr, error) {
	var hk uintptr
	acc := uintptr(keyRead | keyWow64_64)
	if write {
		acc = keyAllAccess | keyWow64_64
	}
	r, _, _ := pRegOpenKeyEx.Call(hklm, up(u16(path)), 0, acc, uintptr(unsafe.Pointer(&hk)))
	if r != 0 {
		return 0, syscall.Errno(r)
	}
	return hk, nil
}

func regClose(hk uintptr) { pRegCloseKey.Call(hk) }

func regSetDword(hk uintptr, name string, v uint32) error {
	r, _, _ := pRegSetValueEx.Call(hk, up(u16(name)), 0, regDWORD, uintptr(unsafe.Pointer(&v)), 4)
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func regSetString(hk uintptr, name, s string) error {
	u := utf16.Encode([]rune(s + "\x00"))
	r, _, _ := pRegSetValueEx.Call(hk, up(u16(name)), 0, regSZ, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)*2))
	if r != 0 {
		return syscall.Errno(r)
	}
	return nil
}

func regGetDword(hk uintptr, name string) (uint32, bool) {
	var v, typ uint32
	size := uint32(4)
	r, _, _ := pRegQueryValEx.Call(hk, up(u16(name)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&v)), uintptr(unsafe.Pointer(&size)))
	return v, r == 0 && typ == regDWORD
}

type regVal struct{ name, data string }

func regValues(hk uintptr) []regVal {
	var out []regVal
	for i := 0; ; i++ {
		name := make([]uint16, 16384)
		data := make([]byte, 65536)
		nl, dl, typ := uint32(len(name)), uint32(len(data)), uint32(0)
		r, _, _ := pRegEnumValue.Call(hk, uintptr(i), uintptr(unsafe.Pointer(&name[0])), uintptr(unsafe.Pointer(&nl)), 0,
			uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&data[0])), uintptr(unsafe.Pointer(&dl)))
		if r != 0 {
			break
		}
		v := regVal{name: syscall.UTF16ToString(name[:nl])}
		if typ == regSZ || typ == regMultiSZ {
			v.data = first(bytesToStrings(data[:dl]))
		}
		out = append(out, v)
	}
	return out
}

func regDeleteValue(hk uintptr, name string) { pRegDeleteValue.Call(hk, up(u16(name))) }
func regDeleteKey(path string)               { pRegDeleteKeyEx.Call(hklm, up(u16(path)), keyWow64_64, 0) }

func getEnabled() bool {
	hk, err := regOpen(configKey, false)
	if err != nil {
		return false
	}
	defer regClose(hk)
	v, ok := regGetDword(hk, "Enabled")
	return ok && v == 1
}

func setEnabled(on bool) error {
	hk, err := regCreate(configKey)
	if err != nil {
		return err
	}
	defer regClose(hk)
	v := uint32(0)
	if on {
		v = 1
	}
	return regSetDword(hk, "Enabled", v)
}

// applyPolicy — політики «Обмеження на встановлення пристроїв» (те саме, що в gpedit.msc).
func applyPolicy(allowIDs []string) error {
	hk, err := regCreate(restrKey)
	if err != nil {
		return err
	}
	for _, n := range []string{"AllowDenyLayered", "DenyDeviceIDs", "DenyDeviceIDsRetroactive", "AllowInstanceIDs"} {
		if err := regSetDword(hk, n, 1); err != nil {
			regClose(hk)
			return err
		}
	}
	regClose(hk)

	dk, err := regCreate(restrKey + `\DenyDeviceIDs`)
	if err != nil {
		return err
	}
	vals := regValues(dk)
	found := false
	used := map[string]bool{}
	for _, v := range vals {
		used[v.name] = true
		if strings.EqualFold(v.data, DenyID) {
			found = true
		}
	}
	if !found {
		n := 1
		for used[fmt.Sprint(n)] {
			n++
		}
		regSetString(dk, fmt.Sprint(n), DenyID)
	}
	regClose(dk)

	same := false
	if ak, err := regOpen(restrKey+`\AllowInstanceIDs`, false); err == nil {
		cur := regValues(ak)
		regClose(ak)
		if len(cur) == len(allowIDs) {
			set := map[string]bool{}
			for _, v := range cur {
				set[strings.ToUpper(v.data)] = true
			}
			same = true
			for _, id := range allowIDs {
				if !set[strings.ToUpper(id)] {
					same = false
				}
			}
		}
	}
	if !same {
		regDeleteKey(restrKey + `\AllowInstanceIDs`)
		ak, err := regCreate(restrKey + `\AllowInstanceIDs`)
		if err != nil {
			return err
		}
		for i, id := range allowIDs {
			regSetString(ak, fmt.Sprint(i+1), id)
		}
		regClose(ak)
	}
	return nil
}

func removePolicy() {
	left := 0
	if dk, err := regOpen(restrKey+`\DenyDeviceIDs`, true); err == nil {
		for _, v := range regValues(dk) {
			if strings.EqualFold(v.data, DenyID) {
				regDeleteValue(dk, v.name)
			}
		}
		left = len(regValues(dk))
		regClose(dk)
	}
	if left == 0 {
		regDeleteKey(restrKey + `\DenyDeviceIDs`)
	}
	regDeleteKey(restrKey + `\AllowInstanceIDs`)
	if hk, err := regOpen(restrKey, true); err == nil {
		regDeleteValue(hk, "AllowInstanceIDs")
		regDeleteValue(hk, "AllowDenyLayered")
		if left == 0 {
			regDeleteValue(hk, "DenyDeviceIDs")
			regDeleteValue(hk, "DenyDeviceIDsRetroactive")
		}
		regClose(hk)
	}
}

func policyActive() bool {
	dk, err := regOpen(restrKey+`\DenyDeviceIDs`, false)
	if err != nil {
		return false
	}
	defer regClose(dk)
	for _, v := range regValues(dk) {
		if strings.EqualFold(v.data, DenyID) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- файли, права, процеси

func dataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "USBGuard")
}

func installDir() string {
	pf := os.Getenv("ProgramW6432")
	if pf == "" {
		pf = os.Getenv("ProgramFiles")
	}
	return filepath.Join(pf, "USBGuard")
}

func ensureDataDir() {
	dir := dataDir()
	if _, err := os.Stat(dir); err == nil {
		return
	}
	os.MkdirAll(dir, 0755)
	// SYSTEM і Адміністратори — повний доступ, Користувачі — лише читання.
	hiddenCmd("icacls", dir, "/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", "/grant:r", "*S-1-5-32-544:(OI)(CI)F",
		"/grant:r", "*S-1-5-32-545:(OI)(CI)RX").Run()
}

func isAdmin() bool {
	r, _, _ := pIsUserAnAdmin.Call()
	return r != 0
}

func messageBox(text string, warn bool) {
	flags := uintptr(0x40) // MB_ICONINFORMATION
	if warn {
		flags = 0x30
	}
	pMessageBox.Call(0, up(u16(text)), up(u16(AppName)), flags|0x10000) // MB_SETFOREGROUND
}

// runElevated запускає копію програми з правами адміністратора (запит UAC).
func runElevated(args string) error {
	exe, _ := os.Executable()
	r, _, _ := pShellExecute.Call(0, up(u16("runas")), up(u16(exe)), up(u16(args)), 0, 0)
	if r <= 32 {
		return fmt.Errorf("код %d", r)
	}
	return nil
}

func openMutex(name string) uintptr {
	h, _, e := pCreateMutex.Call(0, 0, up(u16(name)))
	if h == 0 && e == syscall.ERROR_ACCESS_DENIED {
		h, _, _ = pOpenMutex.Call(0x00100000, 0, up(u16(name))) // SYNCHRONIZE
	}
	return h
}

var enforceMutex uintptr

// lockEnforceGlobal — спільне блокування між агентом (SYSTEM) і вікном програми.
func lockEnforceGlobal() func() {
	if enforceMutex == 0 {
		enforceMutex = openMutex(`Global\UsbGuardEnforce`)
	}
	if enforceMutex == 0 {
		return func() {}
	}
	runtime.LockOSThread()
	r, _, _ := pWaitForSingle.Call(enforceMutex, 60000)
	if r != 0 && r != 0x80 { // не WAIT_OBJECT_0 / WAIT_ABANDONED
		runtime.UnlockOSThread()
		return func() {}
	}
	return func() {
		pReleaseMutex.Call(enforceMutex)
		runtime.UnlockOSThread()
	}
}

var agentMutex uintptr

func acquireAgentMutex() bool {
	h, _, e := pCreateMutex.Call(0, 1, up(u16(`Global\UsbGuardAgent`)))
	if h == 0 || e == syscall.ERROR_ALREADY_EXISTS {
		return false
	}
	agentMutex = h
	return true
}

func agentRunning() bool {
	h, _, e := pOpenMutex.Call(0x00100000, 0, up(u16(`Global\UsbGuardAgent`)))
	if h != 0 {
		pCloseHandle.Call(h)
		return true
	}
	return e == syscall.ERROR_ACCESS_DENIED // існує, але створений SYSTEM
}

func agentStatus() string {
	if agentRunning() {
		return "running"
	}
	if hiddenCmd("schtasks", "/Query", "/TN", TaskName).Run() == nil {
		return "installed"
	}
	return "none"
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	out.Close()
	return os.Rename(tmp, dst)
}

// installAgent копіює exe у Program Files і реєструє задачу планувальника від SYSTEM.
func installAgent() error {
	src, _ := os.Executable()
	dir := installDir()
	target := filepath.Join(dir, ExeName)
	if !strings.EqualFold(filepath.Clean(src), filepath.Clean(target)) {
		os.MkdirAll(dir, 0755)
		hiddenCmd("schtasks", "/End", "/TN", TaskName).Run()
		hiddenCmd("schtasks", "/End", "/TN", LegacyTaskName).Run()
		var err error
		for i := 0; i < 20; i++ {
			if err = copyFile(src, target); err == nil {
				break
			}
			time.Sleep(500 * time.Millisecond)
		}
		if err != nil {
			return fmt.Errorf("не вдалося скопіювати програму в %s: %v", target, err)
		}
	}
	x := `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>USBGuard</Author>
    <Description>USBGuard agent: enforces the USB storage whitelist (Device Installation Restrictions). Starts at boot as SYSTEM and is restarted every 5 minutes if stopped. Can only be changed by an administrator.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled></BootTrigger>
    <TimeTrigger>
      <Repetition><Interval>PT5M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <StartBoundary>2020-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
    <RestartOnFailure><Interval>PT1M</Interval><Count>999</Count></RestartOnFailure>
  </Settings>
  <Actions Context="Author"><Exec><Command>` + xmlEscape(target) + `</Command><Arguments>--agent</Arguments></Exec></Actions>
</Task>`
	u := utf16.Encode([]rune("\uFEFF" + x))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	tmp := filepath.Join(os.TempDir(), fmt.Sprintf("usbguard_task_%d.xml", os.Getpid()))
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if out, err := hiddenCmd("schtasks", "/Create", "/TN", TaskName, "/XML", tmp, "/F").CombinedOutput(); err != nil {
		return errors.New("schtasks: " + strings.TrimSpace(string(out)))
	}
	hiddenCmd("schtasks", "/Delete", "/TN", LegacyTaskName, "/F").Run() // задача з версій 2.x
	if old := filepath.Join(dir, "UsbGuard.exe"); !strings.EqualFold(old, target) {
		os.Remove(old)
	}
	hiddenCmd("schtasks", "/Run", "/TN", TaskName).Run()
	logf("INFO", "Фоновий агент встановлено: %s (задача %s)", target, TaskName)
	return nil
}

func removeAgent() {
	for _, t := range []string{TaskName, LegacyTaskName} {
		hiddenCmd("schtasks", "/End", "/TN", t).Run()
		hiddenCmd("schtasks", "/Delete", "/TN", t, "/F").Run()
	}
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;")
	return r.Replace(s)
}

// openUI відкриває інтерфейс окремим вікном Edge (вбудований у Windows 10/11).
func openUI(url string) {
	var cands []string
	for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "ProgramW6432", "LocalAppData"} {
		if p := os.Getenv(env); p != "" {
			cands = append(cands, filepath.Join(p, `Microsoft\Edge\Application\msedge.exe`),
				filepath.Join(p, `Google\Chrome\Application\chrome.exe`))
		}
	}
	prof := filepath.Join(os.TempDir(), "USBGuardUI")
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			cmd := exec.Command(c, "--app="+url, "--user-data-dir="+prof, "--no-first-run",
				"--no-default-browser-check", "--window-size=1280,860", "--disable-features=Translate")
			if cmd.Start() == nil {
				return
			}
		}
	}
	pShellExecute.Call(0, up(u16("open")), up(u16(url)), 0, 0, 1)
}

const devModeAllowed = false

// gpoDir — папка локальної групової політики (C:\Windows\System32\GroupPolicy).
func gpoDir() string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "GroupPolicy")
}

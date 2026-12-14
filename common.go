package main

// Спільна логіка: моделі, білий список, застосування блокування, журнал.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// AppVersion підставляється під час збірки з package.json (-ldflags "-X main.AppVersion=...").
var AppVersion = "dev"

const (
	AppName        = "USB Guard"
	DenyID         = `USB\Class_08`       // USB Mass Storage (і BOT-флешки, і UAS-SSD)
	TaskName       = `\USBGuard\USBGuard` // Планувальник завдань: папка USBGuard, задача USBGuard
	LegacyTaskName = "UsbGuardAgent"      // назва у версіях 2.x (видаляється при оновленні)
	ExeName        = "USBGuard.exe"
)

// ---------------------------------------------------------------- пристрої

type UsbDevice struct {
	InstanceID string   `json:"instanceId"`
	ParentID   string   `json:"parentId"`
	VidPid     string   `json:"vidpid"`
	Serial     string   `json:"serial"`
	AltSerials []string `json:"-"`
	Model      string   `json:"model"`
	Present    bool     `json:"present"`
	Problem    uint32   `json:"problem"`
	Working    bool     `json:"working"`
	Children   []string `json:"-"`
	Letters    string   `json:"letters"`
	Size       string   `json:"size"`
	SizeBytes  uint64   `json:"sizeBytes"`
}

// Key — що записується в білий список: серійний номер або (якщо його нема) Instance ID.
func (d *UsbDevice) Key() string {
	if d.Serial != "" {
		return d.Serial
	}
	return d.InstanceID
}

func (d *UsbDevice) AllowIDs() []string {
	ids := append([]string{d.InstanceID}, d.Children...)
	if d.ParentID != "" {
		ids = append(ids, d.ParentID)
	}
	return ids
}

// DescribeEN — опис англійською для Windows Event Log.
func (d *UsbDevice) DescribeEN() string {
	m, s := d.Model, d.Serial
	if m == "" {
		m = "Unknown device"
	}
	if s == "" {
		s = "none"
	}
	return fmt.Sprintf("%s (S/N: %s, VID:PID %s, Instance ID: %s)", m, s, d.VidPid, d.InstanceID)
}

// ID подій у Windows Event Log (джерело USBGuard, журнал Application).
const (
	EvAgent         = 100
	EvBlockOn       = 101
	EvBlockOff      = 102
	EvUninstall     = 103
	EvBlocked       = 110
	EvPlugged       = 111
	EvAllowed       = 112
	EvWhitelistAdd  = 120
	EvWhitelistDel  = 121
	EvImport        = 122
	EvNotifyChanged = 130
	EvPassword      = 131
	EvLogin         = 140
	EvTamper        = 200
	EvLoginFailed   = 201
	EvError         = 300
)

func event(level string, id uint32, format string, a ...interface{}) {
	writeEvent(level, id, fmt.Sprintf(format, a...))
}

func (d *UsbDevice) Describe() string {
	m, s, v := d.Model, d.Serial, d.VidPid
	if m == "" {
		m = "?"
	}
	if s == "" {
		s = "немає"
	}
	if v == "" {
		v = d.InstanceID
	}
	return fmt.Sprintf("%s [S/N: %s, %s]", m, s, v)
}

var (
	genRe     = regexp.MustCompile(`(?i)^[0-9A-F]{1,2}&[0-9A-F]+&[0-9A-F]+(&[0-9A-F]+)*$`)
	vidpidRe  = regexp.MustCompile(`(?i)VID_([0-9A-F]{4})&PID_([0-9A-F]{4})`)
	usbstorRe = regexp.MustCompile(`(?i)Ven_([^&\\]*)&Prod_([^&\\]*)`)
	lunRe     = regexp.MustCompile(`&\d+$`)
)

// Windows генерує ID виду 6&1a2b3c4d&0&2, якщо в пристрою немає власного серійника.
func isGenerated(tail string) bool { return tail == "" || genRe.MatchString(tail) }

func modelFromUsbstor(id string) string {
	m := usbstorRe.FindStringSubmatch(id)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(strings.TrimSpace(strings.ReplaceAll(m[1], "_", " ")) + " " +
		strings.TrimSpace(strings.ReplaceAll(m[2], "_", " ")))
}

func cleanModel(s string) string {
	for _, suf := range []string{" USB Device", " SCSI Disk Device", " USB Disk Device"} {
		s = strings.TrimSuffix(s, suf)
	}
	return strings.TrimSpace(s)
}

func hasPrefixFold(s, p string) bool { return len(s) >= len(p) && strings.EqualFold(s[:len(p)], p) }

func lastSeg(id string) string {
	if i := strings.LastIndex(id, `\`); i >= 0 {
		return id[i+1:]
	}
	return id
}

// finishDevice заповнює серійник, VID:PID і модель з «сирих» даних, отриманих від ОС.
func finishDevice(d *UsbDevice, parent string, children, childNames, fallback []string) {
	if m := vidpidRe.FindStringSubmatch(d.InstanceID); m != nil {
		d.VidPid = strings.ToUpper(m[1] + ":" + m[2])
	}
	src := d.InstanceID
	parts := strings.Split(d.InstanceID, `\`)
	if len(parts) > 1 && strings.Contains(strings.ToUpper(parts[1]), "&MI_") && hasPrefixFold(parent, `USB\`) {
		d.ParentID = parent // композитний пристрій: серійник у батьківського вузла
		src = parent
	}
	if t := lastSeg(src); !isGenerated(t) {
		d.Serial = t
	}
	d.Children = children
	for i, ch := range children {
		alt := lunRe.ReplaceAllString(lastSeg(ch), "")
		if hasPrefixFold(ch, `USBSTOR\`) && !isGenerated(alt) && !strings.EqualFold(alt, d.Serial) {
			d.AltSerials = append(d.AltSerials, alt)
		}
		if d.Model == "" {
			if i < len(childNames) && childNames[i] != "" {
				d.Model = cleanModel(childNames[i])
			} else {
				d.Model = modelFromUsbstor(ch)
			}
		}
	}
	for _, f := range fallback {
		if d.Model == "" && f != "" {
			d.Model = cleanModel(f)
		}
	}
}

type diskInfo struct {
	Pnp     string
	Model   string
	Size    interface{}
	Letters string
}

func fmtSize(b uint64) string {
	if b == 0 {
		return ""
	}
	f := float64(b)
	units := []string{"Б", "КБ", "МБ", "ГБ", "ТБ"}
	i := 0
	for f >= 1024 && i < len(units)-1 {
		f /= 1024
		i++
	}
	if i < 2 {
		return fmt.Sprintf("%.0f %s", f, units[i])
	}
	return fmt.Sprintf("%.1f %s", f, units[i])
}

func toUint(v interface{}) uint64 {
	switch x := v.(type) {
	case float64:
		return uint64(x)
	case string:
		var n uint64
		fmt.Sscan(x, &n)
		return n
	}
	return 0
}

func fillDiskInfo(devs []*UsbDevice, disks map[string]diskInfo) {
	for _, d := range devs {
		var letters []string
		var size uint64
		model := ""
		for _, ch := range d.Children {
			info, ok := disks[strings.ToUpper(ch)]
			if !ok {
				continue
			}
			if model == "" && info.Model != "" {
				model = cleanModel(info.Model)
			}
			size += toUint(info.Size)
			if info.Letters != "" {
				letters = append(letters, info.Letters)
			}
		}
		if model != "" {
			d.Model = model
		}
		d.Letters = strings.Join(letters, " ")
		d.Size = fmtSize(size)
		d.SizeBytes = size
	}
}

// ---------------------------------------------------------------- журнал

var logMu sync.Mutex

func logPath() string { return filepath.Join(dataDir(), "usbguard.log") }

func logf(level, format string, a ...interface{}) {
	line := fmt.Sprintf("%s [%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), level, fmt.Sprintf(format, a...))
	logMu.Lock()
	defer logMu.Unlock()
	fmt.Fprint(os.Stderr, line)
	p := logPath()
	if st, err := os.Stat(p); err == nil && st.Size() > 1<<20 {
		os.Remove(p + ".1")
		os.Rename(p, p+".1")
	}
	if f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644); err == nil {
		f.WriteString(line)
		f.Close()
	}
}

func logTail(n int) []string {
	f, err := os.Open(logPath())
	if err != nil {
		return nil
	}
	defer f.Close()
	st, _ := f.Stat()
	off := st.Size() - 24000
	if off < 0 {
		off = 0
	}
	buf := make([]byte, st.Size()-off)
	f.ReadAt(buf, off)
	lines := strings.Split(strings.TrimRight(string(buf), "\r\n"), "\n")
	if off > 0 && len(lines) > 0 {
		lines = lines[1:]
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// ---------------------------------------------------------------- білий список

type Entry struct {
	Value   string `json:"value"`
	Comment string `json:"comment"`
	Added   string `json:"added"`
}

func whitelistPath() string { return filepath.Join(dataDir(), "whitelist.txt") }

func loadWhitelist() []Entry {
	raw, err := os.ReadFile(whitelistPath())
	if err != nil {
		return nil
	}
	var out []Entry
	for _, line := range strings.Split(decodeText(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := strings.SplitN(line, ";", 3)
		e := Entry{Value: strings.TrimSpace(p[0])}
		if len(p) > 1 {
			e.Comment = strings.TrimSpace(p[1])
		}
		if len(p) > 2 {
			e.Added = strings.TrimSpace(p[2])
		}
		if e.Value != "" {
			out = append(out, e)
		}
	}
	return out
}

func saveWhitelist(list []Entry) error {
	ensureDataDir()
	var b strings.Builder
	b.WriteString("# USB Guard — білий список. Формат: СЕРІЙНИЙ_НОМЕР;коментар;дата\r\n")
	for _, e := range list {
		fmt.Fprintf(&b, "%s;%s;%s\r\n", e.Value, strings.ReplaceAll(e.Comment, ";", ","), e.Added)
	}
	tmp := whitelistPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0644); err != nil {
		return err
	}
	return os.Rename(tmp, whitelistPath())
}

var cp1251 = []rune("ЂЃ‚ѓ„…†‡€‰Љ‹ЊЌЋЏђ‘’“”•–—�™љ›њќћџ ЎўЈ¤Ґ¦§Ё©Є«¬­®Ї°±Ііґµ¶·ё№є»јЅѕї" +
	"АБВГДЕЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдежзийклмнопрстуфхцчшщъыьэюя")

// decodeText: UTF-8 (з BOM чи без), UTF-16 LE/BE з BOM, інакше Windows-1251.
func decodeText(raw []byte) string {
	switch {
	case bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}):
		return string(raw[3:])
	case len(raw) >= 2 && (raw[0] == 0xFF && raw[1] == 0xFE || raw[0] == 0xFE && raw[1] == 0xFF):
		le := raw[0] == 0xFF
		u := make([]uint16, 0, len(raw)/2)
		for i := 2; i+1 < len(raw); i += 2 {
			if le {
				u = append(u, uint16(raw[i])|uint16(raw[i+1])<<8)
			} else {
				u = append(u, uint16(raw[i])<<8|uint16(raw[i+1]))
			}
		}
		return string(utf16.Decode(u))
	case utf8.Valid(raw):
		return string(raw)
	}
	r := make([]rune, len(raw))
	for i, c := range raw {
		if c < 0x80 {
			r[i] = rune(c)
		} else {
			r[i] = cp1251[c-0x80]
		}
	}
	return string(r)
}

var importSplit = regexp.MustCompile(`[;,\t ]`)

// parseImport: один серійник на рядок; після ; , TAB або пробілу — коментар; # — коментар.
func parseImport(raw []byte) []Entry {
	var out []Entry
	for _, line := range strings.Split(decodeText(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		p := importSplit.Split(line, 2)
		v := strings.Trim(strings.TrimSpace(p[0]), `"'`)
		c := ""
		if len(p) > 1 {
			c = strings.Trim(strings.TrimSpace(p[1]), ";, ")
		}
		lv := strings.ToLower(v)
		if v == "" || lv == "serial" || lv == "serialnumber" || lv == "серійний" {
			continue
		}
		out = append(out, Entry{Value: v, Comment: c})
	}
	return out
}

func entryMatches(e Entry, d *UsbDevice) bool {
	if strings.Contains(e.Value, `\`) {
		return strings.EqualFold(e.Value, d.InstanceID) || (d.ParentID != "" && strings.EqualFold(e.Value, d.ParentID))
	}
	if d.Serial != "" && strings.EqualFold(e.Value, d.Serial) {
		return true
	}
	for _, a := range d.AltSerials {
		if strings.EqualFold(e.Value, a) {
			return true
		}
	}
	return false
}

func whitelistMatches(list []Entry, d *UsbDevice) bool {
	for _, e := range list {
		if entryMatches(e, d) {
			return true
		}
	}
	return false
}

func nowStamp() string { return time.Now().Format("2006-01-02 15:04") }

// ---------------------------------------------------------------- застосування блокування

var (
	enforceMu         sync.Mutex
	reinstallAttempts = map[string]int{}
	blockHistory      = map[string][]time.Time{}
	systemProtected   = map[string]bool{}
	prevPresent       map[string]bool
)

// enforce синхронізує політику з білим списком і відключає/вмикає підключені носії.
func enforce() int {
	enforceMu.Lock()
	defer enforceMu.Unlock()
	unlock := lockEnforceGlobal()
	defer unlock()
	if !getEnabled() {
		return 0
	}
	wl := loadWhitelist()
	devs := enumerateUsbStorage(false, false)

	allow := map[string]string{}
	add := func(d *UsbDevice) {
		for _, id := range d.AllowIDs() {
			allow[strings.ToUpper(id)] = id
		}
	}
	for _, d := range devs {
		if whitelistMatches(wl, d) || systemProtected[strings.ToUpper(d.InstanceID)] {
			add(d)
		}
	}

	// Захист: ніколи не відключаємо носій, з якого завантажена Windows.
	var cand []*UsbDevice
	for _, d := range devs {
		if d.Present && d.Working && allow[strings.ToUpper(d.InstanceID)] == "" {
			cand = append(cand, d)
		}
	}
	if len(cand) > 0 {
		disks := queryDisks()
		sys := strings.ToUpper(systemDrive())
		for _, d := range cand {
			fillDiskInfo([]*UsbDevice{d}, disks)
			for _, l := range strings.Fields(strings.ToUpper(d.Letters)) {
				if l == sys {
					systemProtected[strings.ToUpper(d.InstanceID)] = true
					add(d)
					logf("WARN", "Носій із системним диском %s не блокується: %s", sys, d.Describe())
				}
			}
		}
	}

	ids := make([]string, 0, len(allow))
	for _, v := range allow {
		ids = append(ids, v)
	}
	sort.Slice(ids, func(i, j int) bool { return strings.ToUpper(ids[i]) < strings.ToUpper(ids[j]) })
	// Самовідновлення: політику (реєстр або локальну GPO) хтось прибрав, а блокування увімкнене.
	if getConfigDword("PolicyApplied") == 1 {
		regOK, gpoOK := policyActive(), localGPOActive()
		if !regOK || !gpoOK {
			// gpupdate на мить очищає списки (**delvals.) — перевіряємо ще раз, щоб не було хибної тривоги
			time.Sleep(1500 * time.Millisecond)
			regOK, gpoOK = policyActive(), localGPOActive()
		}
		if !regOK || !gpoOK {
			where := []string{}
			if !regOK {
				where = append(where, "registry")
			}
			if !gpoOK {
				where = append(where, "Local Group Policy")
			}
			logf("WARN", "Втручання: політику блокування видалено (%s) — відновлено", strings.Join(where, ", "))
			event("WARN", EvTamper, "Tamper detected: the USB blocking policy was removed from %s. The policy has been restored.",
				strings.Join(where, " and "))
		}
	}
	if err := applyPolicy(ids); err != nil {
		logf("ERROR", "Не вдалося записати політику: %v", err)
		event("ERROR", EvError, "Failed to write the USB blocking policy: %v", err)
		return 0
	}
	if _, err := writeLocalGPO(true, ids); err != nil {
		logf("ERROR", "Не вдалося записати локальну групову політику: %v", err)
		event("ERROR", EvError, "Failed to write Local Group Policy (Registry.pol): %v", err)
	}
	setConfigDword("PolicyApplied", 1)

	changed := 0
	var blocked []*UsbDevice
	now := time.Now()
	for _, d := range devs {
		if !d.Present {
			continue
		}
		uid := strings.ToUpper(d.InstanceID)
		_, ok := allow[uid]
		switch {
		case !ok && d.Working:
			var hist []time.Time
			for _, t := range blockHistory[uid] {
				if now.Sub(t) < 2*time.Minute {
					hist = append(hist, t)
				}
			}
			if len(hist) >= 3 {
				if len(hist) == 3 {
					logf("ERROR", "Носій знову вмикається після блокування — схоже, політика не діє "+
						"(потрібна Windows 10 2004+ або її перекриває доменна GPO): %s", d.Describe())
					blockHistory[uid] = append(hist, now)
				}
				continue
			}
			if uninstallDevice(d.InstanceID) {
				logf("INFO", "Заблоковано: %s", d.Describe())
				event("INFO", EvBlocked, "USB storage device blocked: %s", d.DescribeEN())
				changed++
				blocked = append(blocked, d)
			} else {
				logf("ERROR", "Не вдалося відключити: %s", d.Describe())
			}
			blockHistory[uid] = append(hist, now)
		case ok && !d.Working:
			if reinstallAttempts[uid] < 3 {
				reinstallAttempts[uid]++
				if uninstallDevice(d.InstanceID) {
					logf("INFO", "Дозволено, вмикаю: %s", d.Describe())
					event("INFO", EvAllowed, "Whitelisted USB storage device allowed: %s", d.DescribeEN())
					changed++
				}
			}
		case ok && d.Working:
			delete(reinstallAttempts, uid)
		case !ok && !d.Working:
			// щойно вставлений носій, якому політика не дала встановитися
			if prevPresent != nil && !prevPresent[uid] {
				logf("INFO", "Спроба підключити заблокований носій: %s", d.Describe())
				event("WARN", EvPlugged, "Blocked USB storage device was plugged in: %s", d.DescribeEN())
				blocked = append(blocked, d)
			}
		}
	}
	cur := map[string]bool{}
	for _, d := range devs {
		if d.Present {
			cur[strings.ToUpper(d.InstanceID)] = true
		}
	}
	prevPresent = cur
	if changed > 0 {
		rescanDevices()
	}
	if len(blocked) > 0 {
		notifyBlocked(blocked)
	}
	return changed
}

// ---------------------------------------------------------------- сповіщення користувачу

const (
	defNotifyTitle = "USB storage device blocked"
	defNotifyText  = "This USB flash drive / external HDD has been blocked. To unblock it, contact the security administrator or call 39-633."
)

type NotifySettings struct {
	Enabled bool   `json:"enabled"`
	Title   string `json:"title"`
	Text    string `json:"text"`
}

func defaultNotify() NotifySettings {
	return NotifySettings{Enabled: true, Title: defNotifyTitle, Text: defNotifyText}
}

var errNoSessions = errors.New("немає активних сеансів користувачів")

type notifyPayload struct {
	Title  string `json:"t"`
	Text   string `json:"m"`
	Device string `json:"d"`
}

// notifyBlocked показує сповіщення (не частіше ніж раз на хвилину для одного носія).
func notifyBlocked(devs []*UsbDevice) {
	ns := getNotify()
	if !ns.Enabled {
		return
	}
	path := filepath.Join(dataDir(), "notified.json")
	seen := map[string]int64{}
	if b, err := os.ReadFile(path); err == nil {
		json.Unmarshal(b, &seen)
	}
	now := time.Now().Unix()
	for k, t := range seen {
		if now-t > 86400 {
			delete(seen, k)
		}
	}
	var names []string
	for _, d := range devs {
		uid := strings.ToUpper(d.InstanceID)
		if now-seen[uid] < 60 {
			continue
		}
		seen[uid] = now
		n := d.Model
		if n == "" {
			n = "USB storage device"
		}
		if d.Serial != "" {
			n += " (S/N " + d.Serial + ")"
		}
		names = append(names, n)
	}
	if b, err := json.Marshal(seen); err == nil {
		os.WriteFile(path, b, 0644)
	}
	if len(names) == 0 {
		return
	}
	if len(names) > 3 {
		names = append(names[:3], fmt.Sprintf("and %d more", len(names)-3))
	}
	if err := notifyUsers(ns.Title, ns.Text, strings.Join(names, "; ")); err != nil {
		logf("WARN", "Сповіщення не показано: %v", err)
	} else {
		logf("INFO", "Користувача сповіщено про блокування")
	}
}

func blockAll() {
	ensureDataDir()
	if err := setEnabled(true); err != nil {
		logf("ERROR", "Не вдалося зберегти налаштування: %v", err)
		return
	}
	// Спочатку агент (копіює exe в Program Files) — на випадок, якщо програму запущено з флешки.
	if err := installAgent(); err != nil {
		logf("ERROR", "Фоновий агент не встановлено: %v", err)
	}
	n := enforce()
	gpupdateAsync()
	logf("INFO", "Блокування УВІМКНЕНО (відключено носіїв: %d)", n)
	event("INFO", EvBlockOn, "USB blocking enabled. Whitelist entries: %d. Drives disconnected: %d.", len(loadWhitelist()), n)
}

func unblockAll() {
	enforceMu.Lock()
	setEnabled(false)
	setConfigDword("PolicyApplied", 0)
	removePolicy()
	if _, err := writeLocalGPO(false, nil); err != nil {
		logf("ERROR", "Не вдалося оновити локальну групову політику: %v", err)
	}
	n := 0
	for _, d := range enumerateUsbStorage(true, true) {
		if !d.Working && uninstallDevice(d.InstanceID) {
			n++
		}
	}
	if n > 0 {
		rescanDevices()
	}
	reinstallAttempts = map[string]int{}
	blockHistory = map[string][]time.Time{}
	enforceMu.Unlock()
	removeAgent()
	gpupdateAsync()
	logf("INFO", "Блокування ВИМКНЕНО, політики прибрано.")
	event("WARN", EvBlockOff, "USB blocking disabled by an administrator. Policies and the scheduled task were removed.")
}

// ---------------------------------------------------------------- агент

func runAgent() {
	if !acquireAgentMutex() {
		return
	}
	ensureDataDir()
	logf("INFO", "Агент запущено (PID %d)", os.Getpid())
	event("INFO", EvAgent, "USBGuard agent started (PID %d).", os.Getpid())
	last := ""
	tick := 0
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					logf("ERROR", "Помилка агента: %v", r)
				}
			}()
			sig := quickSignature()
			tick++
			if sig != last || tick%15 == 0 { // зміни — одразу, інакше раз на 30 с
				last = sig
				if getEnabled() {
					enforce()
				}
				last = quickSignature()
			}
		}()
		time.Sleep(2 * time.Second)
	}
}

// quickSignature — дешевий «відбиток» стану: підключені носії + білий список + режим.
func quickSignature() string {
	var b strings.Builder
	for _, d := range enumerateUsbStorage(true, true) {
		fmt.Fprintf(&b, "%s|%v;", d.InstanceID, d.Working)
	}
	if st, err := os.Stat(whitelistPath()); err == nil {
		fmt.Fprintf(&b, "wl:%d:%d;", st.ModTime().UnixNano(), st.Size())
	}
	fmt.Fprintf(&b, "en:%v;pol:%v;gpo:%v", getEnabled(), policyActive(), localGPOActive())
	return b.String()
}

// uninstallAll відкочує все, що встановила програма: блокування, локальну GPO, задачу,
// агента, налаштування, білий список, журнал, пароль, джерело подій.
func uninstallAll() []string {
	unblockAll()
	logf("WARN", "Усі налаштування програми видаляються з цього ПК")
	event("WARN", EvUninstall, "USBGuard was completely removed from this computer by an administrator: "+
		"blocking policies, Local Group Policy entries, scheduled task, agent, settings, whitelist and password.")
	return removeAllConfig()
}

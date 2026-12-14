package main

// Локальна групова політика (Local GPO): файл Registry.pol (формат PReg) і gpt.ini.
// Те саме, що робить gpedit.msc, тож налаштування видно в редакторі групових політик:
//   Конфігурація комп'ютера → Адміністративні шаблони → Система → Встановлення пристроїв →
//   Обмеження на встановлення пристроїв.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	polRestrKey  = `Software\Policies\Microsoft\Windows\DeviceInstall\Restrictions`
	polDenyKey   = polRestrKey + `\DenyDeviceIDs`
	polAllowKey  = polRestrKey + `\AllowInstanceIDs`
	polTypeSZ    = 1
	polTypeDWORD = 4
	// CSE «Адміністративні шаблони» (Registry) + оснастка
	gpoRegistryCSE = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
)

type polEntry struct {
	Key, Value string
	Type       uint32
	Data       []byte
}

func polSZ(key, value, s string) polEntry {
	u := utf16.Encode([]rune(s + "\x00"))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return polEntry{Key: key, Value: value, Type: polTypeSZ, Data: b}
}

func polDWORD(key, value string, v uint32) polEntry {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return polEntry{Key: key, Value: value, Type: polTypeDWORD, Data: b}
}

func (e polEntry) String() string {
	if e.Type == polTypeSZ {
		return utf16le(e.Data)
	}
	if e.Type == polTypeDWORD && len(e.Data) >= 4 {
		return strconv.Itoa(int(binary.LittleEndian.Uint32(e.Data)))
	}
	return fmt.Sprintf("%x", e.Data)
}

func utf16le(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

// ---------------------------------------------------------------- формат PReg

func writeUTF16Z(buf *bytes.Buffer, s string) {
	for _, c := range utf16.Encode([]rune(s)) {
		binary.Write(buf, binary.LittleEndian, c)
	}
	binary.Write(buf, binary.LittleEndian, uint16(0))
}

func encodePol(entries []polEntry) []byte {
	var buf bytes.Buffer
	buf.WriteString("PReg")
	binary.Write(&buf, binary.LittleEndian, uint32(1))
	for _, e := range entries {
		binary.Write(&buf, binary.LittleEndian, uint16('['))
		writeUTF16Z(&buf, e.Key)
		binary.Write(&buf, binary.LittleEndian, uint16(';'))
		writeUTF16Z(&buf, e.Value)
		binary.Write(&buf, binary.LittleEndian, uint16(';'))
		binary.Write(&buf, binary.LittleEndian, e.Type)
		binary.Write(&buf, binary.LittleEndian, uint16(';'))
		binary.Write(&buf, binary.LittleEndian, uint32(len(e.Data)))
		binary.Write(&buf, binary.LittleEndian, uint16(';'))
		buf.Write(e.Data)
		binary.Write(&buf, binary.LittleEndian, uint16(']'))
	}
	return buf.Bytes()
}

var errBadPol = errors.New("пошкоджений Registry.pol")

func decodePol(b []byte) ([]polEntry, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if len(b) < 8 || string(b[:4]) != "PReg" || binary.LittleEndian.Uint32(b[4:8]) != 1 {
		return nil, errBadPol
	}
	p := 8
	u16 := func() (uint16, bool) {
		if p+2 > len(b) {
			return 0, false
		}
		v := binary.LittleEndian.Uint16(b[p:])
		p += 2
		return v, true
	}
	u32 := func() (uint32, bool) {
		if p+4 > len(b) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(b[p:])
		p += 4
		return v, true
	}
	str := func() (string, bool) {
		var u []uint16
		for {
			c, ok := u16()
			if !ok {
				return "", false
			}
			if c == 0 {
				return string(utf16.Decode(u)), true
			}
			u = append(u, c)
		}
	}
	expect := func(ch uint16) bool { c, ok := u16(); return ok && c == ch }

	var out []polEntry
	for p < len(b) {
		var e polEntry
		var ok bool
		if !expect('[') {
			return nil, errBadPol
		}
		if e.Key, ok = str(); !ok || !expect(';') {
			return nil, errBadPol
		}
		if e.Value, ok = str(); !ok || !expect(';') {
			return nil, errBadPol
		}
		if e.Type, ok = u32(); !ok || !expect(';') {
			return nil, errBadPol
		}
		size, ok := u32()
		if !ok || !expect(';') || p+int(size) > len(b) {
			return nil, errBadPol
		}
		e.Data = append([]byte(nil), b[p:p+int(size)]...)
		p += int(size)
		if !expect(']') {
			return nil, errBadPol
		}
		out = append(out, e)
	}
	return out, nil
}

// ---------------------------------------------------------------- наші налаштування

var ourRestrValues = map[string]bool{
	"denydeviceids": true, "denydeviceidsretroactive": true, "allowinstanceids": true, "allowdenylayered": true,
}

func isOurEntry(e polEntry) bool {
	k := strings.ToLower(e.Key)
	switch k {
	case strings.ToLower(polRestrKey):
		return ourRestrValues[strings.ToLower(e.Value)]
	case strings.ToLower(polDenyKey), strings.ToLower(polAllowKey):
		return true
	}
	return false
}

// mergePol прибирає наші записи і (якщо enable) додає їх заново з поточним білим списком.
// Сторонні політики у файлі зберігаються; сторонні заборонені ID теж.
func mergePol(existing []polEntry, enable bool, allowIDs []string) []polEntry {
	var foreignDeny []string
	var out []polEntry
	for _, e := range existing {
		if strings.EqualFold(e.Key, polDenyKey) && !strings.HasPrefix(e.Value, "**") && e.Type == polTypeSZ {
			if v := e.String(); !strings.EqualFold(v, DenyID) {
				foreignDeny = append(foreignDeny, v)
			}
		}
		if !isOurEntry(e) {
			out = append(out, e)
		}
	}
	deny := foreignDeny
	if enable {
		deny = append([]string{DenyID}, foreignDeny...)
	}
	if len(deny) > 0 {
		out = append(out,
			polDWORD(polRestrKey, "DenyDeviceIDs", 1),
			polDWORD(polRestrKey, "DenyDeviceIDsRetroactive", 1),
			polSZ(polDenyKey, "**delvals.", " "))
		for i, id := range deny {
			out = append(out, polSZ(polDenyKey, strconv.Itoa(i+1), id))
		}
	}
	if enable {
		out = append(out,
			polDWORD(polRestrKey, "AllowDenyLayered", 1),
			polDWORD(polRestrKey, "AllowInstanceIDs", 1),
			polSZ(polAllowKey, "**delvals.", " "))
		for i, id := range allowIDs {
			out = append(out, polSZ(polAllowKey, strconv.Itoa(i+1), id))
		}
	}
	return out
}

// polHasOurs — чи є в Registry.pol наша заборона (для перевірки втручання).
func polHasOurs(entries []polEntry) bool {
	for _, e := range entries {
		if strings.EqualFold(e.Key, polDenyKey) && e.Type == polTypeSZ && strings.EqualFold(e.String(), DenyID) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- gpt.ini

var iniGroupRe = regexp.MustCompile(`\[[^\]]*\]`)

// bumpGptIni збільшує версію комп'ютерної частини GPO і додає розширення «Адміністративні шаблони».
// Інші секції та ключі зберігаються.
func bumpGptIni(src string) string {
	var general, other []string
	version, ext := uint32(0), ""
	section := ""
	for _, l := range strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n") {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") && !strings.Contains(t, "=") {
			section = strings.ToLower(t)
			if section != "[general]" {
				other = append(other, t)
			}
			continue
		}
		if section != "[general]" && section != "" {
			other = append(other, t)
			continue
		}
		lt := strings.ToLower(t)
		switch {
		case strings.HasPrefix(lt, "version="):
			v, _ := strconv.ParseUint(strings.TrimSpace(t[len("version="):]), 10, 32)
			version = uint32(v)
		case strings.HasPrefix(lt, "gpcmachineextensionnames="):
			ext = strings.TrimSpace(t[len("gpcmachineextensionnames="):])
		default:
			general = append(general, t)
		}
	}
	// старші 16 біт — версія комп'ютерної частини, молодші — користувацької
	version = (version & 0xFFFF) | ((((version >> 16) + 1) & 0xFFFF) << 16)
	groups := iniGroupRe.FindAllString(ext, -1)
	found := false
	for _, g := range groups {
		if strings.EqualFold(g, gpoRegistryCSE) {
			found = true
		}
	}
	if !found {
		groups = append(groups, gpoRegistryCSE)
	}
	sort.Slice(groups, func(i, j int) bool { return strings.ToUpper(groups[i]) < strings.ToUpper(groups[j]) })

	var b strings.Builder
	b.WriteString("[General]\r\n")
	for _, l := range general {
		b.WriteString(l + "\r\n")
	}
	b.WriteString("gPCMachineExtensionNames=" + strings.Join(groups, "") + "\r\n")
	b.WriteString("Version=" + strconv.FormatUint(uint64(version), 10) + "\r\n")
	for _, l := range other {
		b.WriteString(l + "\r\n")
	}
	return b.String()
}

// ---------------------------------------------------------------- запис на диск

func polPath() string { return filepath.Join(gpoDir(), "Machine", "Registry.pol") }

func readPol() ([]polEntry, error) {
	b, err := os.ReadFile(polPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	return decodePol(b)
}

// writeLocalGPO записує наші налаштування в локальну GPO, лише якщо вони змінилися.
func writeLocalGPO(enable bool, allowIDs []string) (changed bool, err error) {
	cur, err := readPol()
	if err != nil {
		return false, err
	}
	next := mergePol(cur, enable, allowIDs)
	if bytes.Equal(encodePol(cur), encodePol(next)) {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(polPath()), 0755); err != nil {
		return false, err
	}
	tmp := polPath() + ".usbguard.tmp"
	if err := os.WriteFile(tmp, encodePol(next), 0644); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, polPath()); err != nil {
		return false, err
	}
	ini := filepath.Join(gpoDir(), "gpt.ini")
	old, _ := os.ReadFile(ini)
	if err := os.WriteFile(ini, []byte(bumpGptIni(string(old))), 0644); err != nil {
		return true, err
	}
	return true, nil
}

func localGPOActive() bool {
	cur, err := readPol()
	return err == nil && polHasOurs(cur)
}

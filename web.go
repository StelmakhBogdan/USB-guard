package main

// Локальний сервер інтерфейсу: лише 127.0.0.1, випадковий порт і секретний токен.

import (
	"bytes"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed assets/ui.html
var uiHTML []byte

//go:embed assets/icon64.png
var iconPNG []byte

// devMode: інтерфейс читається з assets/ui.html на диску при кожному оновленні сторінки.
var devMode bool

var pageCache []byte

func pageHTML() []byte {
	icon := []byte(base64.StdEncoding.EncodeToString(iconPNG))
	if devMode {
		if b, err := os.ReadFile(filepath.Join("assets", "ui.html")); err == nil {
			return bytes.ReplaceAll(b, []byte("__ICON__"), icon)
		}
	}
	if pageCache == nil {
		pageCache = bytes.ReplaceAll(uiHTML, []byte("__ICON__"), icon)
	}
	return pageCache
}

type wlView struct {
	Entry
	Connected bool `json:"connected"`
}

type devView struct {
	*UsbDevice
	Key     string `json:"key"`
	State   string `json:"state"`
	SelfExe bool   `json:"selfExe"`
}

type uiState struct {
	Version      int64          `json:"version"`
	Enabled      bool           `json:"enabled"`
	PolicyActive bool           `json:"policyActive"`
	Agent        string         `json:"agent"`
	Devices      []devView      `json:"devices"`
	Whitelist    []wlView       `json:"whitelist"`
	ExePath      string         `json:"exePath"`
	ExeDrive     string         `json:"exeDrive"`
	AppVersion   string         `json:"appVersion"`
	Lang         string         `json:"lang"`
	PwDefault    bool           `json:"pwDefault"`
	Notify       NotifySettings `json:"notify"`
	NotifyDef    NotifySettings `json:"notifyDefault"`
	Log          []string       `json:"log"`
}

type server struct {
	port, token string
	mu          sync.Mutex // стан
	opMu        sync.Mutex // операції
	state       uiState
	all         []*UsbDevice
	lastPing    atomic.Int64
	refreshNow  chan struct{}
	sessMu      sync.Mutex
	session     string // видається після правильного пароля
	guard       loginGuard
}

func stateText(d *UsbDevice) string {
	switch {
	case !d.Present:
		return "Не підключено"
	case d.Working:
		return "Працює"
	default:
		return fmt.Sprintf("Заблоковано (код %d)", d.Problem)
	}
}

func (s *server) rebuild() {
	devs := enumerateUsbStorage(true, false)
	fillDiskInfo(devs, queryDisks())
	wl := loadWhitelist()
	exe, _ := os.Executable()
	drive := strings.ToUpper(filepath.VolumeName(exe))

	st := uiState{Enabled: getEnabled(), PolicyActive: policyActive(), Agent: agentStatus(),
		ExePath: exe, ExeDrive: drive, AppVersion: AppVersion,
		Lang: getLang(), PwDefault: passwordIsDefault(), Notify: getNotify(), NotifyDef: defaultNotify(), Devices: []devView{}, Whitelist: []wlView{}}
	for _, d := range devs {
		if whitelistMatches(wl, d) {
			continue
		}
		self := false
		for _, l := range strings.Fields(strings.ToUpper(d.Letters)) {
			if drive != "" && l == drive {
				self = true
			}
		}
		st.Devices = append(st.Devices, devView{UsbDevice: d, Key: d.Key(), State: stateText(d), SelfExe: self})
	}
	for _, e := range wl {
		v := wlView{Entry: e}
		for _, d := range devs {
			if entryMatches(e, d) {
				v.Connected = true
			}
		}
		st.Whitelist = append(st.Whitelist, v)
	}
	s.mu.Lock()
	st.Version = s.state.Version + 1
	s.state = st
	s.all = devs
	s.mu.Unlock()
}

// refresher стежить за підключенням/відключенням носіїв і оновлює стан.
func (s *server) refresher() {
	last := ""
	for {
		select {
		case <-s.refreshNow:
		case <-time.After(2 * time.Second):
		}
		sig := quickSignature()
		if sig == last {
			continue
		}
		s.opMu.Lock()
		if getEnabled() {
			enforce()
		}
		s.rebuild()
		s.opMu.Unlock()
		last = quickSignature()
	}
}

func runServer(port int, token string, autoExit bool) {
	s := &server{port: fmt.Sprint(port), token: token, refreshNow: make(chan struct{}, 1)}
	s.lastPing.Store(time.Now().Unix())
	s.rebuild()
	go s.refresher()

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/state", s.api(s.handleState))
	mux.HandleFunc("/api/add", s.api(s.handleAdd))
	mux.HandleFunc("/api/add-manual", s.api(s.handleAddManual))
	mux.HandleFunc("/api/remove", s.api(s.handleRemove))
	mux.HandleFunc("/api/import", s.api(s.handleImport))
	mux.HandleFunc("/api/export", s.api(s.handleExport))
	mux.HandleFunc("/api/block", s.api(s.handleBlock))
	mux.HandleFunc("/api/unblock", s.api(s.handleUnblock))
	mux.HandleFunc("/api/hello", s.apiPublic(s.handleHello))
	mux.HandleFunc("/api/login", s.apiPublic(s.handleLogin))
	mux.HandleFunc("/api/logout", s.api(s.handleLogout))
	mux.HandleFunc("/api/password", s.api(s.handlePassword))
	mux.HandleFunc("/api/uninstall", s.api(s.handleUninstall))
	mux.HandleFunc("/api/lang", s.apiPublic(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Lang string `json:"lang"`
		}
		if readJSON(r, &req) != nil || (req.Lang != "uk" && req.Lang != "en") {
			http.Error(w, "bad lang", 400)
			return
		}
		setLang(req.Lang)
		s.mu.Lock()
		s.state.Lang = req.Lang
		s.mu.Unlock()
		writeJSON(w, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("/api/notify-save", s.api(s.handleNotifySave))
	mux.HandleFunc("/api/notify-test", s.api(s.handleNotifyTest))
	mux.HandleFunc("/api/quit", s.api(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]bool{"ok": true})
		go func() { time.Sleep(300 * time.Millisecond); os.Exit(0) }()
	}))

	if autoExit { // вікно закрили — сервер завершується
		go func() {
			for {
				time.Sleep(5 * time.Second)
				if time.Now().Unix()-s.lastPing.Load() > 45 {
					os.Exit(0)
				}
			}
		}()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:"+s.port)
	if err != nil {
		messageBox("Не вдалося запустити інтерфейс: "+err.Error(), true)
		return
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	srv.Serve(ln)
}

func (s *server) hostOK(r *http.Request) bool {
	return r.Host == "127.0.0.1:"+s.port || r.Host == "localhost:"+s.port
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if !s.hostOK(r) || r.URL.Path != "/" || r.URL.Query().Get("t") != s.token {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:")
	w.Write(pageHTML())
}

// api — потрібні токен вікна і сесія (тобто введений пароль).
func (s *server) api(h http.HandlerFunc) http.HandlerFunc {
	return s.apiPublic(func(w http.ResponseWriter, r *http.Request) {
		s.sessMu.Lock()
		sess := s.session
		s.sessMu.Unlock()
		got := r.Header.Get("X-Session")
		if sess == "" || subtle.ConstantTimeCompare([]byte(got), []byte(sess)) != 1 {
			http.Error(w, "E_AUTH", http.StatusUnauthorized)
			return
		}
		h(w, r)
	})
}

// apiPublic — лише токен вікна (екран входу, мова).
func (s *server) apiPublic(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.hostOK(r) || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Token")), []byte(s.token)) != 1 {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		s.lastPing.Store(time.Now().Unix())
		defer func() {
			if e := recover(); e != nil {
				logf("ERROR", "Внутрішня помилка: %v", e)
				http.Error(w, fmt.Sprint(e), 500)
			}
		}()
		h(w, r)
	}
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v interface{}) error {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 20<<20)).Decode(v)
}

func (s *server) snapshot() uiState {
	s.mu.Lock()
	st := s.state
	s.mu.Unlock()
	st.Log = logTail(80)
	st.PwDefault = passwordIsDefault()
	return st
}

func (s *server) handleState(w http.ResponseWriter, r *http.Request) { writeJSON(w, s.snapshot()) }

// afterChange: застосувати блокування (якщо увімкнене) і оновити стан.
func (s *server) afterChange(w http.ResponseWriter, extra map[string]interface{}) {
	if getEnabled() {
		enforce()
	}
	s.rebuild()
	st := s.snapshot()
	if extra == nil {
		writeJSON(w, st)
		return
	}
	extra["state"] = st
	writeJSON(w, extra)
}

func (s *server) handleAdd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	s.mu.Lock()
	all := s.all
	s.mu.Unlock()
	wl := loadWhitelist()
	have := map[string]bool{}
	for _, e := range wl {
		have[strings.ToUpper(e.Value)] = true
	}
	for _, id := range req.IDs {
		for _, d := range all {
			if strings.EqualFold(d.InstanceID, id) && !have[strings.ToUpper(d.Key())] {
				wl = append(wl, Entry{Value: d.Key(), Comment: d.Model, Added: nowStamp()})
				have[strings.ToUpper(d.Key())] = true
				logf("INFO", "Додано в білий список: %s", d.Describe())
				event("INFO", EvWhitelistAdd, "Added to whitelist: %s", d.DescribeEN())
			}
		}
	}
	if err := saveWhitelist(wl); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.afterChange(w, nil)
}

func (s *server) handleAddManual(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Value   string `json:"value"`
		Comment string `json:"comment"`
	}
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	v := strings.TrimSpace(req.Value)
	if v == "" || strings.ContainsAny(v, ";\r\n") {
		http.Error(w, "E_BAD_SERIAL", 400)
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	wl := loadWhitelist()
	for _, e := range wl {
		if strings.EqualFold(e.Value, v) {
			http.Error(w, "E_DUPLICATE", 409)
			return
		}
	}
	c := strings.TrimSpace(req.Comment)
	if c == "" {
		c = "додано вручну"
	}
	wl = append(wl, Entry{Value: v, Comment: c, Added: nowStamp()})
	if err := saveWhitelist(wl); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	logf("INFO", "Додано вручну: %s", v)
	event("INFO", EvWhitelistAdd, "Added to whitelist manually: %s", v)
	s.afterChange(w, nil)
}

func (s *server) handleRemove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Values []string `json:"values"`
	}
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	drop := map[string]bool{}
	for _, v := range req.Values {
		drop[strings.ToUpper(v)] = true
	}
	var keep []Entry
	for _, e := range loadWhitelist() {
		if drop[strings.ToUpper(e.Value)] {
			logf("INFO", "Видалено з білого списку: %s %s", e.Value, e.Comment)
			event("INFO", EvWhitelistDel, "Removed from whitelist: %s (%s)", e.Value, e.Comment)
			continue
		}
		keep = append(keep, e)
	}
	if err := saveWhitelist(keep); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.afterChange(w, nil)
}

func (s *server) handleImport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		Data string `json:"data"` // base64
	}
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.Data)
	if err != nil {
		http.Error(w, "E_BAD_FILE", 400)
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	wl := loadWhitelist()
	have := map[string]bool{}
	for _, e := range wl {
		have[strings.ToUpper(e.Value)] = true
	}
	items := parseImport(raw)
	added := 0
	for _, e := range items {
		if have[strings.ToUpper(e.Value)] || strings.Contains(e.Value, ";") {
			continue
		}
		e.Added = nowStamp()
		if e.Comment == "" {
			e.Comment = "імпорт: " + filepath.Base(req.Name)
		}
		wl = append(wl, e)
		have[strings.ToUpper(e.Value)] = true
		added++
	}
	if err := saveWhitelist(wl); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	logf("INFO", "Імпорт %s: додано %d, дублікатів %d", req.Name, added, len(items)-added)
	event("INFO", EvImport, "Whitelist imported from %s: %d added, %d duplicates skipped.", req.Name, added, len(items)-added)
	s.afterChange(w, map[string]interface{}{"added": added, "duplicates": len(items) - added})
}

func (s *server) handleExport(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	b.WriteString("# USB Guard — білий список\r\n")
	for _, e := range loadWhitelist() {
		fmt.Fprintf(&b, "%s;%s\r\n", e.Value, e.Comment)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="whitelist.txt"`)
	w.Write([]byte(b.String()))
}

func (s *server) handleBlock(w http.ResponseWriter, r *http.Request) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	blockAll()
	s.rebuild()
	writeJSON(w, s.snapshot())
}

func (s *server) handleUnblock(w http.ResponseWriter, r *http.Request) {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	unblockAll()
	s.rebuild()
	writeJSON(w, s.snapshot())
}

func readNotify(r *http.Request) (NotifySettings, error) {
	var ns NotifySettings
	if err := readJSON(r, &ns); err != nil {
		return ns, err
	}
	ns.Title = strings.TrimSpace(ns.Title)
	ns.Text = strings.TrimSpace(ns.Text)
	if ns.Title == "" || ns.Text == "" {
		return ns, fmt.Errorf("E_NOTIFY_EMPTY")
	}
	if len([]rune(ns.Title)) > 120 || len([]rune(ns.Text)) > 600 {
		return ns, fmt.Errorf("E_NOTIFY_LONG")
	}
	return ns, nil
}

func (s *server) handleNotifySave(w http.ResponseWriter, r *http.Request) {
	ns, err := readNotify(r)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := setNotify(ns); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	logf("INFO", "Налаштування сповіщень збережено (увімкнено: %v)", ns.Enabled)
	event("INFO", EvNotifyChanged, "User notification settings changed (enabled: %v). Title: %s", ns.Enabled, ns.Title)
	s.rebuild()
	writeJSON(w, s.snapshot())
}

func (s *server) handleNotifyTest(w http.ResponseWriter, r *http.Request) {
	ns, err := readNotify(r)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := notifyUsers(ns.Title, ns.Text, "USB Guard test notification"); err != nil {
		if err == errNoSessions {
			http.Error(w, "E_NO_SESSIONS", 500)
			return
		}
		http.Error(w, err.Error(), 500)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ---------------------------------------------------------------- вхід за паролем

func (s *server) handleHello(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]interface{}{"lang": getLang(), "appVersion": AppVersion})
}

func (s *server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := s.guard.check(req.Password); err != nil {
		if err == ErrBadPassword {
			logf("WARN", "Невдала спроба входу в програму")
			event("WARN", EvLoginFailed, "Failed USBGuard console login attempt (wrong password).")
		}
		http.Error(w, err.Error(), http.StatusUnauthorized)
		return
	}
	sess := randToken()
	s.sessMu.Lock()
	s.session = sess
	s.sessMu.Unlock()
	logf("INFO", "Вхід у програму виконано")
	event("INFO", EvLogin, "USBGuard console opened by an administrator.")
	writeJSON(w, map[string]interface{}{"session": sess, "defaultPassword": passwordIsDefault()})
}

func (s *server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.sessMu.Lock()
	s.session = ""
	s.sessMu.Unlock()
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handlePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if err := s.guard.check(req.Current); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if err := setPassword(req.New); err != nil {
		code := 500
		if err == ErrWeakPw {
			code = 400
		}
		http.Error(w, err.Error(), code)
		return
	}
	logf("INFO", "Пароль програми змінено")
	event("INFO", EvPassword, "USBGuard console password changed.")
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *server) handleUninstall(w http.ResponseWriter, r *http.Request) {
	s.opMu.Lock()
	errs := uninstallAll()
	s.sessMu.Lock()
	s.session = ""
	s.sessMu.Unlock()
	if errs == nil {
		errs = []string{}
	}
	writeJSON(w, map[string]interface{}{"ok": true, "errors": errs})
	// сервер завершується; opMu не відпускаємо, щоб нічого не встигло записатися знову
	go func() { time.Sleep(1500 * time.Millisecond); os.Exit(0) }()
}

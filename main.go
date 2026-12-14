package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

/*
Запуск:
  USBGuard.exe                              — відкрити інтерфейс (UAC + пароль програми)
  USBGuard.exe --block                      — увімкнути блокування без інтерфейсу
  USBGuard.exe --unblock --password <пароль> — вимкнути блокування і прибрати політики
  USBGuard.exe --agent                      — фоновий агент (його запускає Планувальник завдань)
*/

func main() {
	args := os.Args[1:]
	cmd := ""
	if len(args) > 0 {
		cmd = strings.ToLower(args[0])
	}
	switch cmd {
	case "--agent":
		runAgent()
	case "--notify": // показ сповіщення в сеансі користувача
		if len(args) > 1 {
			runNotify(args[1])
		}
	case "--serve": // внутрішній режим: сервер інтерфейсу з правами адміністратора
		if len(args) < 3 || !isAdmin() {
			return
		}
		port, _ := strconv.Atoi(args[1])
		ensureDataDir()
		runServer(port, args[2], true)
	case "--block", "--unblock":
		if !isAdmin() {
			if err := runElevated(quoteArgs(args)); err != nil {
				messageBox("Потрібні права адміністратора.", true)
			}
			return
		}
		ensureDataDir()
		if cmd == "--block" {
			blockAll()
			return
		}
		pw := ""
		for i := 1; i+1 < len(args); i++ {
			if strings.EqualFold(args[i], "--password") {
				pw = args[i+1]
			}
		}
		if !verifyPassword(pw) {
			logf("WARN", "Відмова в розблокуванні з командного рядка: невірний пароль")
			event("WARN", EvLoginFailed, "Command-line unblock refused: wrong or missing password.")
			messageBox("Невірний пароль.\nВикористання: USBGuard.exe --unblock --password <пароль>", true)
			os.Exit(1)
		}
		unblockAll()
	case "--dev": // лише для розробки (у Windows-збірці вимкнено)
		if !devModeAllowed {
			return
		}
		ensureDataDir()
		port := 8765
		if len(args) > 1 {
			port, _ = strconv.Atoi(args[1])
		}
		token := "dev"
		if len(args) > 2 {
			token = args[2]
		}
		devMode = true
		fmt.Printf("USB Guard (режим розробки, імітація пристроїв)\nВідкрийте: http://127.0.0.1:%d/?t=%s\n", port, token)
		runServer(port, token, false)
	default:
		launch()
	}
}

func randToken() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func freePort() int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 47615
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// launch: звичайний (не підвищений) процес запускає підвищений сервер через UAC,
// а вікно інтерфейсу відкриває від імені поточного користувача.
func launch() {
	port, token := freePort(), randToken()
	url := fmt.Sprintf("http://127.0.0.1:%d/?t=%s", port, token)
	if isAdmin() {
		ensureDataDir()
		go func() {
			waitPort(port, 10*time.Second)
			openUI(url)
		}()
		runServer(port, token, true)
		return
	}
	if err := runElevated(fmt.Sprintf("--serve %d %s", port, token)); err != nil {
		messageBox("Для керування USB-носіями потрібні права адміністратора.\n"+
			"Запустіть програму ще раз і підтвердіть запит UAC.", true)
		return
	}
	if !waitPort(port, 120*time.Second) {
		messageBox("Не вдалося запустити службову частину програми.", true)
		return
	}
	openUI(url)
}

func waitPort(port int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
		if err == nil {
			c.Close()
			return true
		}
		time.Sleep(300 * time.Millisecond)
	}
	return false
}

func quoteArgs(a []string) string {
	q := make([]string, len(a))
	for i, s := range a {
		q[i] = `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return strings.Join(q, " ")
}

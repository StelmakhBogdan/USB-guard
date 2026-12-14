package main

// Пароль на відкриття програми.
// Зберігається лише хеш PBKDF2-HMAC-SHA256 (сіль 16 байт, 210 000 ітерацій) у файлі
// C:\ProgramData\USBGuard\auth.dat, який можуть читати й змінювати лише SYSTEM та Адміністратори.
// Поки пароль не змінено, діє типовий: Sziadmin.

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	DefaultPassword = "Sziadmin"
	pwIterations    = 210000
	pwMinLen        = 6
	maxFailures     = 5
	lockoutTime     = 60 * time.Second
)

var (
	ErrBadPassword = errors.New("E_BAD_PASSWORD")
	ErrLocked      = errors.New("E_LOCKED")
	ErrWeakPw      = errors.New("E_WEAK_PASSWORD")
)

func hashPassword(pw string, salt []byte) string {
	k, _ := pbkdf2.Key(sha256.New, pw, salt, pwIterations, 32)
	return hex.EncodeToString(salt) + ":" + hex.EncodeToString(k)
}

func verifyPassword(pw string) bool {
	stored := getSecret()
	if stored == "" {
		return subtle.ConstantTimeCompare([]byte(pw), []byte(DefaultPassword)) == 1
	}
	parts := strings.SplitN(stored, ":", 2)
	salt, err := hex.DecodeString(parts[0])
	if len(parts) != 2 || err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hashPassword(pw, salt)), []byte(stored)) == 1
}

func setPassword(pw string) error {
	if len([]rune(pw)) < pwMinLen {
		return ErrWeakPw
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	return setSecret(hashPassword(pw, salt))
}

func passwordIsDefault() bool { return getSecret() == "" }

// loginGuard — захист від підбору: після 5 невдалих спроб вхід блокується на 60 с.
type loginGuard struct {
	mu       sync.Mutex
	failures int
	until    time.Time
}

func (g *loginGuard) check(pw string) error {
	g.mu.Lock()
	if time.Now().Before(g.until) {
		g.mu.Unlock()
		return ErrLocked
	}
	g.mu.Unlock()
	ok := verifyPassword(pw)
	g.mu.Lock()
	defer g.mu.Unlock()
	if ok {
		g.failures = 0
		return nil
	}
	g.failures++
	if g.failures >= maxFailures {
		g.failures = 0
		g.until = time.Now().Add(lockoutTime)
		logf("WARN", "Вхід заблоковано на %d с після %d невдалих спроб", int(lockoutTime.Seconds()), maxFailures)
		event("WARN", EvLoginFailed, "USBGuard console locked for %d seconds after %d failed password attempts.",
			int(lockoutTime.Seconds()), maxFailures)
		return ErrLocked
	}
	time.Sleep(700 * time.Millisecond)
	return ErrBadPassword
}

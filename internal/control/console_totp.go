package control

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/crypto/bcrypt"
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func (a *api) consoleSecurity(w http.ResponseWriter, r *http.Request, identity consoleIdentity) {
	ctx := r.Context()
	data := consoleData{Page: "security", Title: "Account security", Identity: identity}
	enabled, err := a.store.consoleTOTPEnabled(ctx, identity.Name)
	if err != nil {
		failure(w, err)
		return
	}
	data.TOTPEnabled = enabled
	if r.Method == http.MethodGet {
		data.Notice = a.takeConsoleNotice(w, r)
		a.renderConsole(w, data, http.StatusOK)
		return
	}
	operation := r.PostForm.Get("operation")
	if operation == "start" && !data.TOTPEnabled {
		data.TOTPSeed = newConsoleTOTPSeed()
		data.Notice = "Setup key created. Enter the code from your authenticator to finish."
		a.renderConsole(w, data, http.StatusOK)
		return
	}
	err = a.changeConsoleTOTP(ctx, identity.Name, enabled, r.PostForm)
	if err != nil {
		if raw := r.PostForm.Get("seed"); operation == "enable" && !data.TOTPEnabled {
			if seed, decodeErr := totpEncoding.DecodeString(raw); decodeErr == nil && len(seed) == 20 {
				data.TOTPSeed = raw
			}
		}
		data.Message = "No changes saved. Check your password and authenticator code."
		a.renderConsole(w, data, http.StatusBadRequest)
		return
	}
	a.setConsoleCookie(w, "session", "", -1)
	a.consoleRedirect(w, r, "/console/login", "security-updated")
}

func (s *Store) consoleTOTPEnabled(ctx context.Context, name string) (bool, error) {
	var enabled bool
	err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM console_totp WHERE username = ?)", name).Scan(&enabled)
	return enabled, err
}

func newConsoleTOTPSeed() string {
	var seed [20]byte
	rand.Read(seed[:])
	return totpEncoding.EncodeToString(seed[:])
}

func (a *api) changeConsoleTOTP(ctx context.Context, name string, enabled bool, form url.Values) error {
	var hash []byte
	if err := a.store.db.QueryRowContext(ctx, "SELECT password_hash FROM console_users WHERE name = ? AND disabled = 0", name).Scan(&hash); err != nil {
		return err
	}
	if bcrypt.CompareHashAndPassword(hash, []byte(form.Get("password"))) != nil {
		return errors.New("invalid password")
	}
	now, code := time.Now(), form.Get("code")
	switch form.Get("operation") {
	case "disable":
		if valid, err := a.verifyConsoleTOTP(ctx, name, code, now); !enabled || err != nil || !valid {
			return errors.New("invalid code")
		}
		return a.store.consoleChange(ctx, name, "totp.disable", name, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "DELETE FROM console_totp WHERE username = ?", name); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "DELETE FROM console_sessions WHERE username = ?", name)
			return err
		})
	case "enable":
		seed, err := totpEncoding.DecodeString(form.Get("seed"))
		if enabled || err != nil || len(seed) != 20 {
			return errors.New("invalid seed")
		}
		counter := totpMatch(seed, code, now)
		if counter < 0 {
			return errors.New("invalid code")
		}
		box, err := a.totpCipher()
		if err != nil {
			return err
		}
		encrypted := box.Seal(nil, nil, seed, []byte(name))
		return a.store.consoleChange(ctx, name, "totp.enable", name, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "INSERT INTO console_totp VALUES (?, ?, ?)", name, encrypted, counter); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "DELETE FROM console_sessions WHERE username = ?", name)
			return err
		})
	default:
		return errors.New("invalid operation")
	}
}

func (a *api) totpCipher() (cipher.AEAD, error) {
	k := hmac.New(sha256.New, a.key)
	k.Write([]byte("crowdsec-cloud/console-totp"))
	block, err := aes.NewCipher(k.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func (a *api) verifyConsoleTOTP(ctx context.Context, name, code string, now time.Time) (bool, error) {
	var encrypted []byte
	err := a.store.db.QueryRowContext(ctx, "SELECT seed FROM console_totp WHERE username = ?", name).Scan(&encrypted)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	box, err := a.totpCipher()
	if err != nil {
		return false, err
	}
	seed, err := box.Open(nil, nil, encrypted, []byte(name))
	if err != nil {
		return false, err
	}
	counter := totpMatch(seed, code, now)
	if counter < 0 {
		return false, nil
	}
	res, err := a.store.db.ExecContext(ctx, "UPDATE console_totp SET last_counter = ? WHERE username = ? AND last_counter < ?", counter, name, counter)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func totpMatch(seed []byte, code string, now time.Time) int64 {
	if len(code) != 6 {
		return -1
	}
	current := now.Unix() / 30
	for _, step := range []int64{current, current - 1, current + 1} {
		if subtle.ConstantTimeCompare([]byte(totpAt(seed, step)), []byte(code)) == 1 {
			return step
		}
	}
	return -1
}

func totpAt(seed []byte, counter int64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(counter))
	mac := hmac.New(sha1.New, seed)
	mac.Write(b[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 15
	value := binary.BigEndian.Uint32(digest[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", value%1_000_000)
}

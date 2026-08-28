package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"
)

var (
	ErrTermReadPassword = errors.New("password read failed")
	ErrEmptyPassword    = errors.New("empty password")
	ErrBadPassword      = errors.New("bad password or corrupted data")
	ErrDecryptFailed    = errors.New("decrypt failed")
	ErrEncryptFailed    = errors.New("encrypt failed")
	ErrDecryptTooShort  = errors.New("data too short")
)

const (
	DefaultTermPasswordPrompt = "🔐 Enter password: "
)

// Decrypt an encrypted string with a password
// - from term stdin (hidden input)
func Decrypt(encrypted string) (string, error) {
	var zero string

	password, err := TermReadPassword(DefaultTermPasswordPrompt)
	if err != nil {
		return zero, err
	}

	return DecryptWith(encrypted, password)
}

// DecryptWith an encrypted string using a given password
func DecryptWith(encrypted, password string) (string, error) {
	var zero string

	password = strings.TrimSpace(password)
	if password == "" {
		return zero, fmt.Errorf("%w: %w", ErrDecryptFailed, ErrEmptyPassword)
	}

	decrypted, err := decrypt(encrypted, password)
	if err != nil {
		return zero, fmt.Errorf("%w: %w", ErrDecryptFailed, err)
	}

	return decrypted, nil
}

// EncryptWith a plaintext string with a given password
func EncryptWith(plaintext, password string) (string, error) {
	var zero string

	password = strings.TrimSpace(password)
	if password == "" {
		return zero, fmt.Errorf("%w: %w", ErrEncryptFailed, ErrEmptyPassword)
	}

	key := sha256.Sum256([]byte(password))

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return zero, fmt.Errorf("%w: %w", ErrEncryptFailed, err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return zero, fmt.Errorf("%w: %w", ErrEncryptFailed, err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return zero, fmt.Errorf("%w: %w", ErrEncryptFailed, err)
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)

	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Encrypt a plaintext string with a password
// - from term stdin (hidden input)
func Encrypt(plaintext string) (string, error) {
	var zero string

	password, err := TermReadPassword(DefaultTermPasswordPrompt)
	if err != nil {
		return zero, err
	}

	return EncryptWith(plaintext, password)
}

// TermReadPassword reads a password on a terminal stdin (hidden input)
func TermReadPassword(prompt string) (string, error) {
	var zero string

	fmt.Fprint(os.Stderr, or(prompt, DefaultTermPasswordPrompt))
	bytes, err := term.ReadPassword(int(os.Stdin.Fd()))
	if err != nil {
		return zero, fmt.Errorf("%w: %w", ErrTermReadPassword, err)
	}
	fmt.Fprintln(os.Stderr)

	return strings.TrimSpace(string(bytes)), nil
}

func decrypt(encrypted, password string) (string, error) {
	var zero string

	key := sha256.Sum256([]byte(password))

	data, err := base64.StdEncoding.DecodeString(encrypted)
	if err != nil {
		return zero, err
	}

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return zero, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return zero, err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return zero, ErrDecryptTooShort
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return zero, ErrBadPassword
	}

	return string(plaintext), nil
}

// or returns first non zero value
func or[T comparable](values ...T) T {
	var zero T
	for _, value := range values {
		if value != zero {
			return value
		}
	}

	panic("or sentinel: no proper default given")
}

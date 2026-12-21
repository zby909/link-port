package credential

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

const (
	keychainService        = "top.linkport.desk.device"
	keychainLabel          = "LinkPort-Device"
	securityBinaryPath     = "/usr/bin/security"
	keychainCmdTimeout     = 10 * time.Second
	errSecItemNotFoundExit = 44
	maxKeychainClearLoops  = 8
)

type securityRunner interface {
	Run(ctx context.Context, stdin []byte, args ...string) (stdout, stderr []byte, exitCode int, err error)
}

// keychainStore persists a ProtectedDevice inside the current user's macOS Keychain
// via /usr/bin/security. Secrets are written exclusively over stdin ("security -i"
// with "-X <hex>") so they never appear in process argv, environment variables, or
// plaintext files. Like Windows current-user DPAPI, isolation is scoped to the
// current OS user account (other processes running as the same macOS user while
// the login keychain is unlocked can invoke /usr/bin/security to read items).
type keychainStore struct {
	service      string
	account      string
	keychainPath string // optional explicit keychain file (used by isolated tests)
	runner       securityRunner
}

func newKeychainStore(path string, runner securityRunner) Store {
	if path == "" || runner == nil {
		return memoryOnlyStore{}
	}
	return &keychainStore{
		service: keychainService,
		account: keychainAccountForPath(path),
		runner:  runner,
	}
}

func keychainAccountForPath(path string) string {
	clean := filepath.Clean(path)
	if abs, err := filepath.Abs(clean); err == nil && abs != "" {
		clean = filepath.Clean(abs)
	}
	sum := sha256.Sum256([]byte(clean))
	return "dev-" + hex.EncodeToString(sum[:12])
}

func (s *keychainStore) Supported() bool { return true }

func (s *keychainStore) Save(dev ProtectedDevice) error {
	if dev.PortalOrigin == "" || dev.Account == "" || dev.DeviceID == "" || dev.DeviceToken == "" {
		return errors.New("设备凭据字段不完整")
	}
	dev.Version = CurrentVersion

	hexPayload, err := encodeKeychainPayload(dev)
	if err != nil {
		return err
	}
	defer zeroBytes(hexPayload)

	cmdLine, err := buildKeychainAddLine(s.service, s.account, hexPayload, s.keychainPath)
	if err != nil {
		return err
	}
	defer zeroBytes(cmdLine)

	ctx, cancel := context.WithTimeout(context.Background(), keychainCmdTimeout)
	defer cancel()

	// Use "security -i" with stdin so no secret ever appears in process argv.
	stdout, stderr, _, runErr := s.runner.Run(ctx, cmdLine, "-i")
	defer zeroBytes(stdout)
	if runErr != nil {
		return &WriteError{
			Uncertain: true,
			Err:       fmt.Errorf("macOS 钥匙串保存凭据失败：%s", sanitizeSecurityError(runErr, stderr, hexPayload)),
		}
	}
	// "security -i" can exit 0 on EOF even when an interactive command fails and
	// prints an error to stderr. Reject any non-empty stderr and verify readback.
	if len(bytes.TrimSpace(stderr)) > 0 {
		return &WriteError{
			Uncertain: true,
			Err:       fmt.Errorf("macOS 钥匙串保存凭据失败：%s", sanitizeSecurityError(nil, stderr, hexPayload)),
		}
	}

	got, err := s.Load()
	if err != nil {
		return &WriteError{
			Uncertain: true,
			Err:       fmt.Errorf("macOS 钥匙串写入后回读校验失败：%w", err),
		}
	}
	if !devicesEqualConstantTime(got, dev) {
		return &WriteError{
			Uncertain: true,
			Err:       errors.New("macOS 钥匙串写入后回读校验不一致"),
		}
	}
	return nil
}

func (s *keychainStore) Load() (ProtectedDevice, error) {
	args := []string{"find-generic-password", "-s", s.service, "-a", s.account, "-w"}
	if s.keychainPath != "" {
		args = append(args, s.keychainPath)
	}
	ctx, cancel := context.WithTimeout(context.Background(), keychainCmdTimeout)
	defer cancel()

	stdout, stderr, exitCode, err := s.runner.Run(ctx, nil, args...)
	defer zeroBytes(stdout)
	if isKeychainNotFound(exitCode, stderr) {
		return ProtectedDevice{}, ErrNotFound
	}
	if err != nil {
		return ProtectedDevice{}, fmt.Errorf("macOS 钥匙串读取凭据失败：%s", sanitizeSecurityError(err, stderr, nil))
	}
	return decodeKeychainPayload(stdout)
}

func (s *keychainStore) Clear() error {
	args := []string{"delete-generic-password", "-s", s.service, "-a", s.account}
	if s.keychainPath != "" {
		args = append(args, s.keychainPath)
	}
	for i := 0; i < maxKeychainClearLoops; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), keychainCmdTimeout)
		stdout, stderr, exitCode, err := s.runner.Run(ctx, nil, args...)
		cancel()
		zeroBytes(stdout)
		if isKeychainNotFound(exitCode, stderr) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("macOS 钥匙串清理凭据失败：%s", sanitizeSecurityError(err, stderr, nil))
		}
	}
	return errors.New("macOS 钥匙串清理凭据失败：检测到过多重复条目")
}

func encodeKeychainPayload(dev ProtectedDevice) ([]byte, error) {
	if dev.PortalOrigin == "" || dev.Account == "" || dev.DeviceID == "" || dev.DeviceToken == "" {
		return nil, errors.New("设备凭据字段不完整")
	}
	dev.Version = CurrentVersion
	plain, err := json.Marshal(dev)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(plain)

	b64 := make([]byte, base64.RawStdEncoding.EncodedLen(len(plain)))
	base64.RawStdEncoding.Encode(b64, plain)
	defer zeroBytes(b64)

	hexPayload := make([]byte, hex.EncodedLen(len(b64)))
	hex.Encode(hexPayload, b64)
	return hexPayload, nil
}

func decodeKeychainPayload(raw []byte) (ProtectedDevice, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ProtectedDevice{}, ErrNotFound
	}

	b64Bytes := trimmed
	var decodedHex []byte
	// Base64 of a JSON object always starts with "ey" ('y' is non-hex), so an
	// even-length pure-hex output unambiguously indicates hex-encoded ASCII bytes.
	if isEvenHexBytes(trimmed) {
		decodedHex = make([]byte, hex.DecodedLen(len(trimmed)))
		n, err := hex.Decode(decodedHex, trimmed)
		if err != nil {
			zeroBytes(decodedHex)
			return ProtectedDevice{}, errors.New("设备凭据格式无效")
		}
		defer zeroBytes(decodedHex)
		b64Bytes = bytes.TrimSpace(decodedHex[:n])
	}

	plain := make([]byte, base64.RawStdEncoding.DecodedLen(len(b64Bytes)))
	n, err := base64.RawStdEncoding.Decode(plain, b64Bytes)
	defer zeroBytes(plain)
	if err != nil {
		return ProtectedDevice{}, errors.New("设备凭据格式无效")
	}

	var dev ProtectedDevice
	if err := json.Unmarshal(plain[:n], &dev); err != nil {
		return ProtectedDevice{}, errors.New("设备凭据格式无效")
	}
	if dev.Version != CurrentVersion || dev.PortalOrigin == "" || dev.Account == "" || dev.DeviceID == "" || dev.DeviceToken == "" {
		return ProtectedDevice{}, errors.New("设备凭据格式无效")
	}
	return dev, nil
}

func buildKeychainAddLine(service, account string, hexPayload []byte, keychainPath string) ([]byte, error) {
	if !isSafeSecurityToken(service) || !isSafeSecurityToken(account) {
		return nil, errors.New("钥匙串标识非法")
	}
	if len(hexPayload) == 0 || !isLowerHexBytes(hexPayload) {
		return nil, errors.New("钥匙串凭据编码非法")
	}
	var quotedPath []byte
	if keychainPath != "" {
		var err error
		quotedPath, err = quoteSecurityInteractiveArg(keychainPath)
		if err != nil {
			return nil, err
		}
	}
	// Intentionally omit -A and -T: with no explicit access flags, SecurityTool
	// creates new items with the default ACL (trusting only the creator binary,
	// /usr/bin/security), and on -U updates it modifies content in-place without
	// calling SecKeychainItemSetAccess (which triggers a blocking GUI ACL prompt).
	prefix := "add-generic-password -U -s " + service + " -a " + account + " -l " + keychainLabel + " -X "
	buf := make([]byte, 0, len(prefix)+len(hexPayload)+len(quotedPath)+2)
	buf = append(buf, prefix...)
	buf = append(buf, hexPayload...)
	if len(quotedPath) > 0 {
		buf = append(buf, ' ')
		buf = append(buf, quotedPath...)
	}
	buf = append(buf, '\n')
	return buf, nil
}

func quoteSecurityInteractiveArg(s string) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n\x00") {
		return nil, errors.New("钥匙串路径包含非法控制字符")
	}
	buf := make([]byte, 0, len(s)+4)
	buf = append(buf, '"')
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' || s[i] == '"' {
			buf = append(buf, '\\')
		}
		buf = append(buf, s[i])
	}
	buf = append(buf, '"')
	return buf, nil
}

func isSafeSecurityToken(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isEvenHexBytes(b []byte) bool {
	if len(b) == 0 || len(b)%2 != 0 {
		return false
	}
	for _, c := range b {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isLowerHexBytes(b []byte) bool {
	if len(b) == 0 || len(b)%2 != 0 {
		return false
	}
	for _, c := range b {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func isKeychainNotFound(exitCode int, stderr []byte) bool {
	if exitCode == errSecItemNotFoundExit {
		return true
	}
	// Narrow fallback: strictly match item-not-found wording so missing/broken
	// keychain errors (e.g. exit 50 "The specified keychain could not be found.")
	// are NEVER misclassified as ErrNotFound.
	low := strings.ToLower(string(stderr))
	return strings.Contains(low, "specified item could not be found in the keychain")
}

func devicesEqualConstantTime(a, b ProtectedDevice) bool {
	return a.Version == b.Version &&
		subtle.ConstantTimeCompare([]byte(a.PortalOrigin), []byte(b.PortalOrigin)) == 1 &&
		subtle.ConstantTimeCompare([]byte(a.Account), []byte(b.Account)) == 1 &&
		subtle.ConstantTimeCompare([]byte(a.DeviceID), []byte(b.DeviceID)) == 1 &&
		subtle.ConstantTimeCompare([]byte(a.DeviceToken), []byte(b.DeviceToken)) == 1
}

func sanitizeSecurityError(err error, stderr, secret []byte) string {
	msg := strings.TrimSpace(string(stderr))
	if msg == "" && err != nil {
		msg = err.Error()
	}
	msg = strings.ReplaceAll(msg, "\r", " ")
	msg = strings.ReplaceAll(msg, "\n", " ")
	msg = strings.Join(strings.Fields(msg), " ")
	if len(secret) > 0 {
		if idx := strings.Index(strings.ToLower(msg), strings.ToLower(string(secret))); idx >= 0 {
			msg = "keychain command failed"
		}
	}
	if len(msg) > 180 {
		msg = msg[:180] + "..."
	}
	if msg == "" {
		return "unknown security error"
	}
	return msg
}

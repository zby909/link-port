// Command roster makes an encrypted, credential-free configuration export.
// Restore is only accepted by a new instance with an active admin session.
package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strings"
	"time"

	"linkport/internal/contract"
)

const label = "LinkPort account and service backup v1"

var key, base string

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func ensure(ok bool, msg string) {
	if !ok {
		panic(msg)
	}
}
func read(path string) []byte { b, err := os.ReadFile(path); check(err); return b }
func jsonBytes(in any) []byte { b, e := json.Marshal(in); check(e); return b }
func putNew(path string, data []byte) {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	check(e)
	_, e = f.Write(data)
	check(e)
	check(f.Close())
	ensure(bytes.Equal(data, read(path)), "file mismatch")
}
func digest(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
func aead() cipher.AEAD {
	ensure(len(key) == 64, "unexpected admin key format")
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(label))
	block, e := aes.NewCipher(mac.Sum(nil))
	check(e)
	a, e := cipher.NewGCM(block)
	check(e)
	return a
}
func seal(b []byte) []byte {
	a := aead()
	n := make([]byte, a.NonceSize())
	_, e := rand.Read(n)
	check(e)
	return append([]byte("LPB1"), a.Seal(n, n, b, []byte(label))...)
}
func unseal(path string) []byte {
	b := read(path)
	a := aead()
	sz := a.NonceSize()
	ensure(len(b) > 4+sz && string(b[:4]) == "LPB1", "bad backup format")
	raw, e := a.Open(nil, b[4:4+sz], b[4+sz:], []byte(label))
	check(e)
	return raw
}

var client *http.Client

func post(action string, in any, out any) {
	r, e := http.NewRequest("POST", base+"/api/"+action, bytes.NewReader(jsonBytes(in)))
	check(e)
	r.Header.Set("X-LinkPort", "1")
	r.Header.Set("Content-Type", "application/json")
	res, e := client.Do(r)
	check(e)
	defer res.Body.Close()
	ensure(res.StatusCode == 200, action+": "+res.Status)
	body, e := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	check(e)
	ensure(json.Valid(body), action+" unrecognized response")
	if out != nil {
		check(json.Unmarshal(body, out))
	}
}
func admin() {
	jar, _ := cookiejar.New(nil)
	client = &http.Client{Jar: jar, Timeout: 18 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	post("login", map[string]string{"name": "admin", "password": key}, nil)
}

func fetch() contract.Status {
	var state contract.Status
	post("state", struct{}{}, &state)
	ensure(state.Me.Name == "admin", "not an administrator")
	return state
}

// Keep device identities and other live state out of backups and requests
// to older portals, including when restoring an existing archive.
func stripServiceRuntime(services []contract.Service) {
	for i := range services {
		v := &services[i]
		v.Active = false
		v.Online = false
		v.Updated = 0
		v.Domain = ""
		v.URL = ""
		v.OwnerHandle = ""
		v.PublisherDeviceID = ""
		v.PublisherDeviceName = ""
	}
}

func main() {
	var keyFile, archive, codes string
	flag.StringVar(&keyFile, "key-file", "", "administrator key file")
	flag.StringVar(&base, "url", contract.ControlURL, "HTTPS portal origin")
	flag.StringVar(&archive, "archive", "", "LPB1 encrypted roster file")
	flag.StringVar(&codes, "out", "", "new private invitation file (restore only)")
	flag.Parse()
	normalized, err := contract.ValidatePortalURL(base, false)
	ensure(err == nil, "HTTPS origin required")
	base = normalized
	ensure(keyFile != "" && archive != "" && flag.NArg() == 1, "usage: roster -key-file KEY -archive FILE [-out CODES] save|restore")
	key = strings.TrimSpace(string(read(keyFile)))
	ensure(len(key) == 64, "invalid administrator key length")
	admin()
	defer post("logout", struct{}{}, nil)
	s := fetch()
	switch flag.Arg(0) {
	case "save":
		s.Devices = nil
		stripServiceRuntime(s.Services)
		for _, m := range s.Members {
			ensure(m.Expires == 0, "pending/unactivated member "+m.Name+" must activate or be revoked before backup")
		}
		raw := jsonBytes(s)
		ensure(len(raw) <= 2<<20, "backup exceeds 2 MiB restore limit")
		putNew(archive, seal(raw))
		ensure(bytes.Equal(unseal(archive), raw), "verification failed")
		fmt.Printf("Verified encrypted backup (%d members, %d services).\n", len(s.Members), len(s.Services))
	case "restore":
		ensure(len(s.Members) == 0 && len(s.Services) == 0 && len(s.History) == 1, "refuse to overwrite existing state")
		ensure(codes != "", "-out required")
		var old contract.Status
		check(json.Unmarshal(unseal(archive), &old))
		ensure(old.Me.Name == "admin" && len(old.Members) > 0, "unexpected backup")
		input := contract.Roster{Members: old.Members, Services: old.Services, History: old.History, Invitations: make(map[string]string)}
		var private strings.Builder
		fmt.Fprintf(&private, "LinkPort %s  重新激活\n\n请仅将对应成员的激活信息私下发给本人。\n打开 %s/ 或新版桌面端，点击「接受邀请 / 重置密码」，输入原成员邮箱、下方一次性邀请码，并设置至少 12 位密码。\n邀请码自后台恢复时起 24 小时内有效，用后立即失效。\n\n", contract.Version, base)
		for _, m := range input.Members {
			ensure(m.Expires == 0, "pending member requires separate handling")
			nonce := make([]byte, 24)
			_, e := rand.Read(nonce)
			check(e)
			code := hex.EncodeToString(nonce)
			input.Invitations[m.Name] = digest([]byte(code))
			fmt.Fprintf(&private, "成员邮箱  %s\n一次性邀请码\n%s\n\n", m.Name, code)
		}
		stripServiceRuntime(input.Services)
		putNew(codes, []byte(private.String()))
		var totals struct{ Members, Services int }
		post("restore", input, &totals)
		ensure(totals.Members == len(input.Members) && totals.Services == len(input.Services), "restore response mismatch")
		now := fetch()
		ensure(len(now.Members) == totals.Members && len(now.Services) == totals.Services, "restored counts differ")
		fmt.Printf("Verified %d pending member(s), %d service(s)\n", totals.Members, totals.Services)
		for _, m := range now.Members {
			fmt.Println("Invitation expires", time.Unix(m.Expires, 0).UTC().Format(time.RFC3339))
		}
	default:
		panic("use save or restore")
	}
}

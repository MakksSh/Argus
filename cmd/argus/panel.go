package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/MakksSh/Argus/internal/core"
	"github.com/MakksSh/Argus/web"
	"golang.org/x/crypto/bcrypt"
)

func webPassword(root string) error {
	info, e := os.Stdin.Stat()
	if e != nil || info.Mode()&os.ModeCharDevice != 0 || info.Mode().IsRegular() && info.Mode().Perm()&0077 != 0 {
		return errors.New("read password from a private file or pipe, not a terminal")
	}
	b, e := io.ReadAll(io.LimitReader(os.Stdin, 75))
	defer clear(b)
	b = bytes.TrimSuffix(bytes.TrimSuffix(b, []byte("\n")), []byte("\r"))
	if e != nil || len(b) < 12 || len(b) > 72 || !utf8.Valid(b) || bytes.ContainsAny(b, "\r\n\x00") {
		return errors.New("expected one UTF-8 password of 12 to 72 bytes")
	}
	hash, e := bcrypt.GenerateFromPassword(b, 12)
	if e != nil {
		return errors.New("cannot hash password")
	}
	repo, e := core.Open(root)
	if e != nil {
		return e
	}
	return repo.SetPasswordHash(string(hash))
}

type session struct {
	csrf    string
	expires time.Time
}
type panel struct {
	root, host, hash string
	assets           http.Handler
	writer           sync.Mutex // shared by HTTP and Unix transport for the entire operation
	auth             sync.Mutex
	sessions         map[string]session
	attempts         int
	reset            time.Time
	check, lastError string
}

func (p *panel) start(onFailure func()) (func(), error) {
	repo, e := core.Open(p.root)
	if e != nil {
		return nil, e
	}
	secrets, e := repo.Secrets()
	if e != nil {
		return nil, e
	}
	addr := os.Getenv("ARGUS_WEB")
	if addr == "off" || secrets.PasswordHash == "" && addr == "" {
		return func() {}, nil
	}
	if os.Geteuid() == 0 {
		return nil, errors.New("web requires an unprivileged service account")
	}
	if _, e = bcrypt.Cost([]byte(secrets.PasswordHash)); e != nil {
		return nil, errors.New("configure web-password locally before enabling HTTP")
	}
	if addr == "" {
		cfg, e := repo.Settings()
		if e != nil {
			return nil, e
		}
		addr = cfg.WebListen
	}
	ap, e := netip.ParseAddrPort(addr)
	if e != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 {
		return nil, errors.New("ARGUS_WEB requires a loopback IP and port")
	}
	ln, e := net.Listen("tcp", ap.String())
	if e != nil {
		return nil, e
	}
	p.host = ln.Addr().String()
	p.hash = secrets.PasswordHash
	p.assets = web.Assets()
	p.sessions = make(map[string]session)
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, WriteTimeout: 5 * time.Minute, MaxHeaderBytes: 16384, ErrorLog: log.New(io.Discard, "", 0)}
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			onFailure()
		}
	}()
	return func() { _ = srv.Shutdown(context.Background()) }, nil
}
func respond(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func problem(w http.ResponseWriter, code int, msg string) {
	respond(w, code, map[string]string{"error": msg})
}
func token() string { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func body(w http.ResponseWriter, r *http.Request, v any, size int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, size))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && dec.Decode(new(any)) == io.EOF
}
func (p *panel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r.Host != p.host || r.URL.RawQuery != "" || r.URL.RawPath != "" {
		problem(w, 403, "Недопустимый адрес")
		return
	}
	path := r.URL.Path
	if r.Method == "GET" && (path == "/" || strings.HasPrefix(path, "/assets/") && !strings.HasSuffix(path, "/")) {
		p.assets.ServeHTTP(w, r)
		return
	}
	path, ok := strings.CutPrefix(path, "/api/v1/")
	if !ok {
		problem(w, 404, "Не найдено")
		return
	}
	if r.Method != "GET" {
		scheme := "http://"
		if r.TLS != nil {
			scheme = "https://"
		}
		if r.Header.Get("Origin") != scheme+p.host || strings.TrimSpace(strings.SplitN(r.Header.Get("Content-Type"), ";", 2)[0]) != "application/json" {
			problem(w, 403, "Требуется запрос из панели Argus")
			return
		}
	}
	if path == "login" && r.Method == "POST" {
		p.login(w, r)
		return
	}
	cookie, e := r.Cookie("argus_session")
	if e != nil {
		problem(w, 401, "Требуется вход")
		return
	}
	p.auth.Lock()
	s, ok := p.sessions[cookie.Value]
	p.auth.Unlock()
	if !ok || time.Now().After(s.expires) {
		problem(w, 401, "Сессия истекла")
		return
	}
	if r.Method != "GET" && r.Header.Get("X-CSRF-Token") != s.csrf {
		problem(w, 403, "Обновите страницу")
		return
	}
	if path == "logout" && r.Method == "POST" {
		p.auth.Lock()
		delete(p.sessions, cookie.Value)
		p.auth.Unlock()
		setCookie(w, r, "", -1)
		respond(w, 200, struct{}{})
		return
	}
	var input change
	if r.Method != "GET" && !body(w, r, &input, 6<<20) {
		problem(w, 400, "Проверьте размер и формат данных")
		return
	}
	if !p.writer.TryLock() {
		problem(w, 503, "Выполняется другая операция. Обновите статус позже.")
		return
	}
	defer p.writer.Unlock()
	p.auth.Lock()
	_, valid := p.sessions[cookie.Value]
	p.auth.Unlock()
	if !valid || time.Now().After(s.expires) {
		problem(w, 401, "Сессия истекла")
		return
	}
	p.operation(w, r.Method, path, s.csrf, input)
}
func setCookie(w http.ResponseWriter, r *http.Request, id string, age int) {
	http.SetCookie(w, &http.Cookie{Name: "argus_session", Value: id, Path: "/api/v1", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: age})
}
func (p *panel) login(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Password string `json:"password"`
	}
	if !body(w, r, &input, 1024) {
		problem(w, 400, "Проверьте формат")
		return
	}
	p.auth.Lock()
	defer p.auth.Unlock()
	now := time.Now()
	if now.After(p.reset) {
		p.reset = now.Add(time.Minute)
		p.attempts = 0
	}
	if p.attempts >= 5 {
		problem(w, 429, "Подождите минуту перед повторным входом")
		return
	}
	p.attempts++
	if len(input.Password) > 72 || bcrypt.CompareHashAndPassword([]byte(p.hash), []byte(input.Password)) != nil {
		problem(w, 401, "Неверный пароль")
		return
	}
	p.attempts = 0
	for k, v := range p.sessions {
		if now.After(v.expires) || len(p.sessions) >= 16 {
			delete(p.sessions, k)
		}
	}
	id := token()
	s := session{token(), now.Add(8 * time.Hour)}
	p.sessions[id] = s
	setCookie(w, r, id, 28800)
	respond(w, 200, map[string]string{"csrf": s.csrf})
}

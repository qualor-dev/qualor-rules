package session

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"time"

	ginsessions "github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	"github.com/gin-contrib/sessions/memstore"
	"github.com/gin-contrib/sessions/postgres"
	"github.com/gin-contrib/sessions/redis"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/sessions"
	"github.com/labstack/echo/v4"
	echov5 "github.com/labstack/echo/v5"

	othersessions "example.com/other/sessions"
	"example.com/session/store"
)

type Config struct {
	SecureCookies bool
}

var cfg Config

func newToken() string { return "token" }

// net/http: a cookie literal handed to http.SetCookie. Secure keeps the cookie off plain HTTP,
// HttpOnly keeps it away from scripts (OWASP Session Management Cheat Sheet).
func Login(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: newToken(), Path: "/"})
}

func LoginHTTPOnly(w http.ResponseWriter, r *http.Request) {
	// HttpOnly without Secure: the cookie still travels over plain HTTP.
	// ruleid: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: newToken(), HttpOnly: true})
}

func LoginSecure(w http.ResponseWriter, r *http.Request) {
	// Secure without HttpOnly: scripts on the page can read the cookie.
	// ruleid: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: newToken(), Secure: true, SameSite: http.SameSiteLaxMode})
}

func LoginExplicitFalse(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    newToken(),
		Secure:   false,
		HttpOnly: true,
	})
	// ruleid: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "remember", Value: newToken(), Secure: true, HttpOnly: false})
}

// The cookie built first, in a variable.
func Preferences(w http.ResponseWriter, r *http.Request) {
	c := &http.Cookie{Name: "theme", Value: "dark", MaxAge: 3600}
	// ruleid: go.insecure-cookie
	http.SetCookie(w, c)
}

func PreferencesValue(w http.ResponseWriter, r *http.Request) {
	c := http.Cookie{Name: "theme", Value: "dark", HttpOnly: true}
	// ruleid: go.insecure-cookie
	http.SetCookie(w, &c)
}

func PreferencesAssigned(w http.ResponseWriter, r *http.Request) {
	var c *http.Cookie
	c = &http.Cookie{Name: "theme", Value: "dark", Secure: true}
	// ruleid: go.insecure-cookie
	http.SetCookie(w, c)
}

func Fields(w http.ResponseWriter, r *http.Request) {
	c := new(http.Cookie)
	c.Name = "id"
	c.Value = newToken()
	c.HttpOnly = true
	// ruleid: go.insecure-cookie
	http.SetCookie(w, c)
}

func FieldsVar(w http.ResponseWriter, r *http.Request) {
	var c http.Cookie
	c.Name = "id"
	c.Value = newToken()
	c.Secure = true
	// ruleid: go.insecure-cookie
	http.SetCookie(w, &c)
}

// One flag set on the variable is not enough: the other one is still missing.
func OneFlagLater(w http.ResponseWriter, r *http.Request) {
	c := &http.Cookie{Name: "id", Value: newToken()}
	c.Secure = true
	// ruleid: go.insecure-cookie
	http.SetCookie(w, c)
}

// Both flags set: safe.
func Safe(w http.ResponseWriter, r *http.Request) {
	// ok: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: newToken(), Path: "/", Secure: true, HttpOnly: true})
	// ok: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    newToken(),
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteStrictMode,
	})
	c := &http.Cookie{Name: "id", Value: newToken(), Secure: true, HttpOnly: true}
	// ok: go.insecure-cookie
	http.SetCookie(w, c)
	v := http.Cookie{Name: "id", Value: newToken(), Secure: true, HttpOnly: true}
	// ok: go.insecure-cookie
	http.SetCookie(w, &v)
}

// The flags set on the variable after the literal, before http.SetCookie.
func SafeLater(w http.ResponseWriter, r *http.Request) {
	c := &http.Cookie{Name: "id", Value: newToken()}
	c.Secure = true
	c.HttpOnly = true
	// ok: go.insecure-cookie
	http.SetCookie(w, c)
	n := new(http.Cookie)
	n.Name = "id"
	n.Value = newToken()
	n.HttpOnly = true
	n.Secure = true
	// ok: go.insecure-cookie
	http.SetCookie(w, n)
	var d http.Cookie
	d.Name = "id"
	d.Secure, d.HttpOnly = true, true
	// ok: go.insecure-cookie
	http.SetCookie(w, &d)
}

// A flag decided by configuration or by the request (HTTPS in production, HTTP on a developer's
// machine): set, so the setting is reviewed where it is decided, not here.
func Configured(w http.ResponseWriter, r *http.Request) {
	// ok: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: newToken(), Secure: cfg.SecureCookies, HttpOnly: true})
	// ok: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: newToken(), Secure: r.TLS != nil, HttpOnly: true})
	c := &http.Cookie{Name: "session", Value: newToken(), HttpOnly: true}
	if r.TLS != nil {
		c.Secure = true
	}
	// ok: go.insecure-cookie
	http.SetCookie(w, c)
}

// The flag decided in an else branch, an else-if, a switch case or default, or a loop.
func Decided(w http.ResponseWriter, r *http.Request, env string) {
	a := &http.Cookie{Name: "session", Value: newToken(), HttpOnly: true}
	if env == "dev" {
		a.Path = "/"
	} else {
		a.Secure = true
	}
	// ok: go.insecure-cookie
	http.SetCookie(w, a)
	b := &http.Cookie{Name: "session", Value: newToken(), Secure: true}
	if env == "dev" {
		b.Path = "/"
	} else if env == "prod" {
		b.HttpOnly = true
	}
	// ok: go.insecure-cookie
	http.SetCookie(w, b)
	c := &http.Cookie{Name: "session", Value: newToken(), HttpOnly: true}
	switch env {
	case "dev":
		c.Path = "/"
	case "prod":
		c.Secure = true
	}
	// ok: go.insecure-cookie
	http.SetCookie(w, c)
	var d http.Cookie
	d.Name = "session"
	switch {
	case env == "dev":
		d.Path = "/"
	default:
		d.Secure, d.HttpOnly = true, true
	}
	// ok: go.insecure-cookie
	http.SetCookie(w, &d)
	e := new(http.Cookie)
	for _, opt := range []string{"secure", "httponly"} {
		if opt == "secure" {
			e.Secure = true
		} else {
			e.HttpOnly = true
		}
	}
	// ok: go.insecure-cookie
	http.SetCookie(w, e)
	// A switch that never sets the flag.
	f := &http.Cookie{Name: "session", Value: newToken(), HttpOnly: true}
	switch env {
	case "dev":
		f.Path = "/"
	}
	// ruleid: go.insecure-cookie
	http.SetCookie(w, f)
	// A flag set only after the cookie was sent.
	g := &http.Cookie{Name: "session", Value: newToken(), HttpOnly: true}
	// ruleid: go.insecure-cookie
	http.SetCookie(w, g)
	g.Secure = true
}

// A cookie that deletes itself (MaxAge < 0 is "delete cookie now", net/http) holds nothing to
// protect, and neither does one that expired at the epoch.
func Logout(w http.ResponseWriter, r *http.Request) {
	// ok: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", Path: "/", MaxAge: -1})
	// ok: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Path: "/", Expires: time.Unix(0, 0)})
	c := &http.Cookie{Name: "remember", Path: "/"}
	c.MaxAge = -1
	// ok: go.insecure-cookie
	http.SetCookie(w, c)
	// A later expiry is not a deletion.
	// ruleid: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: newToken(), Expires: time.Now().Add(24 * time.Hour)})
}

// A deletion on one path only: the other path sets a live cookie without the flags.
func MaybeLogout(w http.ResponseWriter, r *http.Request, keep bool, action string) {
	c := &http.Cookie{Name: "session", Value: newToken()}
	if !keep {
		c.MaxAge = -1
	}
	// ruleid: go.insecure-cookie
	http.SetCookie(w, c)
	var d http.Cookie
	d.Name = "session"
	d.Value = newToken()
	switch action {
	case "logout":
		d.MaxAge = -1
	}
	// ruleid: go.insecure-cookie
	http.SetCookie(w, &d)
}

// Look-alikes: cookies a client sends, a cookie jar, and SetCookie of other types.
type recorder struct{}

func (recorder) SetCookie(c *http.Cookie) {}

type legacySession struct{}

func (*legacySession) SetCookie(name, value string, maxAge int, path, domain string, secure, httpOnly bool) {
}

func LookAlikes(w http.ResponseWriter, r *http.Request) error {
	req, err := http.NewRequest(http.MethodGet, "https://api.example.com/items", nil)
	if err != nil {
		return err
	}
	// A cookie a client sends: Secure and HttpOnly are response attributes.
	// ok: go.insecure-cookie
	req.AddCookie(&http.Cookie{Name: "session", Value: newToken()})
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse("https://api.example.com/")
	// ok: go.insecure-cookie
	jar.SetCookies(u, []*http.Cookie{{Name: "session", Value: newToken()}})
	// ok: go.insecure-cookie
	store.SetCookie(w, &store.Cookie{Name: "session", Value: newToken()})
	var rec recorder
	// ok: go.insecure-cookie
	rec.SetCookie(&http.Cookie{Name: "session", Value: newToken()})
	s := &legacySession{}
	// ok: go.insecure-cookie
	s.SetCookie("session", newToken(), 3600, "/", "", false, false)
	return nil
}

// Gin: Context.SetCookie(name, value, maxAge, path, domain, secure, httpOnly) and
// Context.SetCookieData(*http.Cookie).
func GinLogin(c *gin.Context) {
	token := newToken()
	// ruleid: go.insecure-cookie
	c.SetCookie("session", token, 3600, "/", "localhost", false, true)
	// ruleid: go.insecure-cookie
	c.SetCookie("session", token, 3600, "/", "", true, false)
	// ruleid: go.insecure-cookie
	c.SetCookieData(&http.Cookie{Name: "gin_cookie", Value: "test", Path: "/", MaxAge: 3600, Secure: false, HttpOnly: true})
	ck := &http.Cookie{Name: "gin_cookie", Value: "test"}
	// ruleid: go.insecure-cookie
	c.SetCookieData(ck)
	// ruleid: go.insecure-cookie
	http.SetCookie(c.Writer, &http.Cookie{Name: "gin_cookie", Value: "test"})
	// ok: go.insecure-cookie
	c.SetCookie("session", token, 3600, "/", "", true, true)
	// ok: go.insecure-cookie
	c.SetCookie("session", token, 3600, "/", "", cfg.SecureCookies, true)
	// ok: go.insecure-cookie
	c.SetCookieData(&http.Cookie{Name: "gin_cookie", Value: "test", Secure: true, HttpOnly: true})
}

func GinRoutes(r *gin.Engine) {
	r.POST("/logout", func(ctx *gin.Context) {
		// A negative maxAge deletes the cookie.
		// ok: go.insecure-cookie
		ctx.SetCookie("session", "", -1, "/", "", false, false)
		// ruleid: go.insecure-cookie
		ctx.SetCookie("seen", "1", 0, "/", "", false, false)
	})
}

// A safe cookie call nested in the argument of a reported one is not reported itself.
func GinNested(c *gin.Context) {
	// ruleid: go.insecure-cookie
	c.SetCookie("session", func() string {
		// ok: go.insecure-cookie
		http.SetCookie(c.Writer, &http.Cookie{Name: "inner", Secure: true, HttpOnly: true})
		return newToken()
	}(), 3600, "/", "", false, true)
}

// Echo: Context.SetCookie(*http.Cookie), as in the Echo cookie guide.
func EchoWriteCookie(c echo.Context) error {
	cookie := new(http.Cookie)
	cookie.Name = "username"
	cookie.Value = "jon"
	cookie.Expires = time.Now().Add(24 * time.Hour)
	// ruleid: go.insecure-cookie
	c.SetCookie(cookie)
	// ruleid: go.insecure-cookie
	c.SetCookie(&http.Cookie{Name: "lang", Value: "en", HttpOnly: true})
	// ruleid: go.insecure-cookie
	http.SetCookie(c.Response(), &http.Cookie{Name: "lang", Value: "en"})
	return c.String(http.StatusOK, "write a cookie")
}

func EchoSafe(c echo.Context) error {
	cookie := new(http.Cookie)
	cookie.Name = "username"
	cookie.Value = "jon"
	cookie.Secure = true
	cookie.HttpOnly = true
	// ok: go.insecure-cookie
	c.SetCookie(cookie)
	// ok: go.insecure-cookie
	c.SetCookie(&http.Cookie{Name: "lang", Value: "en", Secure: true, HttpOnly: true})
	// ok: go.insecure-cookie
	c.SetCookie(&http.Cookie{Name: "username", MaxAge: -1})
	return c.NoContent(http.StatusOK)
}

// Echo v5: Context is a struct and handlers take *echo.Context (imported here under an alias,
// next to v4).
func EchoV5Login(c *echov5.Context) error {
	// ruleid: go.insecure-cookie
	c.SetCookie(&http.Cookie{Name: "session", Value: newToken()})
	cookie := &http.Cookie{Name: "session", Value: newToken(), HttpOnly: true}
	// ruleid: go.insecure-cookie
	c.SetCookie(cookie)
	// ok: go.insecure-cookie
	c.SetCookie(&http.Cookie{Name: "session", Value: newToken(), Secure: true, HttpOnly: true})
	return nil
}

// A helper of the same file that returns the cookie literal (*http.Cookie or http.Cookie): its
// flags are read from the literal it returns.
func newSessionCookie(token string) *http.Cookie {
	return &http.Cookie{Name: "session", Value: token, Path: "/"}
}

func themeCookie(theme string) http.Cookie {
	return http.Cookie{Name: "theme", Value: theme, HttpOnly: true}
}

func hardenedCookie(token string) *http.Cookie {
	return &http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: true}
}

func configuredCookie(token string) *http.Cookie {
	return &http.Cookie{Name: "session", Value: token, Secure: cfg.SecureCookies, HttpOnly: cfg.SecureCookies}
}

func expiredCookie(name string) *http.Cookie {
	return &http.Cookie{Name: name, Path: "/", MaxAge: -1}
}

func builtCookie(token string) *http.Cookie {
	c := &http.Cookie{Name: "session", Value: token}
	c.Secure = true
	c.HttpOnly = true
	return c
}

type cookieFactory struct{ path string }

func (f cookieFactory) session(token string) *http.Cookie {
	return &http.Cookie{Name: "session", Value: token, Path: f.path}
}

func (f cookieFactory) hardened(token string) *http.Cookie {
	return &http.Cookie{Name: "session", Value: token, Path: f.path, Secure: true, HttpOnly: true}
}

func Helpers(w http.ResponseWriter, r *http.Request, f cookieFactory) {
	// ruleid: go.insecure-cookie
	http.SetCookie(w, newSessionCookie(newToken()))
	ck := newSessionCookie(newToken())
	// ruleid: go.insecure-cookie
	http.SetCookie(w, ck)
	theme := themeCookie("dark")
	// ruleid: go.insecure-cookie
	http.SetCookie(w, &theme)
	// ruleid: go.insecure-cookie
	http.SetCookie(w, f.session(newToken()))
	viaMethod := f.session(newToken())
	// ruleid: go.insecure-cookie
	http.SetCookie(w, viaMethod)
	partly := newSessionCookie(newToken())
	partly.HttpOnly = true
	// ruleid: go.insecure-cookie
	http.SetCookie(w, partly)
	// ok: go.insecure-cookie
	http.SetCookie(w, hardenedCookie(newToken()))
	// ok: go.insecure-cookie
	http.SetCookie(w, configuredCookie(newToken()))
	// ok: go.insecure-cookie
	http.SetCookie(w, expiredCookie("session"))
	// ok: go.insecure-cookie
	http.SetCookie(w, builtCookie(newToken()))
	// ok: go.insecure-cookie
	http.SetCookie(w, f.hardened(newToken()))
	// Flags set on the helper's cookie before the call, and a deletion.
	later := newSessionCookie(newToken())
	later.Secure = true
	later.HttpOnly = true
	// ok: go.insecure-cookie
	http.SetCookie(w, later)
	themed := themeCookie("light")
	themed.Secure = cfg.SecureCookies
	// ok: go.insecure-cookie
	http.SetCookie(w, &themed)
	gone := newSessionCookie("")
	gone.MaxAge = -1
	// ok: go.insecure-cookie
	http.SetCookie(w, gone)
	// A client-side cookie built by a helper is not set on the response.
	req, _ := http.NewRequest("GET", "https://api.example.com/", nil)
	// ok: go.insecure-cookie
	req.AddCookie(newSessionCookie(newToken()))
}

// A helper declared after the function that uses it.
func RememberMe(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.insecure-cookie
	http.SetCookie(w, rememberCookie(newToken()))
}

func rememberCookie(token string) *http.Cookie {
	return &http.Cookie{
		Name:     "remember",
		Value:    token,
		MaxAge:   30 * 24 * 3600,
		HttpOnly: true,
	}
}

func GinHelpers(c *gin.Context) {
	// ruleid: go.insecure-cookie
	c.SetCookieData(newSessionCookie(newToken()))
	ck := newSessionCookie(newToken())
	// ruleid: go.insecure-cookie
	c.SetCookieData(ck)
	// ok: go.insecure-cookie
	c.SetCookieData(hardenedCookie(newToken()))
}

func EchoHelpers(c echo.Context) error {
	ck := newSessionCookie(newToken())
	// ruleid: go.insecure-cookie
	c.SetCookie(ck)
	// ok: go.insecure-cookie
	c.SetCookie(hardenedCookie(newToken()))
	return nil
}

func EchoV5Helpers(c *echov5.Context) error {
	// ruleid: go.insecure-cookie
	c.SetCookie(newSessionCookie(newToken()))
	return nil
}

// Known limits.

func sessionCookie(token string) *http.Cookie {
	c := &http.Cookie{Name: "session", Value: token}
	return c
}

func cookieOrError(token string) (*http.Cookie, error) {
	return &http.Cookie{Name: "session", Value: token}, nil
}

func Limits(w http.ResponseWriter, r *http.Request) {
	// A cookie built by a function of another file or package is not followed, nor one a helper
	// of this file builds in a variable before returning it.
	// todoruleid: go.insecure-cookie
	http.SetCookie(w, store.NewSessionCookie(newToken()))
	// todoruleid: go.insecure-cookie
	http.SetCookie(w, sessionCookie(newToken()))
	// A helper that returns the cookie with an error is not followed.
	withErr, _ := cookieOrError(newToken())
	// todoruleid: go.insecure-cookie
	http.SetCookie(w, withErr)
	// A Set-Cookie header written by hand is not parsed.
	// todoruleid: go.insecure-cookie
	w.Header().Add("Set-Cookie", "session="+newToken()+"; Path=/")
	// A flag turned off again on the variable is taken as set.
	c := &http.Cookie{Name: "session", Value: newToken(), Secure: true, HttpOnly: true}
	c.Secure = false
	// todoruleid: go.insecure-cookie
	http.SetCookie(w, c)
	// A variable reused for a second cookie keeps what its first literal set (the flags, or a
	// deletion).
	reused := &http.Cookie{Name: "session", Value: newToken(), Secure: true, HttpOnly: true}
	http.SetCookie(w, reused)
	reused = &http.Cookie{Name: "theme", Value: "dark"}
	// todoruleid: go.insecure-cookie
	http.SetCookie(w, reused)
	gone := &http.Cookie{Name: "session", MaxAge: -1}
	http.SetCookie(w, gone)
	gone = &http.Cookie{Name: "session", Value: newToken()}
	// todoruleid: go.insecure-cookie
	http.SetCookie(w, gone)
	// A flag set between two calls with the same variable also covers the first call.
	twice := &http.Cookie{Name: "session", Value: newToken(), HttpOnly: true}
	// todoruleid: go.insecure-cookie
	http.SetCookie(w, twice)
	twice.Secure = true
	http.SetCookie(w, twice)
	// Flags set in a closure defined before the call count as set, even when it runs after it.
	late := &http.Cookie{Name: "session", Value: newToken()}
	apply := func() {
		late.Secure = true
		late.HttpOnly = true
	}
	// todoruleid: go.insecure-cookie
	http.SetCookie(w, late)
	apply()
	// A local variable holding false is taken as a decided value, like a configuration flag.
	secure := false
	// todoruleid: go.insecure-cookie
	http.SetCookie(w, &http.Cookie{Name: "session", Value: newToken(), Secure: secure, HttpOnly: true})
}

func harden(c *http.Cookie) {
	c.Secure = true
	c.HttpOnly = true
}

// Helpers are matched by name: a flagless method of one type makes a same-named method of another
// type, which sets both flags, count as flagless.
type debugJar struct{}

func (debugJar) visitor(id string) *http.Cookie {
	return &http.Cookie{Name: "visitor", Value: id}
}

type liveJar struct{}

func (liveJar) visitor(id string) *http.Cookie {
	return &http.Cookie{Name: "visitor", Value: id, Secure: true, HttpOnly: true}
}

func SameNamedHelpers(w http.ResponseWriter, r *http.Request, jar liveJar) {
	// todook: go.insecure-cookie
	http.SetCookie(w, jar.visitor(newToken()))
}

func GinLimits(c *gin.Context) {
	// Flags set by a helper are not followed.
	ck := &http.Cookie{Name: "session", Value: newToken()}
	harden(ck)
	// todook: go.insecure-cookie
	c.SetCookieData(ck)
	// A cookie deleted with a past expiry other than the epoch, or with a negative MaxAge other
	// than -1, is reported.
	// todook: go.insecure-cookie
	c.SetCookieData(&http.Cookie{Name: "session", Expires: time.Now().Add(-time.Hour)})
	// todook: go.insecure-cookie
	c.SetCookie("session", "", -10, "/", "", false, false)
}

// gorilla/sessions: Options{Secure, HttpOnly}, NewCookieStore (HttpOnly defaults to false; Secure
// also defaulted to false before v1.4), and NewFilesystemStore (both default to false).

// ok: go.insecure-cookie
var gorillaPkgSafe = sessions.NewCookieStore([]byte("auth-key"))

// ok: go.insecure-cookie
var gorillaPkgSafeFields = sessions.NewFilesystemStore("", []byte("auth-key"))

// ruleid: go.insecure-cookie
var gorillaPkgUnsafe = sessions.NewCookieStore([]byte("auth-key"))

// ruleid: go.insecure-cookie
var gorillaPkgHalfConfigured = sessions.NewCookieStore([]byte("auth-key"))

func init() {
	// ok: go.insecure-cookie
	gorillaPkgSafe.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   86400 * 7,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
	gorillaPkgSafeFields.Options.Secure = true
	gorillaPkgSafeFields.Options.HttpOnly = true
	gorillaPkgHalfConfigured.Options.Secure = true
}

func GorillaOptionsUnsafe(key []byte, w http.ResponseWriter, r *http.Request) {
	// ok: go.insecure-cookie
	cs := sessions.NewCookieStore(key)
	// ruleid: go.insecure-cookie
	cs.Options = &sessions.Options{Path: "/", MaxAge: 86400 * 7}
	// ruleid: go.insecure-cookie
	cs.Options = &sessions.Options{Path: "/", HttpOnly: true}
	// ruleid: go.insecure-cookie
	cs.Options = &sessions.Options{Path: "/", Secure: true, SameSite: http.SameSiteLaxMode}
	// ruleid: go.insecure-cookie
	cs.Options = &sessions.Options{Path: "/", Secure: false, HttpOnly: true}
	// ruleid: go.insecure-cookie
	cs.Options = &sessions.Options{Path: "/", Secure: true, HttpOnly: false}

	sess, _ := cs.Get(r, "session-name")
	// ruleid: go.insecure-cookie
	sess.Options = &sessions.Options{Path: "/", MaxAge: 3600}
	_ = sess.Save(r, w)

	// Inside a store struct literal.
	_ = &sessions.CookieStore{
		// ruleid: go.insecure-cookie
		Options: &sessions.Options{Path: "/", MaxAge: 3600},
	}

	// Options built in a variable first.
	// ruleid: go.insecure-cookie
	optsPtr := &sessions.Options{Path: "/", MaxAge: 3600}
	cs.Options = optsPtr
	// ruleid: go.insecure-cookie
	optsVal := sessions.Options{Path: "/", HttpOnly: true}
	cs.Options = &optsVal
	// ruleid: go.insecure-cookie
	optsOneFlag := &sessions.Options{Path: "/"}
	optsOneFlag.Secure = true
	cs.Options = optsOneFlag

	// Partial field assignment on store.Options after literal.
	// ok: go.insecure-cookie
	csPartial := sessions.NewCookieStore(key)
	// ruleid: go.insecure-cookie
	csPartial.Options = &sessions.Options{Path: "/"}
	csPartial.Options.HttpOnly = true

	// new(sessions.Options) and var sessions.Options missing a flag.
	// ruleid: go.insecure-cookie
	optsNew := new(sessions.Options)
	optsNew.Path = "/"
	optsNew.HttpOnly = true
	cs.Options = optsNew

	// ruleid: go.insecure-cookie
	var optsVar sessions.Options
	optsVar.Path = "/"
	optsVar.Secure = true
	cs.Options = &optsVar

	// ruleid: go.insecure-cookie
	var optsVarNoSecure sessions.Options
	optsVarNoSecure.Path = "/"
	optsVarNoSecure.HttpOnly = true
	cs.Options = &optsVarNoSecure
}

func gorillaUnsafeOptionsHelper() *sessions.Options {
	// ruleid: go.insecure-cookie
	return &sessions.Options{Path: "/", MaxAge: 3600}
}

func GorillaFieldAssignmentsUnsafe(key []byte, w http.ResponseWriter, r *http.Request, target *sessions.CookieStore) {
	// ok: go.insecure-cookie
	cs := sessions.NewCookieStore(key)
	// ruleid: go.insecure-cookie
	cs.Options.Secure = false
	cs.Options.HttpOnly = true

	// ok: go.insecure-cookie
	fs := sessions.NewFilesystemStore("", key)
	fs.Options.Secure = true
	// ruleid: go.insecure-cookie
	fs.Options.HttpOnly = false

	sess, _ := target.Get(r, "session-name")
	// ruleid: go.insecure-cookie
	sess.Options.Secure = false
	// ruleid: go.insecure-cookie
	sess.Options.HttpOnly = false
	_ = sess.Save(r, w)

	// ok: go.insecure-cookie
	optsPtr := &sessions.Options{Path: "/", Secure: true, HttpOnly: true}
	// ruleid: go.insecure-cookie
	optsPtr.Secure = false
	target.Options = optsPtr

	// ok: go.insecure-cookie
	optsVal := sessions.Options{Path: "/", Secure: true, HttpOnly: true}
	// ruleid: go.insecure-cookie
	optsVal.HttpOnly = false
	target.Options = &optsVal

	// ok: go.insecure-cookie
	var optsVar sessions.Options
	optsVar.Secure = true
	optsVar.HttpOnly = true
	// ruleid: go.insecure-cookie
	optsVar.Secure = false
	target.Options = &optsVar
}

func GorillaStoresUnsafe(key []byte) (*sessions.CookieStore, *sessions.FilesystemStore) {
	// ruleid: go.insecure-cookie
	s1 := sessions.NewCookieStore(key)
	_ = s1

	// ruleid: go.insecure-cookie
	s2 := sessions.NewCookieStore(key)
	s2.Options.Secure = true

	// ruleid: go.insecure-cookie
	s3 := sessions.NewCookieStore(key)
	s3.Options.HttpOnly = true

	// ruleid: go.insecure-cookie
	f1 := sessions.NewFilesystemStore("", key)
	_ = f1

	// ruleid: go.insecure-cookie
	f2 := sessions.NewFilesystemStore("/tmp", key)
	f2.Options.Secure = true

	// ruleid: go.insecure-cookie
	f3 := sessions.NewFilesystemStore("/tmp", key)
	f3.Options.HttpOnly = true

	// ruleid: go.insecure-cookie
	return sessions.NewCookieStore(key),
		// ruleid: go.insecure-cookie
		sessions.NewFilesystemStore("", key)
}

func GorillaMaybeLogout(w http.ResponseWriter, r *http.Request, cs *sessions.CookieStore, clear bool, action string) {
	sess, _ := cs.Get(r, "session-name")
	// Deletion on one path only leaves a live cookie on the other path.
	// ruleid: go.insecure-cookie
	opts := &sessions.Options{Path: "/"}
	if clear {
		opts.MaxAge = -1
	}
	sess.Options = opts
	_ = sess.Save(r, w)

	// ruleid: go.insecure-cookie
	optsSw := &sessions.Options{Path: "/"}
	switch action {
	case "logout":
		optsSw.MaxAge = -1
	}
	sess.Options = optsSw
	_ = sess.Save(r, w)

	// ruleid: go.insecure-cookie
	optsSwMulti := &sessions.Options{Path: "/"}
	switch action {
	case "logout":
		optsSwMulti.Path = "/"
		optsSwMulti.MaxAge = -1
	}
	sess.Options = optsSwMulti
	_ = sess.Save(r, w)

	// ruleid: go.insecure-cookie
	optsValIf := sessions.Options{Path: "/"}
	if clear {
		optsValIf.MaxAge = -1
	}
	sess.Options = &optsValIf

	// ruleid: go.insecure-cookie
	optsValSw := sessions.Options{Path: "/"}
	switch action {
	case "logout":
		optsValSw.MaxAge = -1
	}
	sess.Options = &optsValSw

	// ruleid: go.insecure-cookie
	optsValSwMulti := sessions.Options{Path: "/"}
	switch action {
	case "logout":
		optsValSwMulti.Path = "/"
		optsValSwMulti.MaxAge = -1
	}
	sess.Options = &optsValSwMulti
}

func GorillaSafe(key []byte, w http.ResponseWriter, r *http.Request, customOpts *sessions.Options) {
	// ok: go.insecure-cookie
	cs1 := sessions.NewCookieStore(key)
	// ok: go.insecure-cookie
	cs1.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   86400 * 7,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}

	// ok: go.insecure-cookie
	cs2 := sessions.NewCookieStore(key)
	cs2.Options.Secure = true
	cs2.Options.HttpOnly = true

	// ok: go.insecure-cookie
	cs3 := sessions.NewCookieStore(key)
	cs3.Options.HttpOnly = true
	cs3.Options.Secure = cfg.SecureCookies

	// ok: go.insecure-cookie
	cs4 := sessions.NewCookieStore(key)
	cs4.Options.Secure, cs4.Options.HttpOnly = true, true

	// ok: go.insecure-cookie
	cs5 := sessions.NewCookieStore(key)
	cs5.Options.HttpOnly, cs5.Options.Secure = true, true

	// ok: go.insecure-cookie
	cs6 := sessions.NewCookieStore(key)
	if r.TLS != nil {
		cs6.Options.Secure = true
	}
	cs6.Options.HttpOnly = true

	// ok: go.insecure-cookie
	cs7 := sessions.NewCookieStore(key)
	cs7.Options = customOpts

	// ok: go.insecure-cookie
	fs1 := sessions.NewFilesystemStore("", key)
	// ok: go.insecure-cookie
	fs1.Options = &sessions.Options{Path: "/", Secure: cfg.SecureCookies, HttpOnly: true}

	// ok: go.insecure-cookie
	fs2 := sessions.NewFilesystemStore("", key)
	fs2.Options.Secure = true
	fs2.Options.HttpOnly = true

	// Flags set after literal on variable or on store.Options.
	// ok: go.insecure-cookie
	opts1 := &sessions.Options{Path: "/"}
	opts1.Secure = true
	opts1.HttpOnly = true
	cs1.Options = opts1

	// ok: go.insecure-cookie
	opts2 := sessions.Options{Path: "/"}
	opts2.HttpOnly = true
	opts2.Secure = r.TLS != nil
	cs1.Options = &opts2

	// ok: go.insecure-cookie
	opts3 := &sessions.Options{Path: "/"}
	opts3.Secure, opts3.HttpOnly = true, true
	cs1.Options = opts3

	// ok: go.insecure-cookie
	opts4 := &sessions.Options{Path: "/"}
	opts4.HttpOnly, opts4.Secure = true, true
	cs1.Options = opts4

	// ok: go.insecure-cookie
	csAfter1 := sessions.NewCookieStore(key)
	// ok: go.insecure-cookie
	csAfter1.Options = &sessions.Options{Path: "/"}
	csAfter1.Options.Secure = true
	csAfter1.Options.HttpOnly = true

	// ok: go.insecure-cookie
	csAfter2 := sessions.NewCookieStore(key)
	// ok: go.insecure-cookie
	csAfter2.Options = &sessions.Options{Path: "/", HttpOnly: true}
	if r.TLS != nil {
		csAfter2.Options.Secure = true
	}

	// ok: go.insecure-cookie
	optsNew := new(sessions.Options)
	optsNew.Secure = true
	optsNew.HttpOnly = true
	cs1.Options = optsNew

	// ok: go.insecure-cookie
	var optsVar sessions.Options
	optsVar.Secure, optsVar.HttpOnly = true, true
	cs1.Options = &optsVar

	// Cookie deletion (MaxAge: -1).
	sessSafe, _ := cs1.Get(r, "session-safe")
	// ok: go.insecure-cookie
	sessSafe.Options = &sessions.Options{Path: "/", Secure: true, HttpOnly: true}
	_ = sessSafe.Save(r, w)

	sess, _ := cs1.Get(r, "session-name")
	// ok: go.insecure-cookie
	sess.Options = &sessions.Options{Path: "/", MaxAge: -1}
	// ok: go.insecure-cookie
	delOpts := &sessions.Options{Path: "/"}
	delOpts.MaxAge = -1
	sess.Options = delOpts
	// ok: go.insecure-cookie
	delOptsVal := sessions.Options{Path: "/"}
	delOptsVal.MaxAge = -1
	sess.Options = &delOptsVal
	sessDelField, _ := cs1.Get(r, "session-del")
	// ok: go.insecure-cookie
	sessDelField.Options = &sessions.Options{Path: "/"}
	sessDelField.Options.MaxAge = -1
	// ok: go.insecure-cookie
	delNew := new(sessions.Options)
	delNew.MaxAge = -1
	sess.Options = delNew
	// ok: go.insecure-cookie
	var delVar sessions.Options
	delVar.MaxAge = -1
	sess.Options = &delVar
	sessDelFlag, _ := cs1.Get(r, "session-del-flag")
	sessDelFlag.Options.MaxAge = -1
	// ok: go.insecure-cookie
	sessDelFlag.Options.Secure = false
	// ok: go.insecure-cookie
	sessDelFlag.Options.HttpOnly = false
	_ = sessDelFlag.Save(r, w)

	sessDelAfter1, _ := cs1.Get(r, "session-del-after-1")
	// ok: go.insecure-cookie
	sessDelAfter1.Options.Secure = false
	sessDelAfter1.Options.MaxAge = -1
	_ = sessDelAfter1.Save(r, w)

	sessDelAfter2, _ := cs1.Get(r, "session-del-after-2")
	// ok: go.insecure-cookie
	sessDelAfter2.Options.HttpOnly = false
	sessDelAfter2.Options.MaxAge = -1
	_ = sessDelAfter2.Save(r, w)

	// ok: go.insecure-cookie
	delOptsFlag := &sessions.Options{Path: "/"}
	delOptsFlag.MaxAge = -1
	// ok: go.insecure-cookie
	delOptsFlag.Secure = false
	sess.Options = delOptsFlag

	// Look-alikes of another package.
	// ok: go.insecure-cookie
	otherOpt := &store.Options{Path: "/"}
	// ok: go.insecure-cookie
	otherOpt.HttpOnly = false
	// ok: go.insecure-cookie
	_ = store.NewCookieStore(key)
	// ok: go.insecure-cookie
	_ = store.NewFilesystemStore("", key)
}

func hardenGorillaStore(s *sessions.CookieStore) {
	s.Options.Secure = true
	s.Options.HttpOnly = true
}

type unrelatedClient struct {
	Options struct {
		Secure   bool
		HttpOnly bool
	}
}

func GorillaLimits(key []byte, client *unrelatedClient) {
	// A local variable holding false is taken as a decided value.
	secure := false
	// ok: go.insecure-cookie
	cs := sessions.NewCookieStore(key)
	// todoruleid: go.insecure-cookie
	cs.Options = &sessions.Options{Path: "/", Secure: secure, HttpOnly: true}

	// Store configured by a helper function is not followed.
	// todook: go.insecure-cookie
	csHelper := sessions.NewCookieStore(key)
	hardenGorillaStore(csHelper)

	// Another package whose last path segment is `sessions` in a file that also imports
	// github.com/gorilla/sessions is taken for gorilla/sessions.
	// todook: go.insecure-cookie
	_ = &othersessions.Options{Path: "/"}

	// An unrelated struct's .Options.Secure = false in a file that imports gorilla/sessions.
	// todook: go.insecure-cookie
	client.Options.Secure = false
}

// gin-contrib/sessions: Options{Secure, HttpOnly} passed to store.Options(...) or
// session.Options(...), and cookie/redis/memstore NewStore* without store.Options(...).

// ok: go.insecure-cookie
var ginPkgSafeStore = cookie.NewStore([]byte("auth-key"))

// ruleid: go.insecure-cookie
var ginPkgUnsafeStore = cookie.NewStore([]byte("auth-key"))

func init() {
	// ok: go.insecure-cookie
	ginPkgSafeStore.Options(ginsessions.Options{
		Path:     "/",
		MaxAge:   86400,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func GinSessionsOptionsUnsafe(key []byte, c *gin.Context) {
	// ok: go.insecure-cookie
	st := cookie.NewStore(key)
	// ruleid: go.insecure-cookie
	st.Options(ginsessions.Options{Path: "/", MaxAge: 86400})
	// ruleid: go.insecure-cookie
	st.Options(ginsessions.Options{Path: "/", HttpOnly: true})
	// ruleid: go.insecure-cookie
	st.Options(ginsessions.Options{Path: "/", Secure: true, SameSite: http.SameSiteLaxMode})
	// ruleid: go.insecure-cookie
	st.Options(ginsessions.Options{Path: "/", Secure: false, HttpOnly: true})
	// ruleid: go.insecure-cookie
	st.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: false})

	sess := ginsessions.Default(c)
	// ruleid: go.insecure-cookie
	sess.Options(ginsessions.Options{Path: "/", MaxAge: 3600})
	// ruleid: go.insecure-cookie
	sess.Options(ginsessions.Options{Path: "/", Secure: false, HttpOnly: true})
	_ = sess.Save()

	// Options built in a variable first.
	// ruleid: go.insecure-cookie
	opts := ginsessions.Options{Path: "/", MaxAge: 3600}
	st.Options(opts)

	// ruleid: go.insecure-cookie
	optsOneFlag := ginsessions.Options{Path: "/"}
	optsOneFlag.Secure = true
	st.Options(optsOneFlag)

	// var ginsessions.Options missing Secure or HttpOnly.
	// ruleid: go.insecure-cookie
	var optsNoSecure ginsessions.Options
	optsNoSecure.Path = "/"
	optsNoSecure.HttpOnly = true
	st.Options(optsNoSecure)

	// ruleid: go.insecure-cookie
	var optsNoHttpOnly ginsessions.Options
	optsNoHttpOnly.Path = "/"
	optsNoHttpOnly.Secure = true
	st.Options(optsNoHttpOnly)

	// Explicit = false on a local Options variable.
	// ok: go.insecure-cookie
	optsFalse := ginsessions.Options{Path: "/", Secure: true, HttpOnly: true}
	// ruleid: go.insecure-cookie
	optsFalse.Secure = false
	st.Options(optsFalse)
}

func ginUnsafeOptionsHelper() ginsessions.Options {
	// ruleid: go.insecure-cookie
	return ginsessions.Options{Path: "/", MaxAge: 3600}
}

func GinSessionsStoresUnsafe(r *gin.Engine, key []byte, pool any) {
	// ruleid: go.insecure-cookie
	stCookie := cookie.NewStore(key)
	r.Use(ginsessions.Sessions("cookie-session", stCookie))

	// ruleid: go.insecure-cookie
	r.Use(ginsessions.Sessions("inline-cookie", cookie.NewStore(key)))

	// ruleid: go.insecure-cookie
	stRedis, _ := redis.NewStore(10, "tcp", "localhost:6379", "", "", key)
	r.Use(ginsessions.Sessions("redis-session", stRedis))

	// ruleid: go.insecure-cookie
	stRedisDB, _ := redis.NewStoreWithDB(10, "tcp", "localhost:6379", "", "", "0", key)
	r.Use(ginsessions.Sessions("redis-db-session", stRedisDB))

	// ruleid: go.insecure-cookie
	stRedisPool, _ := redis.NewStoreWithPool(pool, key)
	r.Use(ginsessions.Sessions("redis-pool-session", stRedisPool))

	// ruleid: go.insecure-cookie
	stMem := memstore.NewStore(key)
	r.Use(ginsessions.Sessions("mem-session", stMem))

	// ruleid: go.insecure-cookie
	r.Use(ginsessions.Sessions("inline-mem", memstore.NewStore(key)))
}

func GinSessionsSafe(r *gin.Engine, key []byte, pool any, c *gin.Context, customOpts ginsessions.Options) {
	// ok: go.insecure-cookie
	stCookie := cookie.NewStore(key)
	// ok: go.insecure-cookie
	stCookie.Options(ginsessions.Options{
		Path:     "/",
		MaxAge:   86400,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	r.Use(ginsessions.Sessions("cookie-safe", stCookie))

	// ok: go.insecure-cookie
	stCfg := cookie.NewStore(key)
	// ok: go.insecure-cookie
	stCfg.Options(ginsessions.Options{Path: "/", Secure: cfg.SecureCookies, HttpOnly: true})

	// ok: go.insecure-cookie
	stParam := cookie.NewStore(key)
	stParam.Options(customOpts)

	// ok: go.insecure-cookie
	stRedis, _ := redis.NewStore(10, "tcp", "localhost:6379", "", "", key)
	// ok: go.insecure-cookie
	stRedis.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})

	// ok: go.insecure-cookie
	stRedisDB, _ := redis.NewStoreWithDB(10, "tcp", "localhost:6379", "", "", "0", key)
	// ok: go.insecure-cookie
	stRedisDB.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})

	// ok: go.insecure-cookie
	stRedisPool, _ := redis.NewStoreWithPool(pool, key)
	// ok: go.insecure-cookie
	stRedisPool.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})

	// ok: go.insecure-cookie
	stMem := memstore.NewStore(key)
	// ok: go.insecure-cookie
	stMem.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})

	// Per-session safe options and deletion (MaxAge: -1).
	sess := ginsessions.Default(c)
	// ok: go.insecure-cookie
	sess.Options(ginsessions.Options{Path: "/", MaxAge: 3600, Secure: true, HttpOnly: true})
	// ok: go.insecure-cookie
	sess.Options(ginsessions.Options{Path: "/", MaxAge: -1})
	// ok: go.insecure-cookie
	delOpts := ginsessions.Options{Path: "/"}
	delOpts.MaxAge = -1
	sess.Options(delOpts)
	// ok: go.insecure-cookie
	var delVar ginsessions.Options
	delVar.MaxAge = -1
	sess.Options(delVar)
	_ = sess.Save()

	// Flags set after literal on variable.
	// ok: go.insecure-cookie
	optsVar := ginsessions.Options{Path: "/"}
	optsVar.Secure = true
	optsVar.HttpOnly = true
	stCookie.Options(optsVar)

	// ok: go.insecure-cookie
	var optsDecl ginsessions.Options
	optsDecl.Secure = true
	optsDecl.HttpOnly = true
	stCookie.Options(optsDecl)

	// Look-alike of another package.
	// ok: go.insecure-cookie
	_ = store.NewStore(key)
}

func hardenGinStore(st ginsessions.Store) {
	// ok: go.insecure-cookie
	st.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})
}

func GinSessionsLimits(db any, key []byte) {
	// Store configured by a helper function is not followed.
	// todook: go.insecure-cookie
	stHelper := cookie.NewStore(key)
	hardenGinStore(stHelper)

	// Other gin-contrib/sessions backends (such as postgres) without store.Options(...) are not
	// flagged on NewStore alone (store.Options(sessions.Options{...}) is still checked).
	// todoruleid: go.insecure-cookie
	_, _ = postgres.NewStore(db, key)
}

// Grouped var (...) package-level stores configured in init(), and standalone/local var multi-assign
// redis stores.

var grpRedisPool any

var (
	grpDummy = 1
	// ok: go.insecure-cookie
	grpGorillaSafe = sessions.NewCookieStore([]byte("auth-key"))
	// ok: go.insecure-cookie
	grpGorillaFieldsSafe = sessions.NewCookieStore([]byte("auth-key"))
	// ok: go.insecure-cookie
	grpGorillaFsOptsSafe = sessions.NewFilesystemStore("", []byte("auth-key"))
	// ok: go.insecure-cookie
	grpGorillaFsSafe = sessions.NewFilesystemStore("", []byte("auth-key"))
	// ok: go.insecure-cookie
	grpGinCookieSafe = cookie.NewStore([]byte("auth-key"))
	// ok: go.insecure-cookie
	grpGinRedisSafe, grpGinRedisErr = redis.NewStore(10, "tcp", "localhost:6379", "", "", []byte("auth-key"))
	// ok: go.insecure-cookie
	grpGinRedisDBSafe, grpGinRedisDBErr = redis.NewStoreWithDB(10, "tcp", "localhost:6379", "", "", "0", []byte("auth-key"))
	// ok: go.insecure-cookie
	grpGinRedisPoolSafe, grpGinRedisPoolErr = redis.NewStoreWithPool(grpRedisPool, []byte("auth-key"))
	// ok: go.insecure-cookie
	grpGinMemSafe = memstore.NewStore([]byte("auth-key"))
	// ruleid: go.insecure-cookie
	grpGorillaUnsafe = sessions.NewCookieStore([]byte("auth-key"))
	// ruleid: go.insecure-cookie
	grpGinCookieUnsafe = cookie.NewStore([]byte("auth-key"))
	// ruleid: go.insecure-cookie
	grpGinRedisUnsafe, grpGinRedisUnsafeErr = redis.NewStore(10, "tcp", "localhost:6379", "", "", []byte("auth-key"))
)

// ok: go.insecure-cookie
var pkgRedisSafe, pkgRedisErr = redis.NewStore(10, "tcp", "localhost:6379", "", "", []byte("auth-key"))

// ruleid: go.insecure-cookie
var pkgRedisUnsafe, pkgRedisUnsafeErr = redis.NewStore(10, "tcp", "localhost:6379", "", "", []byte("auth-key"))

// Unconfigured reassignments to package-level stores inside a function before init() must still be flagged.
func CrossFunctionReassignPkgStoreUnsafe(key []byte) {
	// ruleid: go.insecure-cookie
	grpGorillaSafe = sessions.NewCookieStore(key)
	// ruleid: go.insecure-cookie
	grpGorillaFieldsSafe = sessions.NewCookieStore(key)
	grpGorillaFieldsSafe.Options.HttpOnly = true
	// ruleid: go.insecure-cookie
	grpGorillaFsSafe = sessions.NewFilesystemStore("", key)
	grpGorillaFsSafe.Options.Secure = true
	// ruleid: go.insecure-cookie
	grpGinCookieSafe = cookie.NewStore(key)
	// ruleid: go.insecure-cookie
	grpGinMemSafe = memstore.NewStore(key)
}

func init() {
	// ok: go.insecure-cookie
	grpGorillaSafe.Options = &sessions.Options{Path: "/", Secure: true, HttpOnly: true}
	grpGorillaFieldsSafe.Options.Secure = true
	grpGorillaFieldsSafe.Options.HttpOnly = true
	// ok: go.insecure-cookie
	grpGorillaFsOptsSafe.Options = &sessions.Options{Path: "/", Secure: true, HttpOnly: true}
	grpGorillaFsSafe.Options.Secure = true
	grpGorillaFsSafe.Options.HttpOnly = true
	// ok: go.insecure-cookie
	grpGinCookieSafe.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})
	// ok: go.insecure-cookie
	grpGinRedisSafe.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})
	// ok: go.insecure-cookie
	grpGinRedisDBSafe.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})
	// ok: go.insecure-cookie
	grpGinRedisPoolSafe.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})
	// ok: go.insecure-cookie
	grpGinMemSafe.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})
	// ok: go.insecure-cookie
	pkgRedisSafe.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})
	_, _, _, _, _, _ = grpDummy, grpGinRedisErr, grpGinRedisDBErr, grpGinRedisPoolErr, grpGinRedisUnsafeErr, pkgRedisErr
	_ = pkgRedisUnsafeErr
}

func GinRedisVarLocal(key []byte, pool any) {
	// ok: go.insecure-cookie
	var rsSafe, err1 = redis.NewStore(10, "tcp", "localhost:6379", "", "", key)
	_ = err1
	// ok: go.insecure-cookie
	rsSafe.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})

	// ok: go.insecure-cookie
	var rsDBSafe, err2 = redis.NewStoreWithDB(10, "tcp", "localhost:6379", "", "", "0", key)
	_ = err2
	// ok: go.insecure-cookie
	rsDBSafe.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})

	// ok: go.insecure-cookie
	var rsPoolSafe, err3 = redis.NewStoreWithPool(pool, key)
	_ = err3
	// ok: go.insecure-cookie
	rsPoolSafe.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})

	// ruleid: go.insecure-cookie
	var rsLocalUnsafe, err4 = redis.NewStore(10, "tcp", "localhost:6379", "", "", key)
	_, _ = rsLocalUnsafe, err4
}

func LocalVarDeletionSafe(w http.ResponseWriter, r *http.Request, cs *sessions.CookieStore, c *gin.Context) {
	sess, _ := cs.Get(r, "session-name")

	// ok: go.insecure-cookie
	delOpts := &sessions.Options{Path: "/"}
	// ok: go.insecure-cookie
	delOpts.Secure = false
	// ok: go.insecure-cookie
	delOpts.HttpOnly = false
	delOpts.MaxAge = -1
	sess.Options = delOpts

	// ok: go.insecure-cookie
	delOptsLit := &sessions.Options{Path: "/", MaxAge: -1}
	// ok: go.insecure-cookie
	delOptsLit.Secure = false
	// ok: go.insecure-cookie
	delOptsLit.HttpOnly = false
	sess.Options = delOptsLit

	// ok: go.insecure-cookie
	var delVar sessions.Options
	// ok: go.insecure-cookie
	delVar.Secure = false
	// ok: go.insecure-cookie
	delVar.HttpOnly = false
	delVar.MaxAge = -1
	sess.Options = &delVar
	_ = sess.Save(r, w)

	ginSess := ginsessions.Default(c)
	// ok: go.insecure-cookie
	delGin := ginsessions.Options{Path: "/"}
	// ok: go.insecure-cookie
	delGin.Secure = false
	// ok: go.insecure-cookie
	delGin.HttpOnly = false
	delGin.MaxAge = -1
	ginSess.Options(delGin)

	// ok: go.insecure-cookie
	delGinLit := ginsessions.Options{Path: "/", MaxAge: -1}
	// ok: go.insecure-cookie
	delGinLit.Secure = false
	ginSess.Options(delGinLit)
	_ = ginSess.Save()
}

func ConditionalDeletionUnsafe(w http.ResponseWriter, r *http.Request, cs *sessions.CookieStore, c *gin.Context, cond, logout bool, action string) {
	sess, _ := cs.Get(r, "session-name")
	ginSess := ginsessions.Default(c)

	// else-branch deletion on &sessions.Options and sessions.Options.
	// ruleid: go.insecure-cookie
	oElsePtr := &sessions.Options{Path: "/"}
	if cond {
		oElsePtr.Path = "/keep"
	} else {
		oElsePtr.MaxAge = -1
	}
	sess.Options = oElsePtr

	// ruleid: go.insecure-cookie
	oElseVal := sessions.Options{Path: "/"}
	if cond {
		oElseVal.Path = "/keep"
	} else {
		oElseVal.MaxAge = -1
	}
	sess.Options = &oElseVal

	// Tagless switch deletion on &sessions.Options and sessions.Options (single and multi-stmt).
	// ruleid: go.insecure-cookie
	oTaglessPtr := &sessions.Options{Path: "/"}
	switch {
	case logout:
		oTaglessPtr.MaxAge = -1
	}
	sess.Options = oTaglessPtr

	// ruleid: go.insecure-cookie
	oTaglessPtrMulti := &sessions.Options{Path: "/"}
	switch {
	case logout:
		oTaglessPtrMulti.Path = "/"
		oTaglessPtrMulti.MaxAge = -1
	}
	sess.Options = oTaglessPtrMulti

	// ruleid: go.insecure-cookie
	oTaglessVal := sessions.Options{Path: "/"}
	switch {
	case logout:
		oTaglessVal.MaxAge = -1
	}
	sess.Options = &oTaglessVal

	// ruleid: go.insecure-cookie
	oTaglessValMulti := sessions.Options{Path: "/"}
	switch {
	case logout:
		oTaglessValMulti.Path = "/"
		oTaglessValMulti.MaxAge = -1
	}
	sess.Options = &oTaglessValMulti

	// var opts sessions.Options with conditional deletion (gorilla and gin-contrib).
	// ruleid: go.insecure-cookie
	var vGorillaIf sessions.Options
	if logout {
		vGorillaIf.MaxAge = -1
	}
	sess.Options = &vGorillaIf

	// ruleid: go.insecure-cookie
	var vGorillaElse sessions.Options
	if cond {
		vGorillaElse.Path = "/"
	} else {
		vGorillaElse.MaxAge = -1
	}
	sess.Options = &vGorillaElse

	// ruleid: go.insecure-cookie
	var vGinIf ginsessions.Options
	if logout {
		vGinIf.MaxAge = -1
	}
	ginSess.Options(vGinIf)

	// ruleid: go.insecure-cookie
	var vGinSw ginsessions.Options
	switch action {
	case "logout":
		vGinSw.MaxAge = -1
	}
	ginSess.Options(vGinSw)

	// ruleid: go.insecure-cookie
	var vGinTagless ginsessions.Options
	switch {
	case logout:
		vGinTagless.MaxAge = -1
	}
	ginSess.Options(vGinTagless)

	// ruleid: go.insecure-cookie
	var vGinSwMulti ginsessions.Options
	switch action {
	case "logout":
		vGinSwMulti.Path = "/"
		vGinSwMulti.MaxAge = -1
	}
	ginSess.Options(vGinSwMulti)

	// ruleid: go.insecure-cookie
	var vGinTaglessMulti ginsessions.Options
	switch {
	case logout:
		vGinTaglessMulti.Path = "/"
		vGinTaglessMulti.MaxAge = -1
	}
	ginSess.Options(vGinTaglessMulti)

	// Explicit .Options.Secure/HttpOnly = false followed by conditional deletion.
	sessCond1, _ := cs.Get(r, "cond-1")
	// ruleid: go.insecure-cookie
	sessCond1.Options.Secure = false
	// ruleid: go.insecure-cookie
	sessCond1.Options.HttpOnly = false
	if logout {
		sessCond1.Options.MaxAge = -1
	}

	sessCond2, _ := cs.Get(r, "cond-2")
	// ruleid: go.insecure-cookie
	sessCond2.Options.Secure = false
	// ruleid: go.insecure-cookie
	sessCond2.Options.HttpOnly = false
	if cond {
		sessCond2.Options.Path = "/"
	} else {
		sessCond2.Options.MaxAge = -1
	}

	sessCond3, _ := cs.Get(r, "cond-3")
	// ruleid: go.insecure-cookie
	sessCond3.Options.Secure = false
	// ruleid: go.insecure-cookie
	sessCond3.Options.HttpOnly = false
	switch action {
	case "logout":
		sessCond3.Options.MaxAge = -1
	}

	sessCond4, _ := cs.Get(r, "cond-4")
	// ruleid: go.insecure-cookie
	sessCond4.Options.Secure = false
	// ruleid: go.insecure-cookie
	sessCond4.Options.HttpOnly = false
	switch {
	case logout:
		sessCond4.Options.MaxAge = -1
	}

	sessCond5, _ := cs.Get(r, "cond-5")
	// ruleid: go.insecure-cookie
	sessCond5.Options.Secure = false
	// ruleid: go.insecure-cookie
	sessCond5.Options.HttpOnly = false
	switch action {
	case "logout":
		sessCond5.Options.Path = "/"
		sessCond5.Options.MaxAge = -1
	}

	sessCond6, _ := cs.Get(r, "cond-6")
	// ruleid: go.insecure-cookie
	sessCond6.Options.Secure = false
	// ruleid: go.insecure-cookie
	sessCond6.Options.HttpOnly = false
	switch {
	case logout:
		sessCond6.Options.Path = "/"
		sessCond6.Options.MaxAge = -1
	}

	// Local-var .Secure/.HttpOnly = false followed by conditional deletion.
	// ok: go.insecure-cookie
	oLoc1 := &sessions.Options{Path: "/", Secure: true, HttpOnly: true}
	// ruleid: go.insecure-cookie
	oLoc1.Secure = false
	// ruleid: go.insecure-cookie
	oLoc1.HttpOnly = false
	if logout {
		oLoc1.MaxAge = -1
	}

	// ok: go.insecure-cookie
	oLoc2 := ginsessions.Options{Path: "/", Secure: true, HttpOnly: true}
	// ruleid: go.insecure-cookie
	oLoc2.Secure = false
	// ruleid: go.insecure-cookie
	oLoc2.HttpOnly = false
	if cond {
		oLoc2.Path = "/"
	} else {
		oLoc2.MaxAge = -1
	}

	// ok: go.insecure-cookie
	oLoc3 := &sessions.Options{Path: "/", Secure: true, HttpOnly: true}
	// ruleid: go.insecure-cookie
	oLoc3.Secure = false
	// ruleid: go.insecure-cookie
	oLoc3.HttpOnly = false
	switch action {
	case "logout":
		oLoc3.MaxAge = -1
	}

	// ok: go.insecure-cookie
	oLoc4 := ginsessions.Options{Path: "/", Secure: true, HttpOnly: true}
	// ruleid: go.insecure-cookie
	oLoc4.Secure = false
	// ruleid: go.insecure-cookie
	oLoc4.HttpOnly = false
	switch {
	case logout:
		oLoc4.MaxAge = -1
	}

	// ok: go.insecure-cookie
	oLoc5 := &sessions.Options{Path: "/", Secure: true, HttpOnly: true}
	// ruleid: go.insecure-cookie
	oLoc5.Secure = false
	// ruleid: go.insecure-cookie
	oLoc5.HttpOnly = false
	switch action {
	case "logout":
		oLoc5.Path = "/"
		oLoc5.MaxAge = -1
	}

	// ok: go.insecure-cookie
	oLoc6 := ginsessions.Options{Path: "/", Secure: true, HttpOnly: true}
	// ruleid: go.insecure-cookie
	oLoc6.Secure = false
	// ruleid: go.insecure-cookie
	oLoc6.HttpOnly = false
	switch {
	case logout:
		oLoc6.Path = "/"
		oLoc6.MaxAge = -1
	}

	_ = sess.Save(r, w)
	_ = ginSess.Save()
}

// Typed sessions.Options parameter mutations and var sessions.Options helpers.
func gorillaDisableSecure(opts *sessions.Options) {
	// ruleid: go.insecure-cookie
	opts.Secure = false
}

func gorillaDisableHttpOnly(opts *sessions.Options) {
	// ruleid: go.insecure-cookie
	opts.HttpOnly = false
}

func ginDisableSecure(opts ginsessions.Options) {
	// ruleid: go.insecure-cookie
	opts.Secure = false
}

func ginDisableHttpOnly(opts ginsessions.Options) {
	// ruleid: go.insecure-cookie
	opts.HttpOnly = false
}

func gorillaVarOptionsHelper() *sessions.Options {
	// ruleid: go.insecure-cookie
	var opts sessions.Options
	opts.Path = "/"
	return &opts
}

func ginVarOptionsHelper() ginsessions.Options {
	// ruleid: go.insecure-cookie
	var opts ginsessions.Options
	opts.Path = "/"
	return opts
}

func ginVarOptionsHelperSafe() ginsessions.Options {
	// ok: go.insecure-cookie
	var opts ginsessions.Options
	opts.Secure = true
	opts.HttpOnly = true
	return opts
}

type sessionApp struct {
	gStore *sessions.CookieStore
	cStore cookie.Store
	mStore memstore.Store
}

func StructLiteralStoreLimits(key []byte) {
	// A store placed inside a struct literal and configured via app.field.Options is not
	// correlated (OpenGrep Go does not unify struct-literal field keys with dot-access fields).
	app := &sessionApp{
		// todook: go.insecure-cookie
		gStore: sessions.NewCookieStore(key),
		// todook: go.insecure-cookie
		cStore: cookie.NewStore(key),
		// todook: go.insecure-cookie
		mStore: memstore.NewStore(key),
	}
	// ok: go.insecure-cookie
	app.gStore.Options = &sessions.Options{Path: "/", Secure: true, HttpOnly: true}
	// ok: go.insecure-cookie
	app.cStore.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})
	// ok: go.insecure-cookie
	app.mStore.Options(ginsessions.Options{Path: "/", Secure: true, HttpOnly: true})
}

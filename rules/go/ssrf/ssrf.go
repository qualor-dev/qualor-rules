package fetch

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"example.com/shop/models"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	fiberv3 "github.com/gofiber/fiber/v3"
	"github.com/gorilla/mux"
	"github.com/labstack/echo/v4"
)

// A fixed origin: scheme and host, without and with the separator after the host.
const catalogHost = "https://catalog.example.com"
const catalogAPI = "https://catalog.example.com/api/"
const catalogName = "catalog.example.com"

type Proxy struct {
	client  *http.Client
	baseURL string
}

// net/http: request data as the whole URL, or as its scheme and host.
func (p *Proxy) Preview(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	// ruleid: go.ssrf
	resp, err := http.Get(target)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	// ruleid: go.ssrf
	http.Head(r.FormValue("url"))
	// ruleid: go.ssrf
	http.Post(r.PostFormValue("hook"), "application/json", strings.NewReader("{}"))
	// ruleid: go.ssrf
	http.PostForm(r.Header.Get("X-Callback"), url.Values{"status": {"done"}})
	// ruleid: go.ssrf
	http.Get("https://" + r.FormValue("host") + "/status")
	// ruleid: go.ssrf
	http.Get(fmt.Sprintf("https://%s/status", r.FormValue("host")))
	// ruleid: go.ssrf
	http.Get(fmt.Sprintf("http://%s.internal.example.com/", r.PathValue("tenant")))
	cookie, _ := r.Cookie("region")
	// ruleid: go.ssrf
	http.Get("https://" + cookie.Value + ".example.com/health")
	// No "/" after the host: "@evil.example" in the request data sets the host.
	// ruleid: go.ssrf
	http.Get(catalogHost + r.FormValue("path"))
	// ruleid: go.ssrf
	http.Get("https://catalog.example.com" + r.FormValue("path"))
	// ruleid: go.ssrf
	http.Get(fmt.Sprintf("%s%s", catalogHost, r.FormValue("path")))
	// The request data is the base the path is joined to.
	// ruleid: go.ssrf
	http.Get(r.FormValue("base") + "/api/items")
	// ruleid: go.ssrf
	http.Get(fmt.Sprintf("%s/api/items", r.FormValue("base")))
	// ruleid: go.ssrf
	http.Get(url.JoinPath(r.FormValue("base"), "items"))
	// ruleid: go.ssrf
	req, _ := http.NewRequest(http.MethodGet, target, nil)
	p.client.Do(req)
	// ruleid: go.ssrf
	req2, _ := http.NewRequestWithContext(r.Context(), "POST", target+"/notify", nil)
	http.DefaultClient.Do(req2)
	// ruleid: go.ssrf
	p.client.Get(target)
	// ruleid: go.ssrf
	http.DefaultClient.Post(target, "text/plain", nil)
	client := &http.Client{}
	// ruleid: go.ssrf
	client.Head(target)
	// A URL parsed from request data, or a URL built with a host from it.
	parsed, _ := url.Parse(target)
	parsed.Path = "/robots.txt"
	// ruleid: go.ssrf
	http.Get(parsed.String())
	built := url.URL{Scheme: "https", Host: r.FormValue("host"), Path: "/status"}
	// ruleid: go.ssrf
	http.Get(built.String())
	base, _ := url.Parse(catalogAPI)
	ref, _ := url.Parse(r.FormValue("next"))
	// An absolute reference replaces the base (net/url ResolveReference).
	// ruleid: go.ssrf
	http.Get(base.ResolveReference(ref).String())
	fmt.Fprintln(w, "ok")
}

// The safe forms: a fixed origin followed by a path separator, numbers, allow-lists.
func (p *Proxy) Product(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	// ok: go.ssrf
	http.Get("https://catalog.example.com/products/" + id)
	// ok: go.ssrf
	http.Get(catalogHost + "/products/" + id + "/reviews?page=" + r.FormValue("page"))
	// ok: go.ssrf
	http.Get(catalogAPI + id)
	// ok: go.ssrf
	http.Get("https://catalog.example.com?q=" + id)
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://catalog.example.com/products/%s", id))
	// ok: go.ssrf
	http.Get(fmt.Sprintf("%s/products/%s", catalogHost, id))
	// A base from the server's configuration, then a separator and the request data.
	// ok: go.ssrf
	http.Get(p.baseURL + "/products/" + id)
	// ok: go.ssrf
	http.Get(os.Getenv("CATALOG_URL") + "/products/" + id)
	// ok: go.ssrf
	http.Get(fmt.Sprintf("%s/products/%s", p.baseURL, id))
	// The request's own path (it starts with "/") after a base, and a query after "?".
	// ok: go.ssrf
	http.Get(p.baseURL + r.URL.Path)
	// ok: go.ssrf
	http.Get(p.baseURL + "?" + r.URL.RawQuery)
	// A request path cut first and kept in a variable is not recognised.
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/proxy")
	// todook: go.ssrf
	http.Get(p.baseURL + rest)
	// url.JoinPath and URL.JoinPath add path elements (cleaned of ../) to a fixed base.
	joined, _ := url.JoinPath(catalogHost, "products", id)
	// ok: go.ssrf
	http.Get(joined)
	base, _ := url.Parse(catalogHost)
	// ok: go.ssrf
	http.Get(base.JoinPath("products", id).String())
	// The query or path of a URL with a fixed host.
	u, _ := url.Parse(catalogAPI)
	q := u.Query()
	q.Set("id", id)
	u.RawQuery = q.Encode()
	// ok: go.ssrf
	http.Get(u.String())
	fixed := &url.URL{Scheme: "https", Host: catalogName, Path: "/products/" + id}
	// ok: go.ssrf
	http.Get(fixed.String())
	// ok: go.ssrf
	req, _ := http.NewRequest("GET", catalogAPI+"products/"+id, strings.NewReader(r.FormValue("body")))
	p.client.Do(req)
	n, err := strconv.Atoi(r.FormValue("n"))
	if err != nil {
		return
	}
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://shard%d.example.com/", n))
	// ok: go.ssrf
	http.Get(catalogAPI)
	fmt.Fprintln(w, "ok")
}

// Allow-lists: a lookup in a map literal of constants, a switch that yields constants.
var mirrors = map[string]string{
	"eu": "https://eu.mirror.example.com/", // Europe
	"us": "https://us.mirror.example.com/",
}

func Mirror(w http.ResponseWriter, r *http.Request) {
	// ok: go.ssrf
	http.Get(mirrors[r.FormValue("region")])
	origin, found := mirrors[r.FormValue("region")]
	if !found {
		return
	}
	// ok: go.ssrf
	http.Get(origin + "index.json")
	local := map[string]string{"a": "https://a.example.com/", "b": "https://b.example.com/"}
	// ok: go.ssrf
	http.Get(local[r.FormValue("site")])
	var site string
	switch r.FormValue("site") {
	case "docs":
		site = "https://docs.example.com/"
	default:
		site = "https://www.example.com/"
	}
	// ok: go.ssrf
	http.Get(site)
	// A table filled with request data is not an allow-list.
	filled := map[string]string{"a": r.FormValue("a")}
	// ruleid: go.ssrf
	http.Get(filled["a"])
	extra := map[string]string{"a": "https://a.example.com/"}
	extra["b"] = r.FormValue("b")
	// ruleid: go.ssrf
	http.Get(extra[r.FormValue("site")])
	// A lookup with a request-data fallback is not an allow-list either.
	choice, ok := mirrors[r.FormValue("region")]
	if !ok {
		choice = r.FormValue("fallback")
	}
	// ruleid: go.ssrf
	http.Get(choice)
	fmt.Fprintln(w, "ok")
}

// A package-level table that a handler fills: the write in another function is not followed.
var hooks = map[string]string{"build": "https://ci.example.com/hook"}

func RegisterHook(w http.ResponseWriter, r *http.Request) {
	hooks[r.FormValue("name")] = r.FormValue("url")
}

func FireHook(w http.ResponseWriter, r *http.Request) {
	// todoruleid: go.ssrf
	http.Get(hooks[r.FormValue("name")])
}

// A URL assembled in a strings.Builder.
func Assembled(w http.ResponseWriter, r *http.Request) {
	var sb strings.Builder
	sb.WriteString("https://")
	sb.WriteString(r.FormValue("host"))
	sb.WriteString("/status")
	// ruleid: go.ssrf
	http.Get(sb.String())
	// The builder holds a fixed origin before the request data, but the builder as a whole counts.
	var path strings.Builder
	path.WriteString(catalogAPI)
	path.WriteString(r.FormValue("item"))
	// todook: go.ssrf
	http.Get(path.String())
	// A fixed origin followed by a builder that holds the path: no separator is visible.
	var rest strings.Builder
	rest.WriteString("/items/")
	rest.WriteString(r.FormValue("item"))
	// todook: go.ssrf
	http.Get(catalogHost + rest.String())
	// fmt.Fprintf into a builder is not followed.
	var formatted strings.Builder
	fmt.Fprintf(&formatted, "https://%s/status", r.FormValue("host"))
	// todoruleid: go.ssrf
	http.Get(formatted.String())
}

// A check of the parsed host before the call is not followed.
func Checked(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.FormValue("url"))
	if err != nil || u.Hostname() != "catalog.example.com" {
		http.Error(w, "host not allowed", http.StatusBadRequest)
		return
	}
	// todook: go.ssrf
	http.Get(u.String())
}

// A url.URL literal with a host: net/url writes its path, query, fragment and user info after
// the host, escaped. An opaque part replaces everything after the scheme ("https:" + opaque), and
// a scheme from the request is not fixed either.
func Literal(w http.ResponseWriter, r *http.Request) {
	opaque := url.URL{Scheme: "https", Host: "catalog.example.com", Opaque: r.FormValue("target")}
	// ruleid: go.ssrf
	http.Get(opaque.String())
	// ruleid: go.ssrf
	http.Get((&url.URL{Scheme: "https", Host: catalogName, Opaque: "//" + r.FormValue("host") + "/status"}).String())
	schemed := url.URL{Scheme: r.FormValue("scheme"), Host: "catalog.example.com", Path: "/status"}
	// ruleid: go.ssrf
	http.Get(schemed.String())
	// An empty Host is no host: the path "evil.example/x" gives "https://evil.example/x".
	unset := url.URL{Scheme: "https", Host: "", Path: r.FormValue("path")}
	// ruleid: go.ssrf
	http.Get(unset.String())
	// ruleid: go.ssrf
	http.Get((&url.URL{Scheme: "https", Path: r.FormValue("path")}).String())
	// ok: go.ssrf
	http.Get((&url.URL{Scheme: "https", Host: "catalog.example.com", Path: "/items/" + r.FormValue("id"), RawQuery: r.URL.RawQuery}).String())
	account := url.URL{Scheme: "https", Host: catalogName, User: url.User(r.FormValue("account")), Path: "/profile", Fragment: r.FormValue("tab")}
	// ok: go.ssrf
	http.Get(account.String())
	escaped := url.URL{Scheme: "https", Host: "catalog.example.com", Path: r.FormValue("path"), RawPath: r.FormValue("raw"), RawFragment: r.FormValue("section")}
	// ok: go.ssrf
	http.Get(escaped.String())
	// A host from the server's configuration.
	configured := &url.URL{Scheme: "https", Host: os.Getenv("CATALOG_HOST"), Path: r.FormValue("path")}
	// ok: go.ssrf
	http.Get(configured.String())
	fmt.Fprintln(w, "ok")
}

// JoinPath elements of a net/url URL (typed, parsed or built in the function) are path segments.
// A JoinPath method of another type is not net/url's: this one puts the elements right after the
// base, where "@evil.example" sets the host.
type Endpoint string

func (e Endpoint) JoinPath(elem ...string) string { return string(e) + strings.Join(elem, "/") }

func Joined(base *url.URL, w http.ResponseWriter, r *http.Request) {
	// ok: go.ssrf
	http.Get(base.JoinPath("items", r.FormValue("id")).String())
	var err error
	mirror := base
	mirror, err = url.Parse(catalogAPI)
	if err != nil {
		return
	}
	// ok: go.ssrf
	http.Get(mirror.JoinPath(r.FormValue("id")).String())
	built := &url.URL{Scheme: "https", Host: catalogName}
	// ok: go.ssrf
	http.Get(built.JoinPath("items", r.FormValue("id")).String())
	value := url.URL{Scheme: "https", Host: catalogName}
	// ok: go.ssrf
	http.Get(value.JoinPath(r.FormValue("id")).String())
	// ruleid: go.ssrf
	http.Get(Endpoint(catalogHost).JoinPath(r.FormValue("path")))
	api := Endpoint(catalogHost)
	// ruleid: go.ssrf
	http.Get(api.JoinPath(r.FormValue("path")))
	// The base itself from the request.
	target, _ := url.Parse(r.FormValue("target"))
	// ruleid: go.ssrf
	http.Get(target.JoinPath("status").String())
}

func JoinedValue(origin url.URL, w http.ResponseWriter, r *http.Request) {
	// ok: go.ssrf
	http.Get(origin.JoinPath("items", r.FormValue("id")).String())
}

// A URL returned by a function or method of this file (OpenGrep does not type call results).
func catalogURL() *url.URL { return &url.URL{Scheme: "https", Host: catalogName} }

func (p *Proxy) mirrorURL() url.URL { return url.URL{Scheme: "https", Host: catalogName} }

func requestURL(r *http.Request) *url.URL {
	u, _ := url.Parse(r.FormValue("upstream"))
	return u
}

func JoinedResult(p *Proxy, w http.ResponseWriter, r *http.Request) {
	// ok: go.ssrf
	http.Get(catalogURL().JoinPath("items", r.FormValue("id")).String())
	// ok: go.ssrf
	http.Get(p.mirrorURL().JoinPath(r.FormValue("id")).String())
	held := catalogURL()
	// ok: go.ssrf
	http.Get(held.JoinPath("items", r.FormValue("id")).String())
	mirror := p.mirrorURL()
	// ok: go.ssrf
	http.Get(mirror.JoinPath(r.FormValue("id")).String())
	// Another receiver in the same function: a JoinPath of another type.
	site := Endpoint(catalogHost)
	// ruleid: go.ssrf
	http.Get(site.JoinPath(r.FormValue("path")))
	// A function declared later in the file is not recognised.
	// todook: go.ssrf
	http.Get(archiveURL().JoinPath(r.FormValue("id")).String())
	// The base itself from a function that returns request data.
	// ruleid: go.ssrf
	http.Get(requestURL(r).JoinPath("status").String())
}

func archiveURL() *url.URL { return &url.URL{Scheme: "https", Host: "archive.example.com"} }

// A URL parsed in a `var` declaration (here at package level) is not recognised as a net/url
// receiver.
var statusBase, _ = url.Parse(catalogAPI)

func Status(w http.ResponseWriter, r *http.Request) {
	// todook: go.ssrf
	http.Get(statusBase.JoinPath(r.FormValue("service")).String())
}

// Routers on net/http: chi and gorilla/mux route variables.
func Avatar(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.ssrf
	http.Get("https://" + chi.URLParam(r, "domain") + "/avatar.png")
	vars := mux.Vars(r)
	// ruleid: go.ssrf
	http.Get(vars["origin"])
	// ok: go.ssrf
	http.Get("https://cdn.example.com/avatars/" + vars["user"] + ".png")
	fmt.Fprintln(w, "ok")
}

// JSON bodies decoded with encoding/json.
type Webhook struct {
	URL     string `json:"url" form:"url" query:"url"`
	Path    string `json:"path" form:"path" query:"path"`
	Retries int    `json:"retries" form:"retries" query:"retries"`
}

func (p *Proxy) CreateWebhook(w http.ResponseWriter, r *http.Request) {
	var in Webhook
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return
	}
	// ruleid: go.ssrf
	http.Post(in.URL, "application/json", strings.NewReader("{}"))
	// ok: go.ssrf
	http.Get(catalogHost + "/hooks/" + in.Path)
	// ok: go.ssrf
	http.Get(fmt.Sprintf("%s/hooks/%d", catalogHost, in.Retries))
	body, _ := io.ReadAll(r.Body)
	var raw map[string]string
	json.Unmarshal(body, &raw)
	// ruleid: go.ssrf
	http.Get(raw["url"])
	fmt.Fprintln(w, "ok")
}

// Gin: path parameters, query strings, forms and bound bodies.
func (p *Proxy) GinFetch(c *gin.Context) {
	// ruleid: go.ssrf
	http.Get(c.Query("url"))
	// ruleid: go.ssrf
	http.Get("https://" + c.Param("host") + "/feed.xml")
	// ruleid: go.ssrf
	p.client.Post(c.PostForm("callback"), "application/json", nil)
	var in Webhook
	if err := c.ShouldBindJSON(&in); err != nil {
		return
	}
	// ruleid: go.ssrf
	http.NewRequestWithContext(c.Request.Context(), "GET", in.URL, nil)
	// ok: go.ssrf
	http.Get("https://catalog.example.com/products/" + c.Param("id"))
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// Echo: path parameters, query parameters, form values and bound bodies.
func (p *Proxy) EchoFetch(c echo.Context) error {
	hook := new(Webhook)
	if err := c.Bind(hook); err != nil {
		return err
	}
	// ruleid: go.ssrf
	http.Post(hook.URL, "application/json", nil)
	// ruleid: go.ssrf
	http.Get(c.QueryParam("url"))
	// ruleid: go.ssrf
	http.Get(fmt.Sprintf("https://%s/feed.xml", c.Param("host")))
	// ruleid: go.ssrf
	p.client.Get(c.FormValue("target"))
	// ok: go.ssrf
	http.Get(catalogHost + "/products/" + c.Param("id"))
	return c.NoContent(http.StatusOK)
}

// Limits of the shared request source block (go.sql-injection).
type Status int

type Target struct {
	Port   int    `query:"port"`
	Level  Status `query:"level"`
	Origin string `query:"origin"`
}

func (p *Proxy) SourceLimits(c echo.Context) error {
	// The binder of the Echo instance (an echo.Binder interface) is not followed.
	var viaEcho Webhook
	c.Echo().Binder.Bind(&viaEcho, c)
	// todoruleid: go.ssrf
	http.Get(viaEcho.URL)
	var t Target
	echo.BindQueryParams(c, &t)
	// ok: go.ssrf
	http.Get(fmt.Sprintf("http://localhost:%d/", t.Port))
	// A named numeric type is not in the list of clean types, so it stays tainted.
	// todook: go.ssrf
	http.Get(fmt.Sprintf("http://level%d.internal.example.com/", t.Level))
	// A struct declared in another package: its field types are not known here, so the whole
	// struct stays tainted.
	var ext models.Endpoint
	echo.BindQueryParams(c, &ext)
	// todook: go.ssrf
	http.Get(fmt.Sprintf("http://localhost:%d/", ext.Shard))
	// OpenGrep 1.30.0 gives a field of such a struct the type of a same-named field of a struct
	// declared here (Target.Port is an int), so a string field called Port counts as a number.
	// todoruleid: go.ssrf
	http.Get("https://" + ext.Port + ".example.com/")
	return nil
}

// A bind or decode call inside a condition (`if c.ShouldBindJSON(&in) == nil`) fills the struct
// with request data like the `err :=` form. A bound value used only in a comparison does not
// taint what the branch chooses.
type FetchInput struct {
	URL    string   `json:"url" query:"url"`
	Host   string   `json:"host" query:"host"`
	Region string   `json:"region" query:"region"`
	Tags   []string `json:"tags" query:"tags"`
}

func GinBindInCondition(c *gin.Context) {
	var in FetchInput
	if c.ShouldBindJSON(&in) == nil {
		// ruleid: go.ssrf
		http.Get(in.URL)
	}
	var query FetchInput
	if c.ShouldBindQuery(&query) != nil {
		return
	}
	// ruleid: go.ssrf
	http.Get("https://" + query.Host + "/status")
	target := new(FetchInput)
	if c.ShouldBind(target) == nil && target.URL != "" {
		// ruleid: go.ssrf
		http.Head(target.URL)
	}
	var strict FetchInput
	if errors.Is(c.ShouldBindJSON(&strict), io.EOF) {
		return
	}
	// ruleid: go.ssrf
	http.Post(strict.URL, "application/json", nil)
	var empty FetchInput
	if c.ShouldBindJSON(&empty) == io.EOF {
		return
	}
	// ruleid: go.ssrf
	http.NewRequest(http.MethodGet, empty.URL, nil)
	var forced FetchInput
	if c.MustBindWith(&forced, binding.JSON) != nil {
		return
	}
	// ruleid: go.ssrf
	http.DefaultClient.Get(fmt.Sprintf("https://%s/feed.xml", forced.Host))
	// The bound values only compared: the branches choose constants.
	mirror := "eu.mirror.example.com"
	if query.Region == "us" {
		mirror = "us.mirror.example.com"
	}
	// ok: go.ssrf
	http.Get("https://" + mirror + "/status")
	verbose := in.Region == "debug" && in.URL != ""
	// ok: go.ssrf
	http.Get(map[bool]string{true: "https://debug.example.com/", false: "https://api.example.com/"}[verbose])
	tagged := in.Tags != nil
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://tagged-%t.example.com/", tagged))
	switch query.Region {
	case "us":
		// ok: go.ssrf
		http.Get("https://us.mirror.example.com/status")
	}
	// Other comparisons with nil, and calls that fill a variable, stay booleans.
	multi := c.QueryArray("url") != nil
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://multi-%t.example.com/", multi))
	raw, _ := c.GetRawData()
	var shard uint32
	known := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &shard) == nil
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://known-%t.example.com/", known))
	// The success flag of a bind call is a boolean: only its value is clean, and the struct the
	// call fills stays request data.
	var draft FetchInput
	parsed := c.ShouldBindJSON(&draft) == nil
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://valid-%t.example.com/", parsed))
	// ruleid: go.ssrf
	http.Get(draft.URL)
}

func EchoBindInCondition(c echo.Context) error {
	var in FetchInput
	if c.Bind(&in) != nil {
		return nil
	}
	// ruleid: go.ssrf
	http.Get(in.URL)
	var filter FetchInput
	if echo.BindQueryParams(c, &filter) == nil {
		// ruleid: go.ssrf
		http.Get(fmt.Sprintf("https://%s/feed.xml", filter.Host))
	}
	mirror := "eu.mirror.example.com"
	if filter.Region == "us" {
		mirror = "us.mirror.example.com"
	}
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://%s.example.com/", mirror))
	return nil
}

func DecodeInCondition(w http.ResponseWriter, r *http.Request) {
	var in FetchInput
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		return
	}
	// ruleid: go.ssrf
	http.NewRequestWithContext(r.Context(), http.MethodGet, in.URL, nil)
	body, _ := io.ReadAll(r.Body)
	var sub FetchInput
	if json.Unmarshal(body, &sub) == nil {
		// ruleid: go.ssrf
		http.Get("https://" + sub.Host + "/status")
	}
	europe := in.Region == "eu"
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://europe-%t.example.com/", europe))
}

// A sink called inside a comparison (`if httputil.NewSingleHostReverseProxy(...) == nil`) is
// still a sink: only the comparison's value is a boolean. The net/http clients return two values
// and cannot be compared themselves, but they can sit in a callback given to a compared call.
func GinSinkInComparison(c *gin.Context) {
	backend, err := url.Parse(c.Query("backend"))
	if err != nil {
		return
	}
	// ruleid: go.ssrf
	if httputil.NewSingleHostReverseProxy(backend) == nil {
		c.Status(http.StatusBadGateway)
		return
	}
	// ruleid: go.ssrf
	ready := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: c.Param("node")}) != nil
	if !ready {
		c.Status(http.StatusBadGateway)
	}
}

func withRetry(op func() error) error { return op() }

func retryUntil(done func() bool) {}

func RetryFetch(w http.ResponseWriter, r *http.Request) {
	if withRetry(func() error {
		// ruleid: go.ssrf
		_, err := http.Get(r.FormValue("u"))
		return err
	}) != nil {
		http.Error(w, "unreachable", http.StatusBadGateway)
	}
	retryUntil(func() bool {
		// ruleid: go.ssrf
		resp, err := http.Post(r.FormValue("hook"), "application/json", nil)
		return err == nil && resp.StatusCode == http.StatusOK
	})
}

func GinRetryFetch(c *gin.Context) {
	if withRetry(func() error {
		// ruleid: go.ssrf
		_, err := http.Get(c.Query("u"))
		return err
	}) != nil {
		c.Status(http.StatusBadGateway)
	}
}

// Look-alikes: a Get method of another type, httptest-style request builders and a function that
// is not a handler.
type Cache struct{}

func (Cache) Get(key string) (string, error) { return "", nil }

func LookAlikes(w http.ResponseWriter, r *http.Request) {
	var cache Cache
	// ok: go.ssrf
	cache.Get(r.FormValue("key"))
	// ok: go.ssrf
	r.Header.Get(r.FormValue("name"))
	// ok: go.ssrf
	r.URL.Query().Get(r.FormValue("param"))
	fmt.Fprintln(w, "ok")
}

// Reverse proxies (net/http/httputil): the target of NewSingleHostReverseProxy, the URL given to
// ProxyRequest.SetURL in a Rewrite function, and the host a Director or Rewrite function sets on
// the outbound request.
var backendURL, _ = url.Parse("http://backend.internal:8080/")

var shards = map[string]string{"eu": "eu.backend.internal:8080", "us": "us.backend.internal:8080"}

func (p *Proxy) ReverseProxy(w http.ResponseWriter, r *http.Request) {
	target, err := url.Parse(r.FormValue("backend"))
	if err != nil {
		return
	}
	// ruleid: go.ssrf
	httputil.NewSingleHostReverseProxy(target).ServeHTTP(w, r)
	rewrite := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// ruleid: go.ssrf
			pr.SetURL(target)
		},
	}
	rewrite.ServeHTTP(w, r)
	// ruleid: go.ssrf
	httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: r.Header.Get("X-Backend")}).ServeHTTP(w, r)
	fmt.Fprintln(w, "ok")
}

// The inbound request inside a Rewrite or Director function: its headers, query and path are
// request data.
var headerRouted = &httputil.ReverseProxy{
	Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(backendURL)
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.In.Header.Get("X-Backend")
		// ruleid: go.ssrf
		pr.SetURL(&url.URL{Scheme: "https", Host: pr.In.URL.Query().Get("host")})
		// The Host header only: the connection still goes to the target.
		// ok: go.ssrf
		pr.Out.Host = pr.In.Host
	},
}

var directed = &httputil.ReverseProxy{
	Director: func(req *http.Request) {
		req.URL.Scheme = "http"
		// ruleid: go.ssrf
		req.URL.Host = req.Header.Get("X-Backend")
	},
}

func NewTenantProxy() *httputil.ReverseProxy {
	proxy := httputil.NewSingleHostReverseProxy(backendURL)
	next := proxy.Director
	proxy.Director = func(req *http.Request) {
		next(req)
		// ruleid: go.ssrf
		req.URL.Host = req.URL.Query().Get("tenant") + ".backend.internal"
	}
	return proxy
}

var parsedDirector = &httputil.ReverseProxy{
	Director: func(req *http.Request) {
		// ruleid: go.ssrf
		req.URL, _ = url.Parse(req.Header.Get("X-Upstream"))
	},
}

// The safe forms: a fixed or configured target, an allow-list, the inbound path and query on a
// fixed host.
func (p *Proxy) FixedProxy(w http.ResponseWriter, r *http.Request) {
	// ok: go.ssrf
	httputil.NewSingleHostReverseProxy(backendURL).ServeHTTP(w, r)
	configured, _ := url.Parse(p.baseURL)
	// ok: go.ssrf
	httputil.NewSingleHostReverseProxy(configured).ServeHTTP(w, r)
	// ok: go.ssrf
	httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: "backend.internal:8080", Path: r.FormValue("prefix")}).ServeHTTP(w, r)
	fixed := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// ok: go.ssrf
			pr.SetURL(backendURL)
			pr.SetXForwarded()
		},
	}
	fixed.ServeHTTP(w, r)
	fmt.Fprintln(w, "ok")
}

var sharded = &httputil.ReverseProxy{
	Director: func(req *http.Request) {
		req.URL.Scheme = "http"
		// ok: go.ssrf
		req.URL.Host = shards[req.Header.Get("X-Region")]
		req.URL.Path = "/api" + req.URL.Path
		// ok: go.ssrf
		req.Host = backendURL.Host
	},
}

var rewritten = &httputil.ReverseProxy{
	Rewrite: func(pr *httputil.ProxyRequest) {
		// ok: go.ssrf
		pr.SetURL(&url.URL{Scheme: "http", Host: "backend.internal:8080", Path: pr.In.Header.Get("X-Prefix")})
		// ok: go.ssrf
		pr.Out.URL.Host = backendURL.Host
	},
}

// Gin and Echo handlers that proxy to a backend chosen by the request.
func GinProxy(c *gin.Context) {
	remote, err := url.Parse(c.Query("upstream"))
	if err != nil {
		return
	}
	// ruleid: go.ssrf
	proxy := httputil.NewSingleHostReverseProxy(remote)
	proxy.ServeHTTP(c.Writer, c.Request)
}

func EchoProxy(c echo.Context) error {
	// ok: go.ssrf
	proxy := httputil.NewSingleHostReverseProxy(backendURL)
	proxy.ServeHTTP(c.Response(), c.Request())
	remote, err := url.Parse("https://" + c.Param("site") + "/")
	if err != nil {
		return err
	}
	// ruleid: go.ssrf
	httputil.NewSingleHostReverseProxy(remote).ServeHTTP(c.Response(), c.Request())
	return nil
}

// A Director held in a variable, a Rewrite method, a Rewrite function set on the proxy later, and
// the headers of the outbound copy.
func NamedDirector() *httputil.ReverseProxy {
	director := func(req *http.Request) {
		req.URL.Scheme = "http"
		// ruleid: go.ssrf
		req.URL.Host = req.Header.Get("X-Backend")
	}
	return &httputil.ReverseProxy{Director: director}
}

func AssignedDirector() *httputil.ReverseProxy {
	route := func(req *http.Request) {
		// ruleid: go.ssrf
		req.URL.Host = req.URL.Query().Get("node") + ".backend.internal"
	}
	proxy := &httputil.ReverseProxy{}
	proxy.Director = route
	return proxy
}

func FixedDirector() *httputil.ReverseProxy {
	director := func(req *http.Request) {
		req.URL.Scheme = backendURL.Scheme
		// ok: go.ssrf
		req.URL.Host = backendURL.Host
	}
	proxy := &httputil.ReverseProxy{}
	proxy.Director = director
	return proxy
}

type Gateway struct{}

func (g *Gateway) rewrite(pr *httputil.ProxyRequest) {
	// ruleid: go.ssrf
	pr.SetURL(&url.URL{Scheme: "http", Host: pr.In.Header.Get("X-Host")})
}

func (g *Gateway) Serve(w http.ResponseWriter, r *http.Request) {
	upstream, _ := url.Parse(r.URL.Query().Get("to"))
	proxy := httputil.ReverseProxy{}
	proxy.Rewrite = func(pr *httputil.ProxyRequest) {
		// ruleid: go.ssrf
		pr.SetURL(upstream)
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.Out.Header.Get("X-Host")
		// ok: go.ssrf
		pr.Out.URL.Path = pr.In.URL.Path
	}
	proxy.ServeHTTP(w, r)
}

// Each request field and method of In, and the request data Out copies from it.
var everyField = &httputil.ReverseProxy{
	Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(backendURL)
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.In.Form.Get("host")
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.In.PostForm.Get("host")
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.In.MultipartForm.Value["host"][0]
		inBody, _ := io.ReadAll(pr.In.Body)
		// ruleid: go.ssrf
		pr.Out.URL.Host = string(inBody)
		// ruleid: go.ssrf
		pr.SetURL(&url.URL{Scheme: "https", Host: pr.In.RequestURI})
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.In.FormValue("host")
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.In.PostFormValue("host")
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.In.PathValue("host")
		inCookie, _ := pr.In.Cookie("backend")
		// ruleid: go.ssrf
		pr.Out.URL.Host = inCookie.Value
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.In.Cookies()[0].Value
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.In.Referer()
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.In.UserAgent()
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.Out.Form.Get("host")
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.Out.PostForm.Get("host")
		// ruleid: go.ssrf
		pr.Out.URL.Host = pr.Out.MultipartForm.Value["host"][0]
		outBody, _ := io.ReadAll(pr.Out.Body)
		// ruleid: go.ssrf
		pr.Out.URL.Host = string(outBody)
	},
}

// Out's methods, in a function that sets no field of Out (a call on Out reads all of it).
var everyMethod = &httputil.ReverseProxy{
	Rewrite: func(pr *httputil.ProxyRequest) {
		// ruleid: go.ssrf
		pr.SetURL(&url.URL{Scheme: "https", Host: pr.Out.FormValue("host")})
		// ruleid: go.ssrf
		pr.SetURL(&url.URL{Scheme: "https", Host: pr.Out.PostFormValue("host")})
		// ruleid: go.ssrf
		pr.SetURL(&url.URL{Scheme: "https", Host: pr.Out.PathValue("host")})
		outCookie, _ := pr.Out.Cookie("backend")
		// ruleid: go.ssrf
		pr.SetURL(&url.URL{Scheme: "https", Host: outCookie.Value})
		// ruleid: go.ssrf
		pr.SetURL(&url.URL{Scheme: "https", Host: pr.Out.Cookies()[0].Value})
		// ruleid: go.ssrf
		pr.SetURL(&url.URL{Scheme: "https", Host: pr.Out.Referer()})
		// ruleid: go.ssrf
		pr.SetURL(&url.URL{Scheme: "https", Host: pr.Out.UserAgent()})
	},
}

// The outbound URL after SetURL is the fixed target, and a Director that routes by the Host
// header is not followed (Host is not a source).
var versioned = &httputil.ReverseProxy{
	Rewrite: func(pr *httputil.ProxyRequest) {
		pr.SetURL(backendURL)
		// ok: go.ssrf
		pr.Out.URL = pr.Out.URL.JoinPath("v2")
	},
}

var byHostHeader = &httputil.ReverseProxy{
	Director: func(req *http.Request) {
		req.URL.Scheme = "http"
		// todoruleid: go.ssrf
		req.URL.Host = req.Host
	},
}

// Director methods and look-alikes.
type Balancer struct{ next string }

// A Director written as a method is not recognised as one.
func (b *Balancer) direct(req *http.Request) {
	// todoruleid: go.ssrf
	req.URL.Host = req.Header.Get("X-Backend")
}

func (b *Balancer) Proxy() *httputil.ReverseProxy {
	return &httputil.ReverseProxy{Director: b.direct}
}

// Setting the host of the inbound request in a handler does not send anything.
func (b *Balancer) Rewrite(w http.ResponseWriter, r *http.Request) {
	// ok: go.ssrf
	r.URL.Host = r.Header.Get("X-Original-Host")
	var link Link
	// ok: go.ssrf
	link.SetURL(r.FormValue("url"))
	fmt.Fprintln(w, r.URL.String())
}

type Link struct{ href string }

func (l *Link) SetURL(u string) { l.href = u }

func fetchStatus(ctx context.Context, endpoint string) (*http.Response, error) {
	// ok: go.ssrf
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

// Test support: a handler inside a function that takes a *testing.T, *testing.B, *testing.F,
// *testing.M or testing.TB serves only the requests of its own test (an httptest server, a
// subtest, TestMain), in a _test.go file or in a helper package.
func NewFixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ok: go.ssrf
		resp, err := http.Get(r.Header.Get("X-Upstream"))
		if err == nil {
			io.Copy(w, resp.Body)
		}
	}))
}

func recordingServer(tb testing.TB) (*httptest.Server, error) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		// ok: go.ssrf
		http.Post(r.FormValue("callback"), "application/json", strings.NewReader(string(body)))
	}))
	return srv, nil
}

func TestPreview(t *testing.T) {
	t.Run("served", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// ok: go.ssrf
			http.Get(r.FormValue("url"))
		}))
		defer srv.Close()
	})
}

func BenchmarkGinFetch(b *testing.B) {
	router := gin.New()
	router.GET("/fetch", func(c *gin.Context) {
		// ok: go.ssrf
		http.Get(c.Query("url"))
	})
}

func FuzzEchoFetch(f *testing.F) {
	e := echo.New()
	e.GET("/fetch", func(c echo.Context) error {
		// ok: go.ssrf
		_, err := http.Head(c.QueryParam("url"))
		return err
	})
}

var fixtureCase = func(t *testing.T) {
	http.HandleFunc("/cases/", func(w http.ResponseWriter, r *http.Request) {
		// ok: go.ssrf
		http.Get("https://" + r.FormValue("host") + "/status")
	})
}

func TestMain(m *testing.M) {
	http.HandleFunc("/fixtures/", func(w http.ResponseWriter, r *http.Request) {
		// ok: go.ssrf
		req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, r.URL.Query().Get("url"), nil)
		http.DefaultClient.Do(req)
	})
	os.Exit(m.Run())
}

type fixtureSuite struct{ client *http.Client }

func (s *fixtureSuite) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// ok: go.ssrf
		resp, _ := s.client.Get(r.URL.Query().Get("url"))
		defer resp.Body.Close()
	}
}

// The same handlers outside test support are reported: a parameter of another type named T, or
// a handler whose name starts with Test, is not a test.
type Theme struct{ T string }

func Preview(t *Theme, w http.ResponseWriter, r *http.Request) {
	// ruleid: go.ssrf
	http.Get(r.URL.Query().Get("base") + "/themes/" + t.T)
}

func TestPage(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.ssrf
	http.Get(r.FormValue("url"))
}

func ServeFixtures() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ruleid: go.ssrf
		resp, err := http.Get(r.Header.Get("X-Upstream"))
		if err == nil {
			io.Copy(w, resp.Body)
		}
	}))
}

// A handler declared at the top level of a test file, outside any function that takes a testing
// parameter, is still reported.
func fixtureHandler(w http.ResponseWriter, r *http.Request) {
	// todook: go.ssrf
	http.Get(r.FormValue("url"))
}

func TestFixtureHandler(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(fixtureHandler))
	defer srv.Close()
}

// Fiber v2: direct accessors, scalar helpers, and *Parser binders on *fiber.Ctx.
func (p *Proxy) FiberV2Fetch(c *fiber.Ctx) error {
	// ruleid: go.ssrf
	http.Get(c.Query("url"))
	// ruleid: go.ssrf
	http.Get("https://" + c.Params("host") + "/feed.xml")
	// ruleid: go.ssrf
	p.client.Post(c.FormValue("callback"), "application/json", nil)
	// ruleid: go.ssrf
	http.Get(c.Get("X-Upstream"))
	// ruleid: go.ssrf
	http.Get("https://" + c.Cookies("region") + ".example.com/health")
	// ruleid: go.ssrf
	http.Get(string(c.Body()))
	// ruleid: go.ssrf
	http.Get(string(c.Request().Body()))
	// ruleid: go.ssrf
	http.Get(string(c.Request().Header.Peek("X-Upstream")))
	// ruleid: go.ssrf
	http.Get(c.BaseURL() + "/health")
	// ruleid: go.ssrf
	http.Get("https://" + c.Hostname() + "/health")
	var b1 Webhook
	if err := c.BodyParser(&b1); err != nil {
		return err
	}
	// ruleid: go.ssrf
	http.Post(b1.URL, "application/json", nil)
	// ok: go.ssrf
	http.Get(fmt.Sprintf("%s/hooks/%d", catalogHost, b1.Retries))
	var b2 Webhook
	if c.QueryParser(&b2) == nil {
		// ruleid: go.ssrf
		http.Get(b2.URL)
	}
	var b3 Webhook
	c.ParamsParser(&b3)
	// ruleid: go.ssrf
	http.Get(b3.URL)
	var b4 Webhook
	c.ReqHeaderParser(&b4)
	// ruleid: go.ssrf
	http.Get(b4.URL)
	var b5 Webhook
	c.CookieParser(&b5)
	// ruleid: go.ssrf
	http.Get(b5.URL)
	p1 := new(Webhook)
	c.BodyParser(p1)
	// ruleid: go.ssrf
	http.Get(p1.URL)
	p2 := &Webhook{}
	c.QueryParser(p2)
	// ruleid: go.ssrf
	http.Get(p2.URL)
	p3 := new(Webhook)
	c.ParamsParser(p3)
	// ruleid: go.ssrf
	http.Get(p3.URL)
	p4 := &Webhook{}
	c.ReqHeaderParser(p4)
	// ruleid: go.ssrf
	http.Get(p4.URL)
	p5 := new(Webhook)
	c.CookieParser(p5)
	// ruleid: go.ssrf
	http.Get(p5.URL)
	// Safe forms: fixed origin, request's own path/OriginalURL after a base, scalar helpers.
	// ok: go.ssrf
	http.Get(catalogHost + "/products/" + c.Params("id"))
	// ok: go.ssrf
	http.Get(p.baseURL + c.Path())
	// ok: go.ssrf
	http.Get(p.baseURL + c.OriginalURL())
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://shard%d.example.com/", c.QueryInt("shard")))
	paramShard, _ := c.ParamsInt("shard")
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://shard%d.example.com/", paramShard))
	return c.SendString("ok")
}

// Fiber v3: fiber.Ctx interface (non-pointer) direct accessors and unified c.Bind() API.
func (p *Proxy) FiberV3Fetch(c fiberv3.Ctx) error {
	// ruleid: go.ssrf
	http.Get(c.Query("url"))
	// ruleid: go.ssrf
	http.Get("https://" + c.Params("host") + "/feed.xml")
	// ruleid: go.ssrf
	http.Get(string(c.Request().Body()))
	// ruleid: go.ssrf
	http.Get(string(c.Request().Header.Peek("X-Upstream")))
	var in Webhook
	if err := c.Bind().Body(&in); err != nil {
		return err
	}
	// ruleid: go.ssrf
	http.Post(in.URL, "application/json", nil)
	// ok: go.ssrf
	http.Get(fmt.Sprintf("%s/hooks/%d", catalogHost, in.Retries))
	var auto Webhook
	if c.Bind().WithAutoHandling().Query(&auto) == nil {
		// ruleid: go.ssrf
		http.Get(auto.URL)
	}
	p1 := new(Webhook)
	c.Bind().JSON(p1)
	// ruleid: go.ssrf
	http.Get(p1.URL)
	p2 := &Webhook{}
	c.Bind().WithAutoHandling().All(p2)
	// ruleid: go.ssrf
	http.Get(p2.URL)
	// RespHeader reads response headers, not request input.
	var r1 Webhook
	c.Bind().RespHeader(&r1)
	// ok: go.ssrf
	http.Get(r1.URL)
	var r2 Webhook
	c.Bind().WithAutoHandling().RespHeader(&r2)
	// ok: go.ssrf
	http.Get(r2.URL)
	pr1 := new(Webhook)
	c.Bind().RespHeader(pr1)
	// ok: go.ssrf
	http.Get(pr1.URL)
	pr2 := &Webhook{}
	c.Bind().WithAutoHandling().RespHeader(pr2)
	// ok: go.ssrf
	http.Get(pr2.URL)
	// Fiber v3 generic package-level accessors.
	// ruleid: go.ssrf
	http.Get(fiberv3.Query[string](c, "url"))
	// ruleid: go.ssrf
	http.Get(fiberv3.Params[string](c, "target"))
	// ruleid: go.ssrf
	http.Get(fiberv3.GetReqHeader[string](c, "X-Callback"))
	// ok: go.ssrf
	http.Get(p.baseURL + c.Path())
	// ok: go.ssrf
	http.Get(p.baseURL + c.OriginalURL())
	// ok: go.ssrf
	http.Get(fmt.Sprintf("https://shard%d.example.com/", fiberv3.Query[int](c, "shard")))
	return c.SendString("ok")
}

func TestFiberFetch(t *testing.T) {
	app := fiber.New()
	app.Get("/proxy", func(c *fiber.Ctx) error {
		// ok: go.ssrf
		_, err := http.Get(c.Query("url"))
		return err
	})
}

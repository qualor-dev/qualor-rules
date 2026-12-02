package views

import (
	"bytes"
	"embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
	texttemplate "text/template"

	"example.com/shop/models"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	fiberv3 "github.com/gofiber/fiber/v3"
	"github.com/gorilla/mux"
	"github.com/labstack/echo/v4"
)

//go:embed templates
var files embed.FS

var funcs = template.FuncMap{"upper": strings.ToUpper}

type Mailer struct {
	layout *template.Template
}

// net/http: request data in the text of a template that is parsed.
func (m *Mailer) Preview(w http.ResponseWriter, r *http.Request) {
	text := r.FormValue("template")
	// ruleid: go.template-injection
	t, err := template.New("preview").Parse(text)
	if err != nil {
		return
	}
	t.Execute(w, nil)
	// ruleid: go.template-injection
	template.Must(template.New("greeting").Parse("<p>Hello, " + r.URL.Query().Get("name") + "</p>"))
	// ruleid: go.template-injection
	template.New("x").Funcs(funcs).Parse(fmt.Sprintf("<h1>%s</h1>", r.PostFormValue("title")))
	// ruleid: go.template-injection
	template.New("x").Delims("[[", "]]").Parse(r.Header.Get("X-Template"))
	// ruleid: go.template-injection
	texttemplate.New("mail").Parse("Dear " + r.PathValue("name") + ",")
	cookie, _ := r.Cookie("layout")
	base := template.New("base")
	// ruleid: go.template-injection
	base.Parse(cookie.Value)
	// ruleid: go.template-injection
	base.New("footer").Parse(r.FormValue("footer"))
	// ruleid: go.template-injection
	m.layout.New("body").Parse(r.FormValue("body"))
	clone, _ := m.layout.Clone()
	// ruleid: go.template-injection
	clone.Parse(r.FormValue("override"))
	body, _ := io.ReadAll(r.Body)
	// ruleid: go.template-injection
	template.New("raw").Parse(string(body))
}

// The safe forms: request data given to Execute as data, templates from files or constants.
var page = template.Must(template.ParseFS(files, "templates/*.html"))

func (m *Mailer) SafePreview(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ok: go.template-injection
	t := template.Must(template.New("greeting").Parse("<p>Hello, {{.}}</p>"))
	// ok: go.template-injection
	t.Execute(w, name)
	// ok: go.template-injection
	page.ExecuteTemplate(w, "index.html", map[string]string{"Name": name})
	// ok: go.template-injection
	texttemplate.Must(texttemplate.New("mail").Parse("Dear {{.Name}},")).Execute(w, map[string]string{"Name": name})
	// ok: go.template-injection
	m.layout.Execute(w, r.FormValue("body"))
	n, err := strconv.Atoi(r.FormValue("columns"))
	if err != nil {
		return
	}
	// ok: go.template-injection
	template.New("grid").Parse(fmt.Sprintf(`<div class="grid-%d">{{.}}</div>`, n))
	// ok: go.template-injection
	template.ParseFiles("templates/report.html")
}

// Allow-lists: a map literal of constant template texts.
var layouts = map[string]string{
	"plain": "<p>{{.}}</p>",
	"bold":  "<p><b>{{.}}</b></p>", // used for alerts
}

func Layout(w http.ResponseWriter, r *http.Request) {
	// ok: go.template-injection
	t, _ := template.New("layout").Parse(layouts[r.FormValue("layout")])
	t.Execute(w, r.FormValue("message"))
	filled := map[string]string{"custom": r.FormValue("custom")}
	// ruleid: go.template-injection
	template.New("layout").Parse(filled["custom"])
	text, ok := layouts[r.FormValue("layout")]
	if !ok {
		text = r.FormValue("layout")
	}
	// ruleid: go.template-injection
	template.New("layout").Parse(text)
}

// Escaping the text for HTML does not remove template actions: "{{" passes through.
func Escaped(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.template-injection
	template.New("x").Parse(template.HTMLEscapeString(r.FormValue("text")))
}

// Look-alikes: parsers of other packages.
func Parsers(w http.ResponseWriter, r *http.Request) {
	// ok: go.template-injection
	time.Parse(time.RFC3339, r.FormValue("since"))
	var cfg map[string]any
	// ok: go.template-injection
	json.Unmarshal([]byte(r.FormValue("cfg")), &cfg)
	fmt.Fprintln(w, "ok")
}

// A template passed in as a parameter (its type is known).
func Extend(t *template.Template) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// ruleid: go.template-injection
		t.Parse(r.FormValue("block"))
	}
}

// A clone of a package-level template, and a template derived from one.
var shell = template.Must(template.New("shell").Parse("<main>{{template \"body\" .}}</main>"))

func Customise(w http.ResponseWriter, r *http.Request) {
	custom, err := shell.Clone()
	if err != nil {
		return
	}
	// ruleid: go.template-injection
	custom.Parse(r.FormValue("body"))
	// ruleid: go.template-injection
	shell.New("body").Parse(r.FormValue("body"))
	// ok: go.template-injection
	custom.Execute(w, r.FormValue("body"))
}

// A template returned by a function of another package is not followed.
func Override(w http.ResponseWriter, r *http.Request) {
	// todoruleid: go.template-injection
	models.Templates().Lookup("page").Parse(r.FormValue("block"))
}

// Routers on net/http: chi and gorilla/mux route variables.
func Snippet(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.template-injection
	template.New("snippet").Parse(chi.URLParam(r, "snippet"))
	vars := mux.Vars(r)
	// ruleid: go.template-injection
	texttemplate.New("snippet").Parse(vars["snippet"])
	// ok: go.template-injection
	template.Must(template.New("s").Parse("{{.}}")).Execute(w, vars["snippet"])
}

// JSON bodies decoded with encoding/json.
type Campaign struct {
	Subject  string `json:"subject" form:"subject" query:"subject"`
	Template string `json:"template" form:"template" query:"template"`
	Width    int    `json:"width" form:"width" query:"width"`
}

func CreateCampaign(w http.ResponseWriter, r *http.Request) {
	var in Campaign
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return
	}
	// ruleid: go.template-injection
	texttemplate.New(in.Subject).Parse(in.Template)
	// ok: go.template-injection
	template.New("banner").Parse(fmt.Sprintf(`<img width="%d" src="{{.}}">`, in.Width))
	// ok: go.template-injection
	template.Must(template.New("subject").Parse("{{.}}")).Execute(w, in.Subject)
}

// Gin: path parameters, query strings, forms and bound bodies.
func GinPreview(c *gin.Context) {
	// ruleid: go.template-injection
	template.New("x").Parse(c.Query("tpl"))
	// ruleid: go.template-injection
	template.New("x").Parse("<p>" + c.Param("greeting") + "</p>")
	var in Campaign
	if err := c.ShouldBindJSON(&in); err != nil {
		return
	}
	// ruleid: go.template-injection
	texttemplate.New("x").Parse(in.Template)
	// The request data as template data (Gin renders html/template).
	// ok: go.template-injection
	c.HTML(http.StatusOK, "preview.tmpl", gin.H{"subject": in.Subject})
}

// Echo: path parameters, query parameters, form values and bound bodies.
func EchoPreview(c echo.Context) error {
	campaign := new(Campaign)
	if err := c.Bind(campaign); err != nil {
		return err
	}
	// ruleid: go.template-injection
	template.New("x").Parse(campaign.Template)
	// ruleid: go.template-injection
	template.New("x").Parse(c.FormValue("tpl"))
	// ruleid: go.template-injection
	template.New("x").Parse(c.QueryParam("tpl"))
	// ok: go.template-injection
	return c.Render(http.StatusOK, "preview", campaign)
}

// A bind or decode call inside a condition (`if c.ShouldBindJSON(&in) == nil`) fills the struct
// with request data like the `err :=` form. A bound value used only in a comparison does not
// taint what the branch chooses.
type LayoutInput struct {
	Body   string   `json:"body" query:"body"`
	Footer string   `json:"footer" query:"footer"`
	Style  string   `json:"style" query:"style"`
	Tags   []string `json:"tags" query:"tags"`
}

func GinBindInCondition(c *gin.Context) {
	var in LayoutInput
	if c.ShouldBindJSON(&in) == nil {
		// ruleid: go.template-injection
		template.New("body").Parse(in.Body)
	}
	var query LayoutInput
	if c.ShouldBindQuery(&query) != nil {
		return
	}
	// ruleid: go.template-injection
	template.New("footer").Parse("<footer>" + query.Footer + "</footer>")
	target := new(LayoutInput)
	if c.ShouldBind(target) == nil && target.Body != "" {
		// ruleid: go.template-injection
		texttemplate.New("body").Parse(target.Body)
	}
	var strict LayoutInput
	if errors.Is(c.ShouldBindJSON(&strict), io.EOF) {
		return
	}
	// ruleid: go.template-injection
	template.New("body").Funcs(funcs).Parse(strict.Body)
	var empty LayoutInput
	if c.ShouldBindJSON(&empty) == io.EOF {
		return
	}
	// ruleid: go.template-injection
	template.New("body").Parse(empty.Body)
	var forced LayoutInput
	if c.MustBindWith(&forced, binding.JSON) != nil {
		return
	}
	// ruleid: go.template-injection
	template.New("footer").Parse(fmt.Sprintf("<footer>%s</footer>", forced.Footer))
	// The bound values only compared: the branches choose constants.
	layout := "<main>{{.}}</main>"
	if query.Style == "wide" {
		layout = `<main class="wide">{{.}}</main>`
	}
	// ok: go.template-injection
	template.New("layout").Parse(layout)
	verbose := in.Style == "debug" && in.Body != ""
	// ok: go.template-injection
	template.New("layout").Parse(map[bool]string{true: "<pre>{{.}}</pre>", false: "<p>{{.}}</p>"}[verbose])
	tagged := in.Tags != nil
	// ok: go.template-injection
	template.New("layout").Parse(fmt.Sprintf(`<main data-tagged="%t">{{.}}</main>`, tagged))
	switch query.Style {
	case "wide":
		// ok: go.template-injection
		template.New("layout").Parse(`<main class="wide">{{.}}</main>`)
	}
	// Other comparisons with nil, and calls that fill a variable, stay booleans.
	multi := c.QueryArray("tag") != nil
	// ok: go.template-injection
	template.New("layout").Parse(fmt.Sprintf(`<main data-multi="%t">{{.}}</main>`, multi))
	raw, _ := c.GetRawData()
	var revision uint32
	known := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &revision) == nil
	// ok: go.template-injection
	template.New("layout").Parse(fmt.Sprintf(`<main data-known="%t">{{.}}</main>`, known))
	// The success flag of a bind call is a boolean: only its value is clean, and the struct the
	// call fills stays request data.
	var draft LayoutInput
	parsed := c.ShouldBindJSON(&draft) == nil
	// ok: go.template-injection
	template.New("layout").Parse(fmt.Sprintf(`<main data-valid="%t">{{.}}</main>`, parsed))
	// ruleid: go.template-injection
	template.New("draft").Parse(draft.Body)
}

func EchoBindInCondition(c echo.Context) error {
	var in LayoutInput
	if c.Bind(&in) != nil {
		return nil
	}
	// ruleid: go.template-injection
	template.New("body").Parse(in.Body)
	var filter LayoutInput
	if echo.BindQueryParams(c, &filter) == nil {
		// ruleid: go.template-injection
		texttemplate.New("footer").Parse(filter.Footer)
	}
	layout := "<main>{{.}}</main>"
	if filter.Style == "wide" {
		layout = `<main class="wide">{{.}}</main>`
	}
	// ok: go.template-injection
	template.New("layout").Parse(layout)
	return nil
}

func DecodeInCondition(w http.ResponseWriter, r *http.Request) {
	var in LayoutInput
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		return
	}
	// ruleid: go.template-injection
	template.New("body").Parse(in.Body)
	body, _ := io.ReadAll(r.Body)
	var sub LayoutInput
	if json.Unmarshal(body, &sub) == nil {
		// ruleid: go.template-injection
		template.New("footer").Parse("<footer>" + sub.Footer + "</footer>")
	}
	wide := in.Style == "wide"
	// ok: go.template-injection
	template.New("layout").Parse(fmt.Sprintf(`<main data-wide="%t">{{.}}</main>`, wide))
}

// A sink nested in a call whose result is compared (`if template.Must(template.New(...).Parse(...))
// == nil`) is still a sink: only the comparison's value is a boolean. Parse alone returns two
// values and cannot be compared itself, but it can sit in a callback given to a compared call.
func GinSinkInComparison(c *gin.Context) {
	// ruleid: go.template-injection
	if template.Must(template.New("note").Parse(c.Query("tpl"))) == nil {
		c.Status(http.StatusBadRequest)
		return
	}
	// ruleid: go.template-injection
	compiled := template.Must(template.New("card").Parse("<div>"+c.PostForm("card")+"</div>")) != nil
	if !compiled {
		c.Status(http.StatusBadRequest)
	}
}

func withRetry(op func() error) error { return op() }

func retryUntil(done func() bool) {}

func RetryParse(c *gin.Context) {
	if withRetry(func() error {
		// ruleid: go.template-injection
		_, err := template.New("retry").Parse(c.Query("tpl"))
		return err
	}) != nil {
		c.Status(http.StatusBadRequest)
	}
	retryUntil(func() bool {
		// ruleid: go.template-injection
		return texttemplate.Must(texttemplate.New("mail").Parse(c.PostForm("mail"))) != nil
	})
}

// Limits of the shared request source block (go.sql-injection).
type Status int

type Grid struct {
	Columns int    `query:"columns"`
	Level   Status `query:"level"`
	Title   string `query:"title"`
}

func SourceLimits(c echo.Context) error {
	// The binder of the Echo instance (an echo.Binder interface) is not followed.
	var viaEcho Campaign
	c.Echo().Binder.Bind(&viaEcho, c)
	// todoruleid: go.template-injection
	template.New("x").Parse(viaEcho.Template)
	var g Grid
	echo.BindQueryParams(c, &g)
	// ok: go.template-injection
	template.New("x").Parse(fmt.Sprintf(`<div class="cols-%d">{{.}}</div>`, g.Columns))
	// A named numeric type is not in the list of clean types, so it stays tainted.
	// todook: go.template-injection
	template.New("x").Parse(fmt.Sprintf(`<div class="level-%d">{{.}}</div>`, g.Level))
	// A struct declared in another package: its field types are not known here, so the whole
	// struct stays tainted.
	var ext models.Layout
	echo.BindQueryParams(c, &ext)
	// todook: go.template-injection
	template.New("x").Parse(fmt.Sprintf(`<div class="rows-%d">{{.}}</div>`, ext.Rows))
	// OpenGrep 1.30.0 gives a field of such a struct the type of a same-named field of a struct
	// declared here (Grid.Columns is an int), so a string field called Columns counts as a number.
	// todoruleid: go.template-injection
	template.New("x").Parse(ext.Columns)
	return nil
}

// Look-alikes: a Parse method of another type, and a function that is not a handler.
type Config struct{}

func (Config) Parse(text string) error { return nil }

func LookAlikes(w http.ResponseWriter, r *http.Request) {
	var cfg Config
	// ok: go.template-injection
	cfg.Parse(r.FormValue("config"))
	fmt.Fprintln(w, "ok")
}

func compile(name, text string) (*template.Template, error) {
	// ok: go.template-injection
	return template.New(name).Parse(text)
}

// Test support: a handler inside a function that takes a *testing.T, *testing.B, *testing.F,
// *testing.M or testing.TB serves only the requests of its own test (an httptest server, a
// subtest, TestMain), in a _test.go file or in a helper package.
func NewFixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ok: go.template-injection
		tmpl, _ := template.New("fixture").Parse(r.URL.Query().Get("tpl"))
		tmpl.Execute(w, nil)
	}))
}

func recordingServer(tb testing.TB) (*httptest.Server, error) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		// ok: go.template-injection
		texttemplate.New("recorded").Parse(string(body))
	}))
	return srv, nil
}

func TestRender(t *testing.T) {
	t.Run("renders", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// ok: go.template-injection
			template.New("x").Parse(r.FormValue("template"))
		}))
		defer srv.Close()
	})
}

func BenchmarkGinRender(b *testing.B) {
	router := gin.New()
	router.GET("/render", func(c *gin.Context) {
		// ok: go.template-injection
		template.New("x").Parse(c.Query("tpl"))
	})
}

func FuzzEchoRender(f *testing.F) {
	e := echo.New()
	e.GET("/render", func(c echo.Context) error {
		// ok: go.template-injection
		_, err := template.New("x").Parse(c.QueryParam("tpl"))
		return err
	})
}

var fixtureCase = func(t *testing.T) {
	http.HandleFunc("/cases/", func(w http.ResponseWriter, r *http.Request) {
		// ok: go.template-injection
		template.New("case").Parse("<p>" + r.FormValue("body") + "</p>")
	})
}

func TestMain(m *testing.M) {
	http.HandleFunc("/fixtures/", func(w http.ResponseWriter, r *http.Request) {
		// ok: go.template-injection
		template.New("fixture").Parse(r.URL.Query().Get("tpl"))
	})
	os.Exit(m.Run())
}

type fixtureSuite struct{ layout *template.Template }

func (s *fixtureSuite) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// ok: go.template-injection
		s.layout.New("body").Parse(r.URL.Query().Get("tpl"))
		s.layout.Execute(w, nil)
	}
}

// The same handlers outside test support are reported: a parameter of another type named T, or
// a handler whose name starts with Test, is not a test.
type Theme struct{ T string }

func Preview(t *Theme, w http.ResponseWriter, r *http.Request) {
	// ruleid: go.template-injection
	template.New("theme").Parse(r.URL.Query().Get("header") + t.T)
}

func TestPage(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.template-injection
	template.New("page").Parse(r.FormValue("template"))
}

func ServeFixtures() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ruleid: go.template-injection
		tmpl, _ := template.New("fixture").Parse(r.URL.Query().Get("tpl"))
		tmpl.Execute(w, nil)
	}))
}

// A handler declared at the top level of a test file, outside any function that takes a testing
// parameter, is still reported.
func fixtureHandler(w http.ResponseWriter, r *http.Request) {
	// todook: go.template-injection
	template.New("page").Parse(r.FormValue("template"))
}

func TestFixtureHandler(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(fixtureHandler))
	defer srv.Close()
}

// Fiber v2: direct accessors, scalar helpers, and *Parser binders on *fiber.Ctx.
func FiberV2Preview(c *fiber.Ctx) error {
	// ruleid: go.template-injection
	template.New("x").Parse(c.Query("tpl"))
	// ruleid: go.template-injection
	template.New("x").Parse("<p>" + c.Params("greeting") + "</p>")
	// ruleid: go.template-injection
	template.New("x").Parse(c.FormValue("tpl"))
	// ruleid: go.template-injection
	template.New("x").Parse(c.Get("X-Template"))
	// ruleid: go.template-injection
	template.New("x").Parse(c.Cookies("layout"))
	// ruleid: go.template-injection
	template.New("x").Parse(string(c.Body()))
	// ruleid: go.template-injection
	template.New("x").Parse(string(c.Request().Body()))
	// ruleid: go.template-injection
	template.New("x").Parse(string(c.Request().Header.Peek("X-Template")))
	var b1 Campaign
	if err := c.BodyParser(&b1); err != nil {
		return err
	}
	// ruleid: go.template-injection
	texttemplate.New("x").Parse(b1.Template)
	// ok: go.template-injection
	template.New("banner").Parse(fmt.Sprintf(`<img width="%d" src="{{.}}">`, b1.Width))
	var b2 Campaign
	if c.QueryParser(&b2) == nil {
		// ruleid: go.template-injection
		template.New("x").Parse(b2.Template)
	}
	var b3 Campaign
	c.ParamsParser(&b3)
	// ruleid: go.template-injection
	template.New("x").Parse(b3.Template)
	var b4 Campaign
	c.ReqHeaderParser(&b4)
	// ruleid: go.template-injection
	template.New("x").Parse(b4.Template)
	var b5 Campaign
	c.CookieParser(&b5)
	// ruleid: go.template-injection
	template.New("x").Parse(b5.Template)
	p1 := new(Campaign)
	c.BodyParser(p1)
	// ruleid: go.template-injection
	template.New("x").Parse(p1.Template)
	p2 := &Campaign{}
	c.QueryParser(p2)
	// ruleid: go.template-injection
	template.New("x").Parse(p2.Template)
	p3 := new(Campaign)
	c.ParamsParser(p3)
	// ruleid: go.template-injection
	template.New("x").Parse(p3.Template)
	p4 := &Campaign{}
	c.ReqHeaderParser(p4)
	// ruleid: go.template-injection
	template.New("x").Parse(p4.Template)
	p5 := new(Campaign)
	c.CookieParser(p5)
	// ruleid: go.template-injection
	template.New("x").Parse(p5.Template)
	// Safe forms: scalar helpers, allow-list lookup, rendering a fixed view with data.
	// ok: go.template-injection
	template.New("grid").Parse(fmt.Sprintf(`<div class="grid-%d">{{.}}</div>`, c.QueryInt("cols")))
	paramCols, _ := c.ParamsInt("cols")
	// ok: go.template-injection
	template.New("grid").Parse(fmt.Sprintf(`<div class="grid-%d">{{.}}</div>`, paramCols))
	// ok: go.template-injection
	template.New("layout").Parse(layouts[c.Query("layout")])
	// ok: go.template-injection
	return c.Render("preview", fiber.Map{"subject": b1.Subject})
}

// Fiber v3: fiber.Ctx interface (non-pointer) direct accessors and unified c.Bind() API.
func FiberV3Preview(c fiberv3.Ctx) error {
	// ruleid: go.template-injection
	template.New("x").Parse(c.Query("tpl"))
	// ruleid: go.template-injection
	template.New("x").Parse("<p>" + c.Params("greeting") + "</p>")
	// ruleid: go.template-injection
	template.New("x").Parse(string(c.Request().Body()))
	// ruleid: go.template-injection
	template.New("x").Parse(string(c.Request().Header.Peek("X-Template")))
	var in Campaign
	if err := c.Bind().Body(&in); err != nil {
		return err
	}
	// ruleid: go.template-injection
	texttemplate.New("x").Parse(in.Template)
	// ok: go.template-injection
	template.New("banner").Parse(fmt.Sprintf(`<img width="%d" src="{{.}}">`, in.Width))
	var auto Campaign
	if c.Bind().WithAutoHandling().Query(&auto) == nil {
		// ruleid: go.template-injection
		template.New("x").Parse(auto.Template)
	}
	p1 := new(Campaign)
	c.Bind().JSON(p1)
	// ruleid: go.template-injection
	template.New("x").Parse(p1.Template)
	p2 := &Campaign{}
	c.Bind().WithAutoHandling().All(p2)
	// ruleid: go.template-injection
	template.New("x").Parse(p2.Template)
	// RespHeader reads response headers, not request input.
	var r1 Campaign
	c.Bind().RespHeader(&r1)
	// ok: go.template-injection
	template.New("x").Parse(r1.Template)
	var r2 Campaign
	c.Bind().WithAutoHandling().RespHeader(&r2)
	// ok: go.template-injection
	template.New("x").Parse(r2.Template)
	pr1 := new(Campaign)
	c.Bind().RespHeader(pr1)
	// ok: go.template-injection
	template.New("x").Parse(pr1.Template)
	pr2 := &Campaign{}
	c.Bind().WithAutoHandling().RespHeader(pr2)
	// ok: go.template-injection
	template.New("x").Parse(pr2.Template)
	// Fiber v3 generic package-level accessors.
	// ruleid: go.template-injection
	template.New("q").Parse(fiberv3.Query[string](c, "tpl"))
	// ruleid: go.template-injection
	template.New("p").Parse(fiberv3.Params[string](c, "tpl"))
	// ruleid: go.template-injection
	template.New("h").Parse(fiberv3.GetReqHeader[string](c, "X-Tpl"))
	// ok: go.template-injection
	template.New("grid").Parse(fmt.Sprintf(`<div class="grid-%d">{{.}}</div>`, fiberv3.Query[int](c, "cols")))
	// ok: go.template-injection
	return c.Render("preview", fiberv3.Map{"subject": in.Subject})
}

func TestFiberRender(t *testing.T) {
	app := fiber.New()
	app.Get("/render", func(c *fiber.Ctx) error {
		// ok: go.template-injection
		_, err := template.New("x").Parse(c.Query("tpl"))
		return err
	})
}

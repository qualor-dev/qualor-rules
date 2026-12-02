package pages

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	htmltemplate "html/template"
	"io"
	"io/ioutil"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"text/template"
	. "text/template"
	mail "text/template"

	"example.com/shop/models"
	"github.com/gin-gonic/gin"
	"github.com/gin-gonic/gin/binding"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	fiberv3 "github.com/gofiber/fiber/v3"
	"github.com/gorilla/mux"
	"github.com/labstack/echo/v4"
	"github.com/microcosm-cc/bluemonday"
)

// text/template does not escape: a template of it executed into the response.
var greeting = template.Must(template.New("greeting").Parse("<p>Hello, {{.}}!</p>"))

// html/template escapes the data it is given.
var safeGreeting = htmltemplate.Must(htmltemplate.New("greeting").Parse("<p>Hello, {{.}}!</p>"))

// net/http: request data written to the response, or executed by a text/template.
func Hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: go.xss
	fmt.Fprintf(w, "<h1>Hello, %s</h1>", name)
	// ruleid: go.xss
	fmt.Fprint(w, "<p>"+r.FormValue("bio")+"</p>")
	// ruleid: go.xss
	fmt.Fprintln(w, r.PostFormValue("comment"))
	// ruleid: go.xss
	io.WriteString(w, "<div>"+r.Header.Get("X-Title")+"</div>")
	// ruleid: go.xss
	w.Write([]byte(r.PathValue("slug")))
	cookie, _ := r.Cookie("theme")
	// ruleid: go.xss
	w.Write([]byte(fmt.Sprintf("<body class=%q>", cookie.Value)))
	// ruleid: go.xss
	greeting.Execute(w, name)
	page := template.Must(template.New("page").Parse("<title>{{.Title}}</title>"))
	// ruleid: go.xss
	page.Execute(w, map[string]string{"Title": r.FormValue("title")})
	// ruleid: go.xss
	greeting.ExecuteTemplate(w, "greeting", r.Referer())
	// A body read in full and written back.
	body, _ := io.ReadAll(r.Body)
	// ruleid: go.xss
	w.Write(body)
}

// html/template conversions: request data marked as safe HTML, JS, CSS or URL.
func Profile(w http.ResponseWriter, r *http.Request) {
	data := map[string]any{
		// ruleid: go.xss
		"Bio": htmltemplate.HTML(r.FormValue("bio")),
		// ruleid: go.xss
		"Link": htmltemplate.URL(r.FormValue("site")),
		// ruleid: go.xss
		"Init": htmltemplate.JS(r.FormValue("init")),
		// ruleid: go.xss
		"Nick": htmltemplate.JSStr(r.FormValue("nick")),
		// ruleid: go.xss
		"Color": htmltemplate.CSS(r.FormValue("color")),
		// ruleid: go.xss
		"Extra": htmltemplate.HTMLAttr(r.FormValue("attr")),
		// ruleid: go.xss
		"Images": htmltemplate.Srcset(r.FormValue("srcset")),
	}
	safeGreeting.Execute(w, data)
}

// The safe forms: html/template with data, escaping, sanitising, JSON, plain-text responses,
// numbers and constants.
func SafeHello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ok: go.xss
	safeGreeting.Execute(w, name)
	// ok: go.xss
	safeGreeting.ExecuteTemplate(w, "greeting", map[string]string{"Name": name})
	// ok: go.xss
	fmt.Fprintf(w, "<h1>Hello, %s</h1>", html.EscapeString(name))
	// ok: go.xss
	io.WriteString(w, "<p>"+htmltemplate.HTMLEscapeString(r.FormValue("bio"))+"</p>")
	// ok: go.xss
	io.WriteString(w, "<script>var q = '"+htmltemplate.JSEscapeString(r.FormValue("q"))+"';</script>")
	// URL escaping leaves only letters, digits, "-_.~", "%" and "+".
	// ok: go.xss
	fmt.Fprintf(w, "<a href=\"/search?q=%s\">next</a>", htmltemplate.URLQueryEscaper(name))
	// ok: go.xss
	fmt.Fprintf(w, "<a href=\"/search?q=%s\">next</a>", url.QueryEscape(name))
	// ok: go.xss
	fmt.Fprintf(w, "<a href=\"/tags/%s\">tag</a>", url.PathEscape(r.FormValue("tag")))
	// ok: go.xss
	_ = htmltemplate.HTML(html.EscapeString(r.FormValue("note")))
	policy := bluemonday.UGCPolicy()
	// ok: go.xss
	_ = htmltemplate.HTML(policy.Sanitize(r.FormValue("post")))
	// ok: go.xss
	w.Write(bluemonday.StrictPolicy().SanitizeBytes([]byte(r.FormValue("text"))))
	// ok: go.xss
	_ = htmltemplate.HTML("<em>static</em>")
	n, err := strconv.Atoi(r.FormValue("page"))
	if err != nil {
		// http.Error sends text/plain with X-Content-Type-Options: nosniff.
		// ok: go.xss
		http.Error(w, "bad page "+r.FormValue("page"), http.StatusBadRequest)
		return
	}
	// ok: go.xss
	fmt.Fprintf(w, "<p>Page %d</p>", n)
	// encoding/json escapes <, > and & in strings.
	out, _ := json.Marshal(map[string]string{"name": name})
	// ok: go.xss
	w.Write(out)
	// ok: go.xss
	json.NewEncoder(w).Encode(map[string]string{"name": name})
	// The content of a file is not request data, even when the request names the file.
	page, err := os.ReadFile(filepath.Join("/srv/pages", filepath.Base(name)+".html"))
	if err != nil {
		return
	}
	// ok: go.xss
	w.Write(page)
}

// Allow-lists: a lookup in a map literal of constants; a map filled with request data is not one.
var banners = map[string]string{
	"sale": "<b>Sale!</b>", // shown in December
	"new":  "<i>New</i>",
}

func Banner(w http.ResponseWriter, r *http.Request) {
	// ok: go.xss
	io.WriteString(w, banners[r.FormValue("kind")])
	local := map[string]htmltemplate.HTML{"a": "<b>A</b>", "b": "<b>B</b>"}
	// ok: go.xss
	safeGreeting.Execute(w, local[r.FormValue("k")])
	filled := map[string]string{"x": r.FormValue("x")}
	// ruleid: go.xss
	io.WriteString(w, filled["x"])
	text, ok := banners[r.FormValue("kind")]
	if !ok {
		text = r.FormValue("fallback")
	}
	// ruleid: go.xss
	io.WriteString(w, text)
}

// A Content-Type that browsers do not render as HTML.
func PlainEcho(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	// ok: go.xss
	fmt.Fprintf(w, "you said: %s", r.FormValue("msg"))
}

func JSONEcho(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("content-type", "application/json")
	// ok: go.xss
	w.Write([]byte(`{"echo":"` + r.FormValue("msg") + `"}`))
}

func AddedType(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Content-Type", "application/json")
	// ok: go.xss
	fmt.Fprintf(w, "{\"echo\":%q}", r.FormValue("msg"))
}

func EchoPlain(c echo.Context) error {
	c.Response().Header().Set(echo.HeaderContentType, "text/plain; charset=utf-8")
	// ok: go.xss
	c.Response().Write([]byte(c.QueryParam("msg")))
	return nil
}

func EchoPlainConst(c echo.Context) error {
	c.Response().Header().Set("Content-Type", echo.MIMETextPlain)
	// ok: go.xss
	c.Response().Write([]byte(c.QueryParam("msg")))
	return nil
}

// Other non-HTML constants (Gin's binding.MIME*, Echo's protobuf or msgpack types) are not listed.
func EchoProtobuf(c echo.Context) error {
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationProtobuf)
	// todook: go.xss
	c.Response().Write([]byte(c.QueryParam("msg")))
	return nil
}

func HTMLEcho(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// ruleid: go.xss
	fmt.Fprintf(w, "you said: %s", r.FormValue("msg"))
}

// Sniffing: a first write that starts with plain text makes the response text/plain, but the
// rule does not look at the order of writes.
func Sniffed(w http.ResponseWriter, r *http.Request) {
	// todook: go.xss
	fmt.Fprintf(w, "Hello, %s", r.FormValue("name"))
}

// An html/template field with the same name as a text/template field of another struct.
type Page struct {
	body *htmltemplate.Template
}

// text/template held in a struct field, passed as a parameter, or imported under an alias.
type Notifier struct {
	body *template.Template
	page *htmltemplate.Template
}

func (n *Notifier) Notify(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.xss
	n.body.Execute(w, r.FormValue("name"))
	// ok: go.xss
	n.page.Execute(w, r.FormValue("name"))
}

func (n *Page) Notify(w http.ResponseWriter, r *http.Request) {
	// ok: go.xss
	n.body.Execute(w, r.FormValue("name"))
}

// A text/template field reached through a variable that is not the method receiver is not followed.
func NotifyAll(w http.ResponseWriter, r *http.Request, n *Notifier) {
	// todoruleid: go.xss
	n.body.Execute(w, r.FormValue("name"))
}

func WithTemplate(t *template.Template, h *htmltemplate.Template) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// ruleid: go.xss
		t.Execute(w, r.FormValue("name"))
		// ok: go.xss
		h.Execute(w, r.FormValue("name"))
	}
}

var receipt = mail.Must(mail.New("receipt").Parse("Order for {{.}}"))

func Receipt(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.xss
	receipt.Execute(w, r.FormValue("name"))
}

// A text/template field is missed when a struct declared later in the file has a field of the
// same name (of any type).
type Digest struct {
	layout *template.Template
}

type Theme struct {
	layout string
}

func (d *Digest) Send(w http.ResponseWriter, r *http.Request) {
	// todoruleid: go.xss
	d.layout.Execute(w, r.FormValue("name"))
}

// A dot import of text/template is not followed.
func DotImport(w http.ResponseWriter, r *http.Request) {
	t := Must(New("dot").Parse("<p>{{.}}</p>"))
	// todoruleid: go.xss
	t.Execute(w, r.FormValue("name"))
}

// A text/template executed into a buffer that is then written to the response.
func Buffered(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	greeting.Execute(&buf, r.FormValue("name"))
	// ruleid: go.xss
	w.Write(buf.Bytes())
	var sb strings.Builder
	page := template.Must(template.New("page").Parse("<p>{{.}}</p>"))
	page.ExecuteTemplate(&sb, "page", r.FormValue("bio"))
	// ruleid: go.xss
	io.WriteString(w, sb.String())
	out := new(bytes.Buffer)
	receipt.Execute(out, r.FormValue("name"))
	// ruleid: go.xss
	out.WriteTo(w)
	var copied bytes.Buffer
	greeting.Execute(&copied, map[string]string{"Name": r.FormValue("name")})
	// ruleid: go.xss
	io.Copy(w, &copied)
	// ruleid: go.xss
	fmt.Fprintf(w, "<main>%s</main>", buf.String())
	pointer := bytes.NewBuffer(nil)
	greeting.Execute(pointer, r.FormValue("name"))
	// ruleid: go.xss
	io.Copy(w, pointer)
	// html/template escapes what it writes into a buffer.
	var safe bytes.Buffer
	safeGreeting.Execute(&safe, r.FormValue("name"))
	// ok: go.xss
	w.Write(safe.Bytes())
	// ok: go.xss
	safe.WriteTo(w)
	// A buffer of text/template output written somewhere else, or holding constant data only.
	var logged bytes.Buffer
	greeting.Execute(&logged, r.FormValue("name"))
	// ok: go.xss
	os.Stdout.Write(logged.Bytes())
	var fixed bytes.Buffer
	greeting.Execute(&fixed, "guest")
	// ok: go.xss
	w.Write(fixed.Bytes())
}

// Request data written into a bytes.Buffer or strings.Builder directly (its own Write methods,
// fmt.Fprint*, io.WriteString, io.Copy), then the buffer written to the response.
func BufferedDirect(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	buf.WriteString("<p>" + r.FormValue("name") + "</p>")
	// ruleid: go.xss
	w.Write(buf.Bytes())
	var sb strings.Builder
	sb.WriteString("<ul>")
	sb.Write([]byte("<li>" + r.FormValue("item") + "</li>"))
	// ruleid: go.xss
	io.WriteString(w, sb.String())
	out := new(bytes.Buffer)
	fmt.Fprintf(out, "<h1>%s</h1>", r.FormValue("title"))
	// ruleid: go.xss
	out.WriteTo(w)
	var list strings.Builder
	fmt.Fprintln(&list, r.FormValue("entry"))
	// ruleid: go.xss
	fmt.Fprint(w, list.String())
	var quote bytes.Buffer
	fmt.Fprint(&quote, r.FormValue("quote"))
	// ruleid: go.xss
	io.Copy(w, &quote)
	var author strings.Builder
	io.WriteString(&author, r.FormValue("author"))
	// ruleid: go.xss
	io.WriteString(w, author.String())
	copied := new(bytes.Buffer)
	io.Copy(copied, r.Body)
	// ruleid: go.xss
	w.Write(copied.Bytes())
	var body bytes.Buffer
	io.Copy(&body, r.Body)
	// ruleid: go.xss
	w.Write(body.Bytes())
	note := new(strings.Builder)
	io.WriteString(note, r.FormValue("note"))
	// ruleid: go.xss
	fmt.Fprintf(w, "<aside>%s</aside>", note.String())
	made := bytes.NewBufferString("<p>")
	made.WriteString(r.FormValue("greeting"))
	// ruleid: go.xss
	w.Write(made.Bytes())
	var framed *bytes.Buffer
	framed = bytes.NewBuffer(nil)
	fmt.Fprintf(framed, "<section>%s</section>", r.FormValue("section"))
	// ruleid: go.xss
	framed.WriteTo(w)
	pooled := buffers.Get().(*bytes.Buffer)
	defer buffers.Put(pooled)
	pooled.WriteString(r.FormValue("pooled"))
	// ruleid: go.xss
	w.Write(pooled.Bytes())
	builders := sync.Pool{New: func() any { return new(strings.Builder) }}
	shared := builders.Get().(*strings.Builder)
	io.WriteString(shared, r.FormValue("shared"))
	// ruleid: go.xss
	io.WriteString(w, shared.String())
	started := bytes.NewBuffer(nil)
	started.WriteString(r.FormValue("started"))
	// ruleid: go.xss
	w.Write(started.Bytes())
	headed := bytes.NewBufferString("<h2>")
	fmt.Fprint(headed, r.FormValue("heading"))
	// ruleid: go.xss
	w.Write(headed.Bytes())
	formatted := bytes.NewBuffer(nil)
	fmt.Fprintf(formatted, "<em>%s</em>", r.FormValue("em"))
	// ruleid: go.xss
	formatted.WriteTo(w)
	recycled := buffers.Get().(*bytes.Buffer)
	fmt.Fprintln(recycled, r.FormValue("recycled"))
	// ruleid: go.xss
	w.Write(recycled.Bytes())
	reused := builders.Get().(*strings.Builder)
	reused.WriteString(r.FormValue("reused"))
	// ruleid: go.xss
	io.WriteString(w, reused.String())
	tail := new(strings.Builder)
	tail.WriteString(r.FormValue("tail"))
	// ruleid: go.xss
	io.WriteString(w, tail.String())
	extra := new(bytes.Buffer)
	extra.WriteString(r.FormValue("extra"))
	// ruleid: go.xss
	w.Write(extra.Bytes())
	var raw bytes.Buffer
	raw.ReadFrom(r.Body)
	// ruleid: go.xss
	w.Write(raw.Bytes())
	var chars strings.Builder
	for _, ch := range r.FormValue("chars") {
		chars.WriteRune(ch)
	}
	// ruleid: go.xss
	io.WriteString(w, chars.String())
	var bytesOut bytes.Buffer
	tag := r.FormValue("tag")
	for i := 0; i < len(tag); i++ {
		bytesOut.WriteByte(tag[i])
	}
	// ruleid: go.xss
	w.Write(bytesOut.Bytes())
	// Escaped or constant data, and a buffer that does not reach the response.
	var escaped bytes.Buffer
	escaped.WriteString(html.EscapeString(r.FormValue("name")))
	// ok: go.xss
	w.Write(escaped.Bytes())
	var plain strings.Builder
	plain.WriteString("<p>saved</p>")
	// ok: go.xss
	io.WriteString(w, plain.String())
	var logged bytes.Buffer
	fmt.Fprintf(&logged, "draft %s", r.FormValue("draft"))
	// ok: go.xss
	os.Stderr.Write(logged.Bytes())
	var encoded bytes.Buffer
	json.NewEncoder(&encoded).Encode(map[string]string{"name": r.FormValue("name")})
	// ok: go.xss
	w.Write(encoded.Bytes())
	// html/template's HTMLEscape writes escaped text.
	esc := bytes.NewBuffer(nil)
	htmltemplate.HTMLEscape(esc, []byte(r.FormValue("bio")))
	// ok: go.xss
	w.Write(esc.Bytes())
}

// The same buffer sent as plain text.
// Buffer methods that write nothing: Grow and Truncate take a length.
func BufferSized(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	var sb strings.Builder
	sb.Grow(len(name) + 16)
	sb.WriteString("<p>" + html.EscapeString(name) + "</p>")
	// ok: go.xss
	io.WriteString(w, sb.String())
	var fixed bytes.Buffer
	fixed.WriteString("<p>fixed</p>")
	fixed.Truncate(len(r.FormValue("n")))
	// ok: go.xss
	w.Write(fixed.Bytes())
}

func BufferedDirectPlain(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	var buf bytes.Buffer
	buf.WriteString(r.FormValue("name"))
	// ok: go.xss
	w.Write(buf.Bytes())
}

// Files and other readers sent with WriteTo or io.Copy are not buffers of template output.
func Download(w http.ResponseWriter, r *http.Request) {
	doc, err := os.Open(filepath.Join("/srv/docs", filepath.Base(r.FormValue("doc"))))
	if err != nil {
		return
	}
	defer doc.Close()
	// ok: go.xss
	doc.WriteTo(w)
	// ok: go.xss
	bufio.NewReader(doc).WriteTo(w)
	limited := io.LimitedReader{R: doc, N: 1 << 20}
	// ok: go.xss
	io.Copy(w, &limited)
	// The file the request names, copied to the response: its content is not request data.
	// ok: go.xss
	io.Copy(w, doc)
	// ok: go.xss
	io.CopyN(w, io.LimitReader(doc, 1<<20), 512)
	// ok: go.xss
	io.Copy(w, http.MaxBytesReader(w, doc, 1<<20))
	sized := http.MaxBytesReader(w, doc, 1<<20)
	// ok: go.xss
	io.Copy(w, sized)
	// A text/template executed into a file: the file is not the response.
	log, err := os.Create("/var/log/shop/greeting.html")
	if err != nil {
		return
	}
	greeting.Execute(log, r.FormValue("name"))
	// ok: go.xss
	fmt.Fprintf(w, "<p>saved %s</p>", log.Name())
}

// The request body copied to the response as it is (io.Copy, io.CopyBuffer, io.CopyN), also
// through http.MaxBytesReader or io.LimitReader: it echoes the body like `w.Write(body)`.
func EchoBody(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.xss
	io.Copy(w, r.Body)
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	// ruleid: go.xss
	io.Copy(w, r.Body)
	capped := http.MaxBytesReader(w, r.Body, 1<<20)
	// ruleid: go.xss
	io.CopyBuffer(w, capped, make([]byte, 4096))
	// ruleid: go.xss
	io.CopyN(w, io.LimitReader(r.Body, 1<<20), 512)
	// ruleid: go.xss
	io.Copy(w, http.MaxBytesReader(w, r.Body, 1<<16))
	lr := io.LimitReader(r.Body, 1<<20)
	// ruleid: go.xss
	io.Copy(w, lr)
	// The body discarded, or copied somewhere other than the response.
	// ok: go.xss
	io.Copy(io.Discard, r.Body)
	// ok: go.xss
	io.Copy(os.Stdout, r.Body)
	// A variable that holds the body itself is not followed.
	body := r.Body
	// todoruleid: go.xss
	io.Copy(w, body)
}

// The body sent back with a Content-Type that browsers do not render as HTML.
func EchoBodyBinary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	// ok: go.xss
	io.Copy(w, r.Body)
}

func GinEchoBody(c *gin.Context) {
	// ruleid: go.xss
	io.Copy(c.Writer, c.Request.Body)
	// ruleid: go.xss
	io.CopyN(c.Writer, c.Request.Body, 1024)
	// ruleid: go.xss
	io.CopyBuffer(c.Writer, io.LimitReader(c.Request.Body, 1<<20), nil)
	// ruleid: go.xss
	io.Copy(c.Writer, http.MaxBytesReader(c.Writer, c.Request.Body, 1<<20))
	body := http.MaxBytesReader(c.Writer, c.Request.Body, 1024)
	// ruleid: go.xss
	io.Copy(c.Writer, body)
	limited := io.LimitReader(c.Request.Body, 1<<20)
	// ruleid: go.xss
	io.CopyN(c.Writer, limited, 512)
}

func EchoEchoBody(c echo.Context) error {
	// ruleid: go.xss
	io.Copy(c.Response().Writer, c.Request().Body)
	// ruleid: go.xss
	io.CopyBuffer(c.Response().Writer, http.MaxBytesReader(c.Response(), c.Request().Body, 1<<20), nil)
	// ruleid: go.xss
	io.CopyN(c.Response().Writer, c.Request().Body, 512)
	lr := io.LimitReader(c.Request().Body, 1<<20)
	// ruleid: go.xss
	io.Copy(c.Response(), lr)
	mb := http.MaxBytesReader(c.Response(), c.Request().Body, 1<<20)
	// ruleid: go.xss
	io.Copy(c.Response(), mb)
	// ruleid: go.xss
	io.CopyN(c.Response(), io.LimitReader(c.Request().Body, 1<<20), 512)
	// ruleid: go.xss
	io.CopyBuffer(c.Response(), c.Request().Body, nil)
	// A variable that holds the request is not followed.
	req := c.Request()
	// todoruleid: go.xss
	io.Copy(c.Response(), req.Body)
	// ruleid: go.xss
	_, err := io.Copy(c.Response(), c.Request().Body)
	return err
}

func EchoV5EchoBody(c *echo.Context) error {
	// ruleid: go.xss
	io.Copy(c.Response().Writer, c.Request().Body)
	// ruleid: go.xss
	io.CopyBuffer(c.Response().Writer, http.MaxBytesReader(c.Response(), c.Request().Body, 1<<20), nil)
	// ruleid: go.xss
	io.CopyN(c.Response().Writer, c.Request().Body, 512)
	lr := io.LimitReader(c.Request().Body, 1<<20)
	// ruleid: go.xss
	io.Copy(c.Response(), lr)
	mb := http.MaxBytesReader(c.Response(), c.Request().Body, 1<<20)
	// ruleid: go.xss
	io.Copy(c.Response(), mb)
	// ruleid: go.xss
	io.CopyN(c.Response(), c.Request().Body, 512)
	// ruleid: go.xss
	io.Copy(c.Response(), c.Request().Body)
	// ruleid: go.xss
	_, err := io.CopyBuffer(c.Response(), io.LimitReader(c.Request().Body, 1<<20), nil)
	return err
}

// A file opened by name (os.Open, os.OpenFile): what it holds is not request data, as with
// os.ReadFile. The name stays request data, and so does the error, which names the file
// (*os.PathError).
func OpenedPage(w http.ResponseWriter, r *http.Request) {
	name := filepath.Join("/srv/pages", filepath.Base(r.FormValue("page"))+".html")
	page, err := os.Open(name)
	if err != nil {
		// ruleid: go.xss
		fmt.Fprintf(w, "<p>%v</p>", err)
		return
	}
	defer page.Close()
	content, _ := io.ReadAll(page)
	// ok: go.xss
	w.Write(content)
	// ruleid: go.xss
	fmt.Fprintf(w, "<footer>%s</footer>", name)
	var draft *os.File
	draft, err = os.OpenFile(filepath.Join("/srv/drafts", filepath.Base(r.FormValue("draft"))), os.O_RDONLY, 0)
	if err != nil {
		return
	}
	lines := bufio.NewScanner(draft)
	for lines.Scan() {
		// ok: go.xss
		io.WriteString(w, lines.Text())
	}
	// The file's own name and its FileInfo's name are the name the request chose.
	// ruleid: go.xss
	fmt.Fprintf(w, "<h1>%s</h1>", page.Name())
	info, _ := draft.Stat()
	// ruleid: go.xss
	fmt.Fprintf(w, "<h2>%s</h2>", info.Name())
	var copied bytes.Buffer
	io.Copy(&copied, page)
	// ok: go.xss
	w.Write(copied.Bytes())
	sized := bufio.NewReaderSize(draft, 4096)
	line, _ := sized.ReadString('\n')
	// ok: go.xss
	io.WriteString(w, line)
	legacy, _ := ioutil.ReadAll(page)
	// ok: go.xss
	w.Write(legacy)
	// Other readers of the file (a JSON decoder, io.CopyN, io.LimitReader) are not recognised.
	var meta map[string]string
	json.NewDecoder(page).Decode(&meta)
	// todook: go.xss
	fmt.Fprintf(w, "<title>%s</title>", meta["title"])
	rest, _ := bufio.NewReader(page).ReadString('\n')
	// ok: go.xss
	io.WriteString(w, rest)
	// The error of os.ReadFile names the file as well, but the call counts as clean as a whole.
	_, err = os.ReadFile(name)
	// todoruleid: go.xss
	fmt.Fprintf(w, "<p>%v</p>", err)
}

// A file opened in a `var` declaration is not recognised.
func OpenedVar(w http.ResponseWriter, r *http.Request) {
	var notes, err = os.Open(filepath.Join("/srv/notes", filepath.Base(r.FormValue("note"))))
	if err != nil {
		return
	}
	text, _ := io.ReadAll(notes)
	// todook: go.xss
	w.Write(text)
}

// A template built and executed in one expression is not recognised.
func InlineTemplate(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	template.Must(template.New("inline").Parse("<p>{{.}}</p>")).Execute(&buf, r.FormValue("name"))
	// todoruleid: go.xss
	w.Write(buf.Bytes())
}

// A buffer taken from a sync.Pool.
var buffers = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func Pooled(w http.ResponseWriter, r *http.Request) {
	buf := buffers.Get().(*bytes.Buffer)
	defer buffers.Put(buf)
	buf.Reset()
	greeting.Execute(buf, r.FormValue("name"))
	// ruleid: go.xss
	buf.WriteTo(w)
	again := buffers.Get().(*bytes.Buffer)
	receipt.Execute(again, r.FormValue("name"))
	// ruleid: go.xss
	w.Write(again.Bytes())
}

// The buffer sent as plain text.
func BufferedPlain(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	var buf bytes.Buffer
	greeting.Execute(&buf, r.FormValue("name"))
	// ok: go.xss
	buf.WriteTo(w)
}

// Templates held in a field or passed as a parameter, executed into a buffer.
func (n *Notifier) Preview(w http.ResponseWriter, r *http.Request) {
	var text, html bytes.Buffer
	n.body.Execute(&text, r.FormValue("name"))
	// ruleid: go.xss
	w.Write(text.Bytes())
	n.page.Execute(&html, r.FormValue("name"))
	// ok: go.xss
	w.Write(html.Bytes())
}

func WithBuffer(t *template.Template) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		t.Execute(&buf, r.FormValue("name"))
		// ruleid: go.xss
		io.Copy(w, &buf)
	}
}

// Gin and Echo: the buffer sent as HTML.
func GinBuffered(c *gin.Context) {
	var buf bytes.Buffer
	greeting.Execute(&buf, c.Query("name"))
	// ruleid: go.xss
	c.Data(http.StatusOK, "text/html; charset=utf-8", buf.Bytes())
	var csv bytes.Buffer
	greeting.Execute(&csv, c.Query("name"))
	// ok: go.xss
	c.Data(http.StatusOK, "text/csv", csv.Bytes())
	var direct strings.Builder
	direct.WriteString("<p>" + c.Query("name") + "</p>")
	// ruleid: go.xss
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(direct.String()))
}

func EchoBuffered(c echo.Context) error {
	var buf bytes.Buffer
	receipt.Execute(&buf, c.QueryParam("name"))
	var direct bytes.Buffer
	fmt.Fprintf(&direct, "<p>%s</p>", c.FormValue("name"))
	// ruleid: go.xss
	c.HTMLBlob(http.StatusOK, direct.Bytes())
	// ruleid: go.xss
	return c.HTML(http.StatusOK, buf.String())
}

// The output of a command. When request data chooses the program, or writes the script of a
// shell, cmd.exe or PowerShell, go.command-injection reports the command; that flow is not
// reported a second time here. A fixed program given request data as an argument may print it
// back (echo, an error message that names the argument), so that output stays request data.
func CommandOutput(ctx context.Context, w http.ResponseWriter, r *http.Request) {
	dir := r.URL.Query().Get("dir")
	listing, _ := exec.Command("sh", "-c", "ls -l "+dir).Output()
	// ok: go.xss
	w.Write(listing)
	script := "du -sh " + r.FormValue("path")
	usage, _ := exec.CommandContext(ctx, "/bin/bash", "-lc", script).CombinedOutput()
	// ok: go.xss
	fmt.Fprintf(w, "<pre>%s</pre>", usage)
	toolName := r.FormValue("tool")
	prog := exec.Command(toolName)
	report, _ := prog.Output()
	// ok: go.xss
	w.Write(report)
	tool := exec.Cmd{Path: r.FormValue("tool")}
	built, _ := tool.Output()
	// ok: go.xss
	w.Write(built)
	win, _ := exec.Command("cmd.exe", "/c", "dir", r.FormValue("dir")).Output()
	// ok: go.xss
	w.Write(win)
	ps, _ := exec.Command("pwsh", "-NoProfile", "-Command", "Get-ChildItem "+r.FormValue("dir")).Output()
	// ok: go.xss
	w.Write(ps)
	job, _ := exec.Command("powershell.exe", "-NoProfile", "-EncodedCommand", r.FormValue("job")).Output()
	// ok: go.xss
	w.Write(job)
	chosen, _ := exec.Command("pwsh", "-File", r.FormValue("script")).Output()
	// ok: go.xss
	w.Write(chosen)
	withArgs, _ := exec.Command("pwsh", "-cwa", r.FormValue("cmd")).Output()
	// ok: go.xss
	w.Write(withArgs)
	positional, _ := exec.Command("pwsh", "-NoProfile", r.FormValue("script")).Output()
	// ok: go.xss
	w.Write(positional)
	// After -File and its script, -c is a parameter of the script, which may print it back.
	param, _ := exec.Command("pwsh", "-File", "report.ps1", "-c", r.FormValue("name")).Output()
	// ruleid: go.xss
	w.Write(param)
	// An argument of a fixed program.
	echoed, _ := exec.Command("echo", r.URL.Query().Get("msg")).Output()
	// ruleid: go.xss
	w.Write(echoed)
	pinged, _ := exec.CommandContext(ctx, "ping", "-c", "1", r.FormValue("host")).CombinedOutput()
	// ruleid: go.xss
	fmt.Fprintf(w, "<pre>%s</pre>", pinged)
	// A POSIX shell's arguments after the script are positional parameters, not shell code.
	positional, _ := exec.Command("sh", "-c", `echo "$1"`, "sh", r.FormValue("name")).Output()
	// ruleid: go.xss
	w.Write(positional)
	// The request values themselves are still request data after the command.
	// ruleid: go.xss
	fmt.Fprintf(w, "<p>Listing of %s</p>", dir)
	// ruleid: go.xss
	fmt.Fprintf(w, "<p>Report of %s</p>", toolName)
}

func GinCommandOutput(c *gin.Context) {
	out, _ := exec.Command("bash", "-c", "grep -r "+c.Query("q")+" /srv/docs").Output()
	// ok: go.xss
	c.Data(http.StatusOK, "text/html; charset=utf-8", out)
	files, _ := exec.Command("ls", c.Query("dir")).CombinedOutput()
	// ruleid: go.xss
	c.Data(http.StatusOK, "text/html; charset=utf-8", files)
}

// Routers on net/http: chi and gorilla/mux route variables.
func Tag(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.xss
	fmt.Fprintf(w, "<h2>%s</h2>", chi.URLParam(r, "tag"))
	vars := mux.Vars(r)
	// ruleid: go.xss
	io.WriteString(w, "<h2>"+vars["category"]+"</h2>")
	// ok: go.xss
	safeGreeting.Execute(w, vars["category"])
}

// JSON bodies decoded with encoding/json.
type Comment struct {
	Author string `json:"author" form:"author" query:"author"`
	Body   string `json:"body" form:"body" query:"body"`
	Stars  int    `json:"stars" form:"stars" query:"stars"`
}

func Preview(w http.ResponseWriter, r *http.Request) {
	var in Comment
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return
	}
	// ruleid: go.xss
	fmt.Fprintf(w, "<article><b>%s</b>%s</article>", in.Author, in.Body)
	// ok: go.xss
	fmt.Fprintf(w, "<span>%d stars</span>", in.Stars)
}

// Gin: c.Data with an HTML content type, the response writer, and template.HTML in c.HTML data.
func GinPreview(c *gin.Context) {
	// ruleid: go.xss
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte("<p>"+c.Query("text")+"</p>"))
	// ruleid: go.xss
	c.Writer.WriteString("<p>" + c.Param("name") + "</p>")
	// ruleid: go.xss
	fmt.Fprintf(c.Writer, "<p>%s</p>", c.PostForm("comment"))
	var in Comment
	if err := c.ShouldBindJSON(&in); err != nil {
		return
	}
	c.HTML(http.StatusOK, "comment.tmpl", gin.H{
		// ruleid: go.xss
		"body": htmltemplate.HTML(in.Body),
		// ok: go.xss
		"author": in.Author,
	})
	// c.String sends text/plain; c.JSON escapes HTML characters.
	// ok: go.xss
	c.String(http.StatusOK, "hello %s", c.Query("name"))
	// ok: go.xss
	c.JSON(http.StatusOK, gin.H{"text": c.Query("text")})
	// ok: go.xss
	c.Data(http.StatusOK, "application/octet-stream", []byte(c.Query("raw")))
}

// Echo: c.HTML, c.HTMLBlob, c.Blob with an HTML content type, the response writer.
func EchoPreview(c echo.Context) error {
	comment := new(Comment)
	if err := c.Bind(comment); err != nil {
		return err
	}
	// ruleid: go.xss
	c.HTML(http.StatusOK, "<p>"+comment.Body+"</p>")
	// ruleid: go.xss
	c.HTMLBlob(http.StatusOK, []byte(c.QueryParam("html")))
	// ruleid: go.xss
	c.Blob(http.StatusOK, echo.MIMETextHTMLCharsetUTF8, []byte(c.Param("name")))
	// ruleid: go.xss
	c.Response().Write([]byte(c.FormValue("text")))
	// ruleid: go.xss
	greeting.Execute(c.Response(), c.QueryParam("name"))
	// ok: go.xss
	c.HTML(http.StatusOK, "<p>"+html.EscapeString(c.QueryParam("text"))+"</p>")
	// ok: go.xss
	c.String(http.StatusOK, c.QueryParam("text"))
	// ok: go.xss
	return c.JSON(http.StatusOK, comment)
}

// A bind or decode call inside a condition (`if c.ShouldBindJSON(&in) == nil`) fills the struct
// with request data like the `err :=` form. A bound value used only in a comparison does not
// taint what the branch chooses.
type NoteInput struct {
	Title string   `json:"title" query:"title"`
	Body  string   `json:"body" query:"body"`
	Theme string   `json:"theme" query:"theme"`
	Tags  []string `json:"tags" query:"tags"`
}

func GinBindInCondition(c *gin.Context) {
	var in NoteInput
	if c.ShouldBindJSON(&in) == nil {
		// ruleid: go.xss
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte("<h1>"+in.Title+"</h1>"))
	}
	var query NoteInput
	if c.ShouldBindQuery(&query) != nil {
		return
	}
	// ruleid: go.xss
	fmt.Fprintf(c.Writer, "<p>%s</p>", query.Body)
	target := new(NoteInput)
	if c.ShouldBind(target) == nil && target.Title != "" {
		// ruleid: go.xss
		c.Writer.WriteString("<h2>" + target.Title + "</h2>")
	}
	var strict NoteInput
	if errors.Is(c.ShouldBindJSON(&strict), io.EOF) {
		return
	}
	// ruleid: go.xss
	io.WriteString(c.Writer, "<p>"+strict.Body+"</p>")
	var empty NoteInput
	if c.ShouldBindJSON(&empty) == io.EOF {
		return
	}
	// ruleid: go.xss
	c.Writer.Write([]byte(empty.Body))
	var forced NoteInput
	if c.MustBindWith(&forced, binding.JSON) != nil {
		return
	}
	c.HTML(http.StatusOK, "note.tmpl", gin.H{
		// ruleid: go.xss
		"body": htmltemplate.HTML(forced.Body),
	})
	// The bound values only compared: the branches choose constants.
	theme := "light"
	if query.Theme == "dark" {
		theme = "dark"
	}
	// ok: go.xss
	fmt.Fprintf(c.Writer, "<body class=%q>", theme)
	verbose := in.Theme == "debug" && in.Body != ""
	// ok: go.xss
	c.Writer.WriteString(map[bool]string{true: "<pre>debug</pre>", false: "<p>ok</p>"}[verbose])
	tagged := in.Tags != nil
	// ok: go.xss
	fmt.Fprintf(c.Writer, "<p>tagged: %t</p>", tagged)
	switch query.Theme {
	case "dark":
		// ok: go.xss
		c.Writer.WriteString("<body class=dark>")
	}
	// Other comparisons with nil, and calls that fill a variable, stay booleans.
	multi := c.QueryArray("tag") != nil
	// ok: go.xss
	fmt.Fprintf(c.Writer, "<p>multi: %t</p>", multi)
	raw, _ := c.GetRawData()
	var version uint32
	known := binary.Read(bytes.NewReader(raw), binary.LittleEndian, &version) == nil
	// ok: go.xss
	fmt.Fprintf(c.Writer, "<p>known: %t</p>", known)
	// The success flag of a bind call is a boolean: only its value is clean, and the struct the
	// call fills stays request data.
	var draft NoteInput
	parsed := c.ShouldBindJSON(&draft) == nil
	// ok: go.xss
	fmt.Fprintf(c.Writer, "<p>valid: %t</p>", parsed)
	// ruleid: go.xss
	fmt.Fprintf(c.Writer, "<p>%s</p>", draft.Body)
}

func EchoBindInCondition(c echo.Context) error {
	var in NoteInput
	if c.Bind(&in) != nil {
		return nil
	}
	// ruleid: go.xss
	c.HTML(http.StatusOK, "<h1>"+in.Title+"</h1>")
	var filter NoteInput
	if echo.BindQueryParams(c, &filter) == nil {
		// ruleid: go.xss
		c.HTMLBlob(http.StatusOK, []byte(filter.Body))
	}
	theme := "light"
	if filter.Theme == "dark" {
		theme = "dark"
	}
	// ok: go.xss
	return c.HTML(http.StatusOK, "<body class="+theme+">")
}

func DecodeInCondition(w http.ResponseWriter, r *http.Request) {
	var in NoteInput
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		return
	}
	// ruleid: go.xss
	fmt.Fprintf(w, "<h1>%s</h1>", in.Title)
	body, _ := io.ReadAll(r.Body)
	var sub NoteInput
	if json.Unmarshal(body, &sub) == nil {
		// ruleid: go.xss
		w.Write([]byte("<p>" + sub.Body + "</p>"))
	}
	dark := in.Theme == "dark"
	// ok: go.xss
	fmt.Fprintf(w, "<p>dark: %t</p>", dark)
}

// A sink called inside a comparison (`if c.HTML(...) != nil`) is still a sink: only the
// comparison's value is a boolean. The same for a text/template executed in a comparison, and for
// a sink inside a callback that returns a comparison or is given to a compared call.
func EchoSinkInComparison(c echo.Context) error {
	// ruleid: go.xss
	if c.HTML(http.StatusOK, "<p>"+c.QueryParam("q")+"</p>") != nil {
		return nil
	}
	// ruleid: go.xss
	sent := c.HTMLBlob(http.StatusOK, []byte(c.FormValue("html"))) == nil
	if !sent {
		return echo.ErrInternalServerError
	}
	return nil
}

func retryUntil(done func() bool) {}

func RetryRender(c echo.Context) error {
	retryUntil(func() bool {
		// ruleid: go.xss
		return c.HTML(http.StatusOK, c.QueryParam("banner")) == nil
	})
	return nil
}

func ExecuteInComparison(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.xss
	if greeting.Execute(w, r.FormValue("b")) != nil {
		return
	}
	// ruleid: go.xss
	shown := greeting.ExecuteTemplate(w, "greeting", r.FormValue("c")) == nil
	// ok: go.xss
	fmt.Fprintf(w, "<p>shown: %t</p>", shown)
	// ok: go.xss
	if safeGreeting.Execute(w, r.FormValue("d")) != nil {
		return
	}
}

func withRetry(op func() error) error { return op() }

func GinRetryRender(c *gin.Context) {
	if withRetry(func() error {
		// ruleid: go.xss
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(c.Query("page")))
		return nil
	}) != nil {
		c.Status(http.StatusInternalServerError)
	}
}

// Limits of the shared request source block (go.sql-injection).
type Status int

type Filter struct {
	Page  int    `query:"page"`
	Level Status `query:"level"`
	Name  string `query:"name"`
}

func SourceLimits(c echo.Context) error {
	// The binder of the Echo instance (an echo.Binder interface) is not followed.
	var viaEcho Comment
	c.Echo().Binder.Bind(&viaEcho, c)
	// todoruleid: go.xss
	c.HTML(http.StatusOK, viaEcho.Body)
	var f Filter
	echo.BindQueryParams(c, &f)
	// ok: go.xss
	c.HTML(http.StatusOK, fmt.Sprintf("<p>page %d</p>", f.Page))
	// A named numeric type is not in the list of clean types, so it stays tainted.
	// todook: go.xss
	c.HTML(http.StatusOK, fmt.Sprintf("<p>level %d</p>", f.Level))
	// A struct declared in another package: its field types are not known here, so the whole
	// struct stays tainted.
	var ext models.Review
	echo.BindQueryParams(c, &ext)
	// todook: go.xss
	c.HTML(http.StatusOK, fmt.Sprintf("<p>%d votes</p>", ext.Votes))
	// OpenGrep 1.30.0 gives a field of such a struct the type of a same-named field of a struct
	// declared here (Filter.Page is an int), so a string field called Page counts as a number.
	// todoruleid: go.xss
	c.HTML(http.StatusOK, "<p>"+ext.Page+"</p>")
	return nil
}

// Look-alikes: a Write method of another type, an HTML method of another type, and a function
// that is not a handler.
type Report struct{}

func (Report) Write(p []byte) (int, error) { return len(p), nil }
func (Report) HTML(code int, s string)      {}

func LookAlikes(w http.ResponseWriter, r *http.Request) {
	var rep Report
	// ok: go.xss
	rep.Write([]byte(r.FormValue("line")))
	// ok: go.xss
	rep.HTML(http.StatusOK, r.FormValue("html"))
	var buf bytes.Buffer
	// ok: go.xss
	fmt.Fprintf(&buf, "<p>%s</p>", r.FormValue("draft"))
	fmt.Fprintln(w, "saved")
}

func renderBanner(w http.ResponseWriter, text string) {
	// ok: go.xss
	fmt.Fprintf(w, "<div class=banner>%s</div>", text)
}

// Every response writer of Gin and Echo (v4's echo.Context interface and v5's *echo.Context).
func GinWriters(c *gin.Context) {
	// ruleid: go.xss
	fmt.Fprint(c.Writer, "<p>"+c.Query("a")+"</p>")
	// ruleid: go.xss
	fmt.Fprintln(c.Writer, c.Query("b"))
	// ruleid: go.xss
	io.WriteString(c.Writer, c.Query("c"))
	// ruleid: go.xss
	greeting.Execute(c.Writer, c.Query("d"))
	// ruleid: go.xss
	greeting.ExecuteTemplate(c.Writer, "greeting", c.Query("e"))
	var buf bytes.Buffer
	greeting.Execute(&buf, c.Query("f"))
	// ruleid: go.xss
	buf.WriteTo(c.Writer)
	// ruleid: go.xss
	io.Copy(c.Writer, &buf)
	pointer := bytes.NewBufferString("")
	greeting.Execute(pointer, c.Query("g"))
	// ruleid: go.xss
	io.Copy(c.Writer, pointer)
	// ruleid: go.xss
	c.Data(http.StatusOK, binding.MIMEHTML, []byte(c.Query("h")))
	page := strings.NewReader("<p>" + c.Query("i") + "</p>")
	// ruleid: go.xss
	c.DataFromReader(http.StatusOK, page.Size(), "text/html", page, nil)
}

func EchoWriters(c echo.Context) error {
	// ruleid: go.xss
	fmt.Fprint(c.Response(), c.QueryParam("a"))
	// ruleid: go.xss
	fmt.Fprintf(c.Response(), "<p>%s</p>", c.QueryParam("b"))
	// ruleid: go.xss
	fmt.Fprintln(c.Response(), c.QueryParam("c"))
	// ruleid: go.xss
	fmt.Fprint(c.Response().Writer, c.QueryParam("d"))
	// ruleid: go.xss
	fmt.Fprintf(c.Response().Writer, "<p>%s</p>", c.QueryParam("e"))
	// ruleid: go.xss
	fmt.Fprintln(c.Response().Writer, c.QueryParam("f"))
	// ruleid: go.xss
	io.WriteString(c.Response(), c.QueryParam("g"))
	// ruleid: go.xss
	c.Response().Writer.Write([]byte(c.QueryParam("h")))
	// ruleid: go.xss
	greeting.ExecuteTemplate(c.Response(), "greeting", c.QueryParam("i"))
	var buf bytes.Buffer
	greeting.Execute(&buf, c.QueryParam("j"))
	// ruleid: go.xss
	buf.WriteTo(c.Response())
	// ruleid: go.xss
	io.Copy(c.Response(), &buf)
	pointer := bytes.NewBuffer(nil)
	greeting.Execute(pointer, c.QueryParam("k"))
	// ruleid: go.xss
	io.Copy(c.Response(), pointer)
	// ruleid: go.xss
	c.Blob(http.StatusOK, "text/html; charset=utf-8", []byte(c.QueryParam("l")))
	// ruleid: go.xss
	return c.Stream(http.StatusOK, echo.MIMETextHTML, strings.NewReader(c.QueryParam("m")))
}

func EchoV5Writers(c *echo.Context) error {
	// ruleid: go.xss
	fmt.Fprint(c.Response(), c.QueryParam("a"))
	// ruleid: go.xss
	fmt.Fprintf(c.Response(), "<p>%s</p>", c.QueryParam("b"))
	// ruleid: go.xss
	fmt.Fprintln(c.Response(), c.QueryParam("c"))
	// ruleid: go.xss
	fmt.Fprint(c.Response().Writer, c.QueryParam("d"))
	// ruleid: go.xss
	fmt.Fprintf(c.Response().Writer, "<p>%s</p>", c.QueryParam("e"))
	// ruleid: go.xss
	fmt.Fprintln(c.Response().Writer, c.QueryParam("f"))
	// ruleid: go.xss
	io.WriteString(c.Response(), c.QueryParam("g"))
	// ruleid: go.xss
	c.Response().Write([]byte(c.QueryParam("h")))
	// ruleid: go.xss
	c.Response().Writer.Write([]byte(c.QueryParam("i")))
	// ruleid: go.xss
	greeting.Execute(c.Response(), c.QueryParam("j"))
	// ruleid: go.xss
	greeting.ExecuteTemplate(c.Response(), "greeting", c.QueryParam("k"))
	var buf bytes.Buffer
	greeting.Execute(&buf, c.QueryParam("l"))
	// ruleid: go.xss
	buf.WriteTo(c.Response())
	// ruleid: go.xss
	io.Copy(c.Response(), &buf)
	pointer := bytes.NewBuffer(nil)
	greeting.Execute(pointer, c.QueryParam("m"))
	// ruleid: go.xss
	io.Copy(c.Response(), pointer)
	// ruleid: go.xss
	c.HTML(http.StatusOK, c.QueryParam("n"))
	// ruleid: go.xss
	c.Blob(http.StatusOK, "image/svg+xml", []byte(c.QueryParam("o")))
	// ruleid: go.xss
	c.Blob(http.StatusOK, echo.MIMETextHTML, []byte(c.QueryParam("p")))
	// ruleid: go.xss
	return c.Blob(http.StatusOK, echo.MIMETextHTMLCharsetUTF8, []byte(c.QueryParam("q")))
}

// Non-HTML types set with Echo's constants, by the literal header name or echo.HeaderContentType.
func EchoApplicationJSONNamed(c echo.Context) error {
	c.Response().Header().Set("Content-Type", echo.MIMEApplicationJSON)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoApplicationJSONCharsetUTF8Named(c echo.Context) error {
	c.Response().Header().Set("Content-Type", echo.MIMEApplicationJSONCharsetUTF8)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoApplicationJavaScriptNamed(c echo.Context) error {
	c.Response().Header().Set("Content-Type", echo.MIMEApplicationJavaScript)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoApplicationJavaScriptCharsetUTF8Named(c echo.Context) error {
	c.Response().Header().Set("Content-Type", echo.MIMEApplicationJavaScriptCharsetUTF8)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoTextPlainCharsetUTF8Named(c echo.Context) error {
	c.Response().Header().Set("Content-Type", echo.MIMETextPlainCharsetUTF8)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoOctetStreamNamed(c echo.Context) error {
	c.Response().Header().Set("Content-Type", echo.MIMEOctetStream)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoApplicationJSONConst(c echo.Context) error {
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoApplicationJSONCharsetUTF8Const(c echo.Context) error {
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationJSONCharsetUTF8)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoApplicationJavaScriptConst(c echo.Context) error {
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationJavaScript)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoApplicationJavaScriptCharsetUTF8Const(c echo.Context) error {
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMEApplicationJavaScriptCharsetUTF8)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoTextPlainConst(c echo.Context) error {
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMETextPlain)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoTextPlainCharsetUTF8Const(c echo.Context) error {
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMETextPlainCharsetUTF8)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

func EchoOctetStreamConst(c echo.Context) error {
	c.Response().Header().Set(echo.HeaderContentType, echo.MIMEOctetStream)
	// ok: go.xss
	_, err := c.Response().Write([]byte(c.QueryParam("msg")))
	return err
}

// The header map set directly, and Gin's c.Header.
func MapHeader(w http.ResponseWriter, r *http.Request) {
	w.Header()["Content-Type"] = []string{"text/csv"}
	// ok: go.xss
	io.WriteString(w, r.FormValue("row"))
}

func GinPlain(c *gin.Context) {
	c.Header("Content-Type", "text/plain; charset=utf-8")
	// ok: go.xss
	c.Writer.WriteString(c.Query("msg"))
}

// Every way a text/template is recognised: made in the function, a parameter of a function or a
// method (with or without results), a field reached through a pointer or value receiver; unaliased
// and under the alias.
func LocalTemplates(w http.ResponseWriter, r *http.Request) {
	files, err := template.ParseFiles("/srv/views/page.tmpl")
	if err != nil {
		return
	}
	// ruleid: go.xss
	files.Execute(w, r.FormValue("a"))
	var later *template.Template
	later = template.New("later")
	// ruleid: go.xss
	later.Execute(w, r.FormValue("b"))
	short := mail.New("short")
	// ruleid: go.xss
	short.Execute(w, r.FormValue("c"))
	chained := mail.New("chained").Funcs(nil)
	// ruleid: go.xss
	chained.Execute(w, r.FormValue("d"))
	parsed, err := mail.ParseGlob("/srv/views/*.tmpl")
	if err != nil {
		return
	}
	// ruleid: go.xss
	parsed.Execute(w, r.FormValue("e"))
	built, err := mail.New("built").Parse("<p>{{.}}</p>")
	if err != nil {
		return
	}
	// ruleid: go.xss
	built.Execute(w, r.FormValue("f"))
	full, err := mail.New("full").Funcs(nil).Parse("<p>{{.}}</p>")
	if err != nil {
		return
	}
	// ruleid: go.xss
	full.Execute(w, r.FormValue("g"))
	var local = mail.New("local")
	// ruleid: go.xss
	local.Execute(w, r.FormValue("h"))
	var assigned *mail.Template
	assigned = mail.New("assigned")
	// ruleid: go.xss
	assigned.Execute(w, r.FormValue("i"))
}

func renderText(w http.ResponseWriter, r *http.Request, t *template.Template) {
	// ruleid: go.xss
	t.Execute(w, r.FormValue("name"))
}

func renderMail(w http.ResponseWriter, r *http.Request, t *mail.Template) {
	// ruleid: go.xss
	t.Execute(w, r.FormValue("name"))
}

func renderMailErr(w http.ResponseWriter, r *http.Request, t *mail.Template) error {
	// ruleid: go.xss
	return t.Execute(w, r.FormValue("name"))
}

func (n *Notifier) Render(w http.ResponseWriter, r *http.Request, t *template.Template) {
	// ruleid: go.xss
	t.Execute(w, r.FormValue("name"))
}

func (n *Notifier) RenderErr(w http.ResponseWriter, r *http.Request, t *template.Template) error {
	// ruleid: go.xss
	return t.Execute(w, r.FormValue("name"))
}

func (n *Notifier) RenderMail(w http.ResponseWriter, r *http.Request, t *mail.Template) {
	// ruleid: go.xss
	t.Execute(w, r.FormValue("name"))
}

func (n *Notifier) RenderMailErr(w http.ResponseWriter, r *http.Request, t *mail.Template) error {
	// ruleid: go.xss
	return t.Execute(w, r.FormValue("name"))
}

func (n *Notifier) NotifyErr(w http.ResponseWriter, r *http.Request) error {
	// ruleid: go.xss
	return n.body.Execute(w, r.FormValue("name"))
}

func (n Notifier) NotifyValue(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.xss
	n.body.Execute(w, r.FormValue("name"))
}

func (n Notifier) NotifyValueErr(w http.ResponseWriter, r *http.Request) error {
	// ruleid: go.xss
	return n.body.Execute(w, r.FormValue("name"))
}

type Mailer struct {
	body *mail.Template
}

func (m *Mailer) Send(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.xss
	m.body.Execute(w, r.FormValue("name"))
}

func (m *Mailer) SendErr(w http.ResponseWriter, r *http.Request) error {
	// ruleid: go.xss
	return m.body.Execute(w, r.FormValue("name"))
}

func (m Mailer) SendValue(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.xss
	m.body.Execute(w, r.FormValue("name"))
}

func (m Mailer) SendValueErr(w http.ResponseWriter, r *http.Request) error {
	// ruleid: go.xss
	return m.body.Execute(w, r.FormValue("name"))
}

// html/template executed into the Gin and Echo writers.
func GinSafe(c *gin.Context) {
	// ok: go.xss
	safeGreeting.Execute(c.Writer, c.Query("name"))
	// ok: go.xss
	safeGreeting.ExecuteTemplate(c.Writer, "greeting", c.Query("name"))
}

func EchoSafe(c echo.Context) error {
	// ok: go.xss
	safeGreeting.Execute(c.Response(), c.QueryParam("name"))
	// ok: go.xss
	return safeGreeting.ExecuteTemplate(c.Response(), "greeting", c.QueryParam("name"))
}

func EchoV5Safe(c *echo.Context) error {
	// ok: go.xss
	safeGreeting.Execute(c.Response(), c.QueryParam("name"))
	// ok: go.xss
	return safeGreeting.ExecuteTemplate(c.Response(), "greeting", c.QueryParam("name"))
}

// The PowerShell shapes of go.command-injection: what it reports is not reported again here; a
// fixed script or command given request data as a parameter may print it back.
func PowerShellOutput(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.FormValue("q")
	ps1, _ := exec.Command("pwsh", "-CommandWithArgs", "Get-Item "+q, "first").Output()
	// ok: go.xss
	w.Write(ps1)
	ps2, _ := exec.CommandContext(ctx, "pwsh.exe", "-cwa", q).Output()
	// ok: go.xss
	w.Write(ps2)
	ps3, _ := exec.CommandContext(ctx, "pwsh", "-NoProfile", "-c", "Get-Item", q).Output()
	// ok: go.xss
	w.Write(ps3)
	ps4, _ := exec.Command("pwsh", "-File", q).Output()
	// ok: go.xss
	w.Write(ps4)
	ps5, _ := exec.CommandContext(ctx, "powershell.exe", "-f", q, "-Mode", "fast").Output()
	// ok: go.xss
	w.Write(ps5)
	ps6, _ := exec.Command("pwsh", q).Output()
	// ok: go.xss
	w.Write(ps6)
	ps7, _ := exec.CommandContext(ctx, "powershell", r.URL.Query().Get("script")).Output()
	// ok: go.xss
	w.Write(ps7)
	ps8, _ := exec.Command("pwsh", "-NoProfile", "-NonInteractive", q).Output()
	// ok: go.xss
	w.Write(ps8)
	ps9, _ := exec.CommandContext(ctx, "pwsh", "-nologo", q).Output()
	// ok: go.xss
	w.Write(ps9)
	ps10, _ := exec.Command("pwsh", "-ExecutionPolicy", "Bypass", q).Output()
	// ok: go.xss
	w.Write(ps10)
	ps11, _ := exec.CommandContext(ctx, "pwsh", "-WorkingDirectory", "/srv", q).Output()
	// ok: go.xss
	w.Write(ps11)
	ps12, _ := exec.Command("powershell", "-Version", "2.0", q).Output()
	// ok: go.xss
	w.Write(ps12)
	ps13, _ := exec.CommandContext(ctx, "powershell.exe", "-version", "5.1", q).Output()
	// ok: go.xss
	w.Write(ps13)
	ps14, _ := exec.Command("powershell.exe", "Get-ChildItem", q).Output()
	// ok: go.xss
	w.Write(ps14)
	ps15, _ := exec.CommandContext(ctx, "powershell.exe", "report.ps1", q).Output()
	// ok: go.xss
	w.Write(ps15)
	ps16, _ := exec.Command("powershell.exe", "report.ps1", "-c", q).Output()
	// ok: go.xss
	w.Write(ps16)
	ps17, _ := exec.Command("pwsh", "-File", "resize.ps1", "-c", q).Output()
	// ruleid: go.xss
	w.Write(ps17)
	ps18, _ := exec.CommandContext(ctx, "pwsh", "-f", "resize.ps1", "-Command", q).Output()
	// ruleid: go.xss
	w.Write(ps18)
	ps19, _ := exec.Command("pwsh", "-cwa", "Write-Output $args", "-c", q).Output()
	// ruleid: go.xss
	w.Write(ps19)
	ps20, _ := exec.CommandContext(ctx, "pwsh", "-CommandWithArgs", "Write-Output $args", q).Output()
	// ruleid: go.xss
	w.Write(ps20)
	ps21, _ := exec.Command("pwsh", "resize.ps1", "-c", q).Output()
	// ruleid: go.xss
	w.Write(ps21)
	ps22, _ := exec.CommandContext(ctx, "pwsh", "-NoProfile", "resize.ps1", "-File", q).Output()
	// ruleid: go.xss
	w.Write(ps22)
	ps23, _ := exec.Command("pwsh", "-NoProfile", "resize.ps1", q).Output()
	// ruleid: go.xss
	w.Write(ps23)
	ps24, _ := exec.CommandContext(ctx, "pwsh", "-NoProfile", "resize.ps1", q).Output()
	// ruleid: go.xss
	w.Write(ps24)
	ps25, _ := exec.Command("pwsh", "./deploy", "-i", q).Output()
	// ruleid: go.xss
	w.Write(ps25)
	ps26, _ := exec.CommandContext(ctx, "pwsh", "./deploy", "-c", q).Output()
	// ruleid: go.xss
	w.Write(ps26)
	ps27, _ := exec.Command("pwsh", "./deploy", "-File", q).Output()
	// ruleid: go.xss
	w.Write(ps27)
	ps28, _ := exec.CommandContext(ctx, "pwsh", "./deploy", q).Output()
	// ruleid: go.xss
	w.Write(ps28)
	ps29, _ := exec.CommandContext(ctx, "pwsh", "./deploy", "-i", q).Output()
	// ruleid: go.xss
	w.Write(ps29)
	ps30, _ := exec.CommandContext(ctx, "powershell.exe", "-File", "resize.ps1", "-c", q).Output()
	// ruleid: go.xss
	w.Write(ps30)
	ps31, _ := exec.Command("pwsh", "-NoProfile", "resize.ps1", "-c", q).Output()
	// ruleid: go.xss
	w.Write(ps31)
	ps32, _ := exec.Command("powershell", "-File", "resize.ps1", "-NoLogo", q).Output()
	// ruleid: go.xss
	w.Write(ps32)
	ps33, _ := exec.CommandContext(ctx, "powershell.exe", "-File", "resize.ps1", "-NoLogo", q).Output()
	// ruleid: go.xss
	w.Write(ps33)
	ps34, _ := exec.Command("pwsh", "-cwa", "Write-Output $args", "-NoProfile", q).Output()
	// ruleid: go.xss
	w.Write(ps34)
	ps35, _ := exec.Command("pwsh", "-NoProfile", "resize.ps1", "-NoLogo", q).Output()
	// ruleid: go.xss
	w.Write(ps35)
	ps36, _ := exec.CommandContext(ctx, "pwsh", "-NoProfile", "resize.ps1", "-NoLogo", q).Output()
	// ruleid: go.xss
	w.Write(ps36)
	ps37, _ := exec.Command("pwsh", "-Version", q).Output()
	// ruleid: go.xss
	w.Write(ps37)
}

// PowerShell given its arguments as a slice: go.command-injection does not follow slices, so the
// output stays request data here.
func PowerShellSlice(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	args := []string{"-NoProfile", "-File", "report.ps1", r.FormValue("name")}
	viaSlice, _ := exec.Command("pwsh", args...).Output()
	// ruleid: go.xss
	w.Write(viaSlice)
	viaContext, _ := exec.CommandContext(ctx, "powershell.exe", args...).Output()
	// ruleid: go.xss
	w.Write(viaContext)
	viaFile, _ := exec.Command("pwsh", "-NoProfile", "-File", args...).Output()
	// ruleid: go.xss
	w.Write(viaFile)
	viaCwa, _ := exec.CommandContext(ctx, "pwsh", "-cwa", args...).Output()
	// ruleid: go.xss
	w.Write(viaCwa)
}

// Test support: a handler inside a function that takes a *testing.T, *testing.B, *testing.F,
// *testing.M or testing.TB serves only the requests of its own test (an httptest server, a
// subtest, TestMain), in a _test.go file or in a helper package.
func NewFixtureServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ok: go.xss
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("name"))
	}))
}

func recordingServer(tb testing.TB) (*httptest.Server, error) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		// ok: go.xss
		w.Write(body)
	}))
	return srv, nil
}

func TestHello(t *testing.T) {
	t.Run("served", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// ok: go.xss
			fmt.Fprint(w, "<p>"+r.FormValue("bio")+"</p>")
		}))
		defer srv.Close()
	})
}

func BenchmarkGinPages(b *testing.B) {
	router := gin.New()
	router.GET("/pages", func(c *gin.Context) {
		// ok: go.xss
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte("<p>"+c.Query("text")+"</p>"))
	})
}

func FuzzEchoPages(f *testing.F) {
	e := echo.New()
	e.GET("/pages", func(c echo.Context) error {
		// ok: go.xss
		return c.HTML(http.StatusOK, "<p>"+c.QueryParam("text")+"</p>")
	})
}

var fixtureCase = func(t *testing.T) {
	http.HandleFunc("/cases/", func(w http.ResponseWriter, r *http.Request) {
		// ok: go.xss
		io.WriteString(w, "<div>"+r.FormValue("case")+"</div>")
	})
}

func TestMain(m *testing.M) {
	http.HandleFunc("/fixtures/", func(w http.ResponseWriter, r *http.Request) {
		// ok: go.xss
		greeting.Execute(w, r.URL.Query().Get("name"))
	})
	os.Exit(m.Run())
}

type fixtureSuite struct{ prefix string }

func (s *fixtureSuite) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// ok: go.xss
		fmt.Fprintf(w, "%s<p>%s</p>", s.prefix, r.URL.Query().Get("name"))
	}
}

// The same handlers outside test support are reported: a parameter of another type named T, or
// a handler whose name starts with Test, is not a test.
type Swatch struct{ T string }

func SwatchPreview(t *Swatch, w http.ResponseWriter, r *http.Request) {
	// ruleid: go.xss
	fmt.Fprintf(w, "<div class=%q>%s</div>", t.T, r.URL.Query().Get("name"))
}

func TestPage(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.xss
	w.Write([]byte(r.FormValue("body")))
}

func ServeFixtures() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ruleid: go.xss
		fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("name"))
	}))
}

// A handler declared at the top level of a test file, outside any function that takes a testing
// parameter, is still reported.
func fixtureHandler(w http.ResponseWriter, r *http.Request) {
	// todook: go.xss
	fmt.Fprintf(w, "<p>%s</p>", r.URL.Query().Get("name"))
}

func TestFixtureHandler(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(fixtureHandler))
	defer srv.Close()
}

// Fiber v2 & v3: HTML responses only when an HTML content type is set (SendString defaults to
// text/plain and Send sets no Content-Type).
type FiberPost struct {
	Body string `json:"body" query:"body" form:"body"`
	Page int    `json:"page" query:"page" form:"page"`
}

func FiberV2ChainedHTML(c *fiber.Ctx) error {
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + c.Query("name") + "</p>")
	// ruleid: go.xss
	c.Type("html", "utf-8").Send([]byte("<p>" + c.Params("bio") + "</p>"))
	// ruleid: go.xss
	c.Type("html").WriteString("<p>" + c.Query("name") + "</p>")
	// ruleid: go.xss
	c.Type("html").Write([]byte("<p>" + c.Params("bio") + "</p>"))
	// ruleid: go.xss
	c.Type("html").Status(fiber.StatusOK).SendString("<p>" + c.FormValue("note") + "</p>")
	// ruleid: go.xss
	c.Type("html").Status(fiber.StatusOK).Send([]byte("<p>" + c.Get("X-Title") + "</p>"))
	// ruleid: go.xss
	c.Type("html").Status(fiber.StatusOK).WriteString("<p>" + c.FormValue("note") + "</p>")
	// ruleid: go.xss
	c.Type("html").Status(fiber.StatusOK).Write([]byte("<p>" + c.Get("X-Title") + "</p>"))
	// ruleid: go.xss
	c.Status(fiber.StatusOK).Type("html").SendString("<p>" + c.Cookies("theme") + "</p>")
	// ruleid: go.xss
	c.Status(fiber.StatusOK).Type("svg").Send([]byte(string(c.Body())))
	// ruleid: go.xss
	c.Status(fiber.StatusOK).Type("html").WriteString("<p>" + c.Cookies("theme") + "</p>")
	// ruleid: go.xss
	c.Status(fiber.StatusOK).Type("svg").Write([]byte(string(c.Body())))
	// Safe forms with chained calls, escaped HTML, and scalar helpers.
	// ok: go.xss
	c.JSON(fiber.Map{"name": c.Query("name")})
	// ok: go.xss
	c.Type("json").SendString(`{"name":"` + c.Query("name") + `"}`)
	// ok: go.xss
	c.Type("txt").SendString(c.Query("name"))
	// ok: go.xss
	c.Type("html").SendString("<p>" + html.EscapeString(c.Query("name")) + "</p>")
	// ok: go.xss
	c.Type("html").SendString(fmt.Sprintf("<p>Page %d</p>", c.QueryInt("page")))
	paramPage, _ := c.ParamsInt("page")
	// ok: go.xss
	c.Type("html").SendString(fmt.Sprintf("<p>Page %d</p>", paramPage))
	return nil
}

func FiberV2BareSendSafe(c *fiber.Ctx) error {
	// Safe forms: bare SendString/Send default to text/plain or no Content-Type.
	if c.Query("fmt") == "html" {
		return c.Type("html").SendString("<p>static</p>")
	}
	// ok: go.xss
	c.SendString("<p>" + c.Query("name") + "</p>")
	// ok: go.xss
	c.Send([]byte("<p>" + c.Query("name") + "</p>"))
	// ok: go.xss
	c.Status(fiber.StatusOK).SendString("<p>" + c.Query("name") + "</p>")
	// ok: go.xss
	c.Status(fiber.StatusOK).Send([]byte("<p>" + c.Query("name") + "</p>"))
	// ok: go.xss
	c.WriteString("<p>" + c.Query("name") + "</p>")
	// ok: go.xss
	c.Write([]byte("<p>" + c.Query("name") + "</p>"))
	return nil
}

func FiberV2SetTypeHTML(c *fiber.Ctx) error {
	c.Type("html")
	// ruleid: go.xss
	c.SendString("<p>" + c.Query("name") + "</p>")
	// ruleid: go.xss
	c.Send([]byte("<p>" + c.Params("bio") + "</p>"))
	// ruleid: go.xss
	c.WriteString("<p>" + c.FormValue("note") + "</p>")
	// ruleid: go.xss
	c.Write([]byte("<p>" + string(c.Request().Body()) + "</p>"))
	// ruleid: go.xss
	c.Status(fiber.StatusOK).SendString("<p>" + string(c.Request().Header.Peek("X-Title")) + "</p>")
	// ruleid: go.xss
	c.Status(fiber.StatusOK).Send([]byte("<p>" + c.Get("X-Bio") + "</p>"))
	// ruleid: go.xss
	c.Status(fiber.StatusOK).WriteString("<p>" + c.Query("name") + "</p>")
	// ruleid: go.xss
	c.Status(fiber.StatusOK).Write([]byte("<p>" + c.Params("bio") + "</p>"))
	var buf bytes.Buffer
	greeting.Execute(&buf, c.Query("name"))
	// ruleid: go.xss
	c.Send(buf.Bytes())
	// ok: go.xss
	c.SendString("<p>" + html.EscapeString(c.Query("name")) + "</p>")
	return nil
}

func FiberV2SetHeaderHTML(c *fiber.Ctx) error {
	c.Set("Content-Type", "text/html; charset=utf-8")
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberV2SetHeaderConstLit(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, "text/html; charset=utf-8")
	// ruleid: go.xss
	return c.Send([]byte("<p>" + c.Query("name") + "</p>"))
}

func FiberV2SetLitMimeHTML(c *fiber.Ctx) error {
	c.Set("Content-Type", fiber.MIMETextHTML)
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberV2SetLitMimeHTMLUTF8(c *fiber.Ctx) error {
	c.Set("Content-Type", fiber.MIMETextHTMLCharsetUTF8)
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberV2SetConstMimeHTML(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, fiber.MIMETextHTML)
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberV2SetConstMimeHTMLUTF8(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberV2SetPlainText(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, fiber.MIMETextPlainCharsetUTF8)
	// ok: go.xss
	c.SendString(c.Query("name"))
	// ok: go.xss
	c.WriteString(c.Query("name"))
	// ok: go.xss
	c.Write([]byte(c.Query("name")))
	return nil
}

func FiberV2BindersHTML(c *fiber.Ctx) error {
	c.Type("html")
	var b1 FiberPost
	if err := c.BodyParser(&b1); err != nil {
		return err
	}
	// ruleid: go.xss
	c.SendString("<p>" + b1.Body + "</p>")
	// ok: go.xss
	c.SendString(fmt.Sprintf("<p>%d</p>", b1.Page))
	var b2 FiberPost
	if c.QueryParser(&b2) == nil {
		// ruleid: go.xss
		c.SendString(b2.Body)
	}
	var b3 FiberPost
	c.ParamsParser(&b3)
	// ruleid: go.xss
	c.SendString(b3.Body)
	var b4 FiberPost
	c.ReqHeaderParser(&b4)
	// ruleid: go.xss
	c.SendString(b4.Body)
	var b5 FiberPost
	c.CookieParser(&b5)
	// ruleid: go.xss
	c.SendString(b5.Body)
	p1 := new(FiberPost)
	c.BodyParser(p1)
	// ruleid: go.xss
	c.SendString(p1.Body)
	p2 := &FiberPost{}
	c.QueryParser(p2)
	// ruleid: go.xss
	c.SendString(p2.Body)
	p3 := new(FiberPost)
	c.ParamsParser(p3)
	// ruleid: go.xss
	c.SendString(p3.Body)
	p4 := &FiberPost{}
	c.ReqHeaderParser(p4)
	// ruleid: go.xss
	c.SendString(p4.Body)
	p5 := new(FiberPost)
	c.CookieParser(p5)
	// ruleid: go.xss
	c.SendString(p5.Body)
	return nil
}

func FiberV3ChainedHTML(c fiberv3.Ctx) error {
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + c.Query("name") + "</p>")
	// ruleid: go.xss
	c.Type("html", "utf-8").Send([]byte("<p>" + c.Params("bio") + "</p>"))
	// ruleid: go.xss
	c.Type("html").WriteString("<p>" + c.Query("name") + "</p>")
	// ruleid: go.xss
	c.Type("html").Write([]byte("<p>" + c.Params("bio") + "</p>"))
	// ruleid: go.xss
	c.Type("html").Status(fiberv3.StatusOK).SendString("<p>" + c.FormValue("note") + "</p>")
	// ruleid: go.xss
	c.Type("html").Status(fiberv3.StatusOK).Send([]byte("<p>" + c.Get("X-Title") + "</p>"))
	// ruleid: go.xss
	c.Type("html").Status(fiberv3.StatusOK).WriteString("<p>" + c.FormValue("note") + "</p>")
	// ruleid: go.xss
	c.Type("html").Status(fiberv3.StatusOK).Write([]byte("<p>" + c.Get("X-Title") + "</p>"))
	// ruleid: go.xss
	c.Status(fiberv3.StatusOK).Type("html").SendString("<p>" + c.Cookies("theme") + "</p>")
	// ruleid: go.xss
	c.Status(fiberv3.StatusOK).Type("html").Send([]byte(string(c.Body())))
	// ruleid: go.xss
	c.Status(fiberv3.StatusOK).Type("html").WriteString("<p>" + c.Cookies("theme") + "</p>")
	// ruleid: go.xss
	c.Status(fiberv3.StatusOK).Type("html").Write([]byte(string(c.Body())))
	// Fiber v3 generic package-level accessors.
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + fiberv3.Query[string](c, "name") + "</p>")
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + fiberv3.Params[string](c, "bio") + "</p>")
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + fiberv3.GetReqHeader[string](c, "X-Title") + "</p>")
	// Safe forms: JSON and generic numeric helpers.
	// ok: go.xss
	c.JSON(fiberv3.Map{"name": c.Query("name")})
	// ok: go.xss
	c.Type("html").SendString(fmt.Sprintf("<p>Page %d</p>", fiberv3.Query[int](c, "page")))
	return nil
}

func FiberV3BareSendSafe(c fiberv3.Ctx) error {
	if c.Query("fmt") == "html" {
		return c.Type("html").SendString("<p>static</p>")
	}
	// ok: go.xss
	c.SendString("<p>" + c.Query("name") + "</p>")
	// ok: go.xss
	c.Send([]byte("<p>" + c.Query("name") + "</p>"))
	// ok: go.xss
	c.Status(fiberv3.StatusOK).SendString("<p>" + c.Query("name") + "</p>")
	// ok: go.xss
	c.WriteString("<p>" + c.Query("name") + "</p>")
	// ok: go.xss
	c.Write([]byte("<p>" + c.Query("name") + "</p>"))
	return nil
}

func FiberV3SetHTMLAndBinders(c fiberv3.Ctx) error {
	c.Set(fiberv3.HeaderContentType, fiberv3.MIMETextHTMLCharsetUTF8)
	// ruleid: go.xss
	c.SendString("<p>" + c.Query("name") + "</p>")
	// ruleid: go.xss
	c.Send([]byte("<p>" + c.Params("bio") + "</p>"))
	// ruleid: go.xss
	c.WriteString("<p>" + string(c.Request().Body()) + "</p>")
	// ruleid: go.xss
	c.Write([]byte("<p>" + string(c.Request().Header.Peek("X-Title")) + "</p>"))
	// ruleid: go.xss
	c.Status(fiberv3.StatusOK).SendString("<p>" + c.Get("X-Name") + "</p>")
	// ruleid: go.xss
	c.Status(fiberv3.StatusOK).Send([]byte("<p>" + c.FormValue("note") + "</p>"))
	// ruleid: go.xss
	c.Status(fiberv3.StatusOK).WriteString("<p>" + c.Get("X-Name") + "</p>")
	// ruleid: go.xss
	c.Status(fiberv3.StatusOK).Write([]byte("<p>" + c.FormValue("note") + "</p>"))
	var in FiberPost
	if err := c.Bind().Body(&in); err != nil {
		return err
	}
	// ruleid: go.xss
	c.SendString(in.Body)
	// ok: go.xss
	c.SendString(fmt.Sprintf("<p>%d</p>", in.Page))
	var auto FiberPost
	if c.Bind().WithAutoHandling().Query(&auto) == nil {
		// ruleid: go.xss
		c.SendString(auto.Body)
	}
	p1 := new(FiberPost)
	c.Bind().JSON(p1)
	// ruleid: go.xss
	c.SendString(p1.Body)
	p2 := &FiberPost{}
	c.Bind().WithAutoHandling().All(p2)
	// ruleid: go.xss
	c.SendString(p2.Body)
	// RespHeader reads response headers, not request input.
	var r1 FiberPost
	c.Bind().RespHeader(&r1)
	// ok: go.xss
	c.SendString(r1.Body)
	var r2 FiberPost
	c.Bind().WithAutoHandling().RespHeader(&r2)
	// ok: go.xss
	c.SendString(r2.Body)
	pr1 := new(FiberPost)
	c.Bind().RespHeader(pr1)
	// ok: go.xss
	c.SendString(pr1.Body)
	pr2 := &FiberPost{}
	c.Bind().WithAutoHandling().RespHeader(pr2)
	// ok: go.xss
	c.SendString(pr2.Body)
	return nil
}

func TestFiberXSS(t *testing.T) {
	app := fiber.New()
	app.Get("/greet", func(c *fiber.Ctx) error {
		// ok: go.xss
		return c.Type("html").SendString("<p>" + c.Query("name") + "</p>")
	})
}

// Numeric conversions and literal allow-list switches sanitize values for HTML/SVG responses.
type FiberMetric int64

func FiberNumericConversionSafe(c *fiber.Ctx, lookup func(string) FiberMetric) error {
	raw := lookup(c.Params("id"))
	val := float64(raw)
	c.Set("Content-Type", "image/svg+xml")
	// ok: go.xss
	return c.Status(fiber.StatusOK).SendString(fmt.Sprintf("<svg><text>%.1f</text></svg>", val))
}

func FiberSwitchAllowListSafe(c *fiber.Ctx) error {
	period := c.Params("period")
	switch period {
	case "day":
		_ = 1
	case "week", "month":
		_ = 2
	default:
		return c.Status(fiber.StatusBadRequest).SendString("invalid period")
	}
	c.Set("Content-Type", "image/svg+xml")
	// ok: go.xss
	return c.Status(fiber.StatusOK).Send([]byte("<svg><text>" + period + "</text></svg>"))
}

func FiberSwitchAllowListOneStmtDefault(c *fiber.Ctx) error {
	period := c.Params("period")
	switch period {
	case `day`:
		_ = 1
	default:
		c.Status(fiber.StatusBadRequest)
		return c.SendString("invalid")
	}
	// ok: go.xss
	return c.Type("html").SendString("<p>" + period + "</p>")
}

func FiberSwitchAllowListTwoStmtDefault(c *fiber.Ctx) error {
	period := c.Params("period")
	switch period {
	case "day":
		_ = 1
	default:
		c.Set("X-Err", "bad")
		c.Status(fiber.StatusBadRequest)
		return c.SendString("invalid")
	}
	// ok: go.xss
	return c.Type("html").SendString("<p>" + period + "</p>")
}

func FiberSwitchUnsafeCases(c *fiber.Ctx, extra string, flag bool) error {
	// Missing default branch stays tainted.
	p1 := c.Params("p1")
	switch p1 {
	case "day":
		_ = 1
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p1 + "</p>")

	// Default branch that does not return stays tainted.
	p2 := c.Params("p2")
	switch p2 {
	case "day":
		_ = 1
	default:
		_ = 0
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p2 + "</p>")

	// Conditional return inside default stays tainted.
	p3 := c.Params("p3")
	switch p3 {
	case "day":
		_ = 1
	default:
		if flag {
			return nil
		}
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p3 + "</p>")

	// Sink inside default branch itself stays tainted.
	p4 := c.Params("p4")
	switch p4 {
	case "day":
		_ = 1
	default:
		// ruleid: go.xss
		return c.Type("html").SendString("<p>bad: " + p4 + "</p>")
	}

	// Non-literal case values (single, first, last, middle) stay tainted.
	p5 := c.Params("p5")
	switch p5 {
	case extra:
		_ = 1
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p5 + "</p>")

	p6 := c.Params("p6")
	switch p6 {
	case extra, "day":
		_ = 1
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p6 + "</p>")

	p7 := c.Params("p7")
	switch p7 {
	case "day", extra:
		_ = 1
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p7 + "</p>")

	p8 := c.Params("p8")
	switch p8 {
	case "day", extra, "week":
		_ = 1
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p8 + "</p>")

	// Variable reassigned in a case (only, first, last) or after switch stays tainted.
	p9 := c.Params("p9")
	switch p9 {
	case "day":
		p9 = c.Query("override")
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p9 + "</p>")

	p10 := c.Params("p10")
	switch p10 {
	case "day":
		p10 = c.Query("override")
		_ = 1
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p10 + "</p>")

	p11 := c.Params("p11")
	switch p11 {
	case "day":
		_ = 1
		p11 = c.Query("override")
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p11 + "</p>")

	p12 := c.Params("p12")
	switch p12 {
	case "day":
		_ = 1
	default:
		return nil
	}
	p12 = c.Query("override")
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + p12 + "</p>")

	return nil
}

// Fiber HTML/XML setters: case-insensitive Content-Type, XML MIME constants, Status().Type() stmt.
func FiberV2SetUppercaseContentType(c *fiber.Ctx) error {
	c.Set("CONTENT-TYPE", "text/html; charset=utf-8")
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberV2SetStatusTypeStmt(c *fiber.Ctx) error {
	c.Status(fiber.StatusOK).Type("html")
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberV2SetXMLConstants(c *fiber.Ctx) error {
	c.Set("Content-Type", fiber.MIMETextXML)
	// ruleid: go.xss
	return c.SendString("<doc>" + c.Query("name") + "</doc>")
}

func FiberV2SetXMLUTF8(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, fiber.MIMETextXMLCharsetUTF8)
	// ruleid: go.xss
	return c.SendString("<doc>" + c.Query("name") + "</doc>")
}

func FiberV2SetAppXML(c *fiber.Ctx) error {
	c.Set("content-type", fiber.MIMEApplicationXML)
	// ruleid: go.xss
	return c.SendString("<doc>" + c.Query("name") + "</doc>")
}

func FiberV2SetAppXMLUTF8(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationXMLCharsetUTF8)
	// ruleid: go.xss
	return c.SendString("<doc>" + c.Query("name") + "</doc>")
}

// Fiber HTML-then-non-HTML Content-Type overrides (safe) vs non-HTML-then-HTML re-overrides (unsafe).
func FiberOverrideHtmlToTxtBranch(c *fiber.Ctx) error {
	c.Type("html")
	if c.Query("err") != "" {
		c.Type("txt")
		// ok: go.xss
		return c.Status(fiber.StatusBadRequest).SendString(c.Query("err"))
	}
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberOverrideHtmlToStatusTxt(c *fiber.Ctx) error {
	c.Type("html")
	c.Status(fiber.StatusBadRequest).Type("txt")
	// ok: go.xss
	return c.SendString(c.Query("err"))
}

func FiberOverrideHtmlToSetPlain(c *fiber.Ctx) error {
	c.Set("Content-Type", "text/html")
	c.Set("Content-Type", "text/plain; charset=utf-8")
	// ok: go.xss
	return c.Status(fiber.StatusBadRequest).SendString(c.Query("err"))
}

func FiberOverrideHtmlToSetHeaderLitPlain(c *fiber.Ctx) error {
	c.Type("html")
	c.Set(fiber.HeaderContentType, "application/json")
	// ok: go.xss
	return c.SendString(c.Query("err"))
}

func FiberOverrideHtmlToSetLitConstPlain(c *fiber.Ctx) error {
	c.Type("html")
	c.Set("Content-Type", fiber.MIMETextPlain)
	// ok: go.xss
	return c.SendString(c.Query("err"))
}

func FiberOverrideHtmlToSetConstPlainUTF8(c *fiber.Ctx) error {
	c.Type("html")
	c.Set(fiber.HeaderContentType, fiber.MIMETextPlainCharsetUTF8)
	// ok: go.xss
	return c.SendString(c.Query("err"))
}

func FiberOverrideHtmlToSetConstJSON(c *fiber.Ctx) error {
	c.Type("html")
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	// ok: go.xss
	return c.SendString(c.Query("err"))
}

func FiberReOverrideTxtToTypeHtml(c *fiber.Ctx) error {
	c.Type("txt")
	c.Type("html")
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberReOverrideSetPlainToTypeHtml(c *fiber.Ctx) error {
	c.Set("Content-Type", "text/plain")
	c.Type("html")
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberReOverrideHeaderPlainToTypeHtml(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, fiber.MIMETextPlain)
	c.Type("html")
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberReOverrideTxtToSetHtml(c *fiber.Ctx) error {
	c.Type("txt")
	c.Set("Content-Type", "text/html")
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberReOverrideSetPlainToSetHtml(c *fiber.Ctx) error {
	c.Set("Content-Type", "text/plain")
	c.Set("Content-Type", "text/html; charset=utf-8")
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberReOverrideHeaderPlainToHeaderHtml(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, fiber.MIMETextPlain)
	c.Set(fiber.HeaderContentType, "text/html; charset=utf-8")
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

// Switch allow-list: safe inside-case uses, hardened default/reassignment guards, and known limits.
func FiberSwitchInsideCaseSafe(c *fiber.Ctx) error {
	period := c.Params("period")
	switch period {
	case "day":
		// ok: go.xss
		return c.Type("html").SendString("<p>" + period + "</p>")
	case "week", "month":
		// ok: go.xss
		c.Type("html").SendString("<p>" + period + "</p>")
		return nil
	default:
		return c.Status(fiber.StatusBadRequest).SendString("invalid")
	}
}

func FiberSwitchDefaultPositions(c *fiber.Ctx) (int, error) {
	d1 := c.Params("d1")
	switch d1 {
	case "day":
		_ = 1
	default:
		// ruleid: go.xss
		return 0, c.Type("html").SendString("<p>" + d1 + "</p>")
	}
	d2 := c.Params("d2")
	switch d2 {
	case "day":
		_ = 1
	default:
		// ruleid: go.xss
		c.Type("html").SendString("<p>" + d2 + "</p>")
		return 0, nil
	}
	d3 := c.Params("d3")
	switch d3 {
	case "day":
		_ = 1
	default:
		// ruleid: go.xss
		c.Type("html").SendString("<p>" + d3 + "</p>")
		_ = 2
		return 0, nil
	}
	d4 := c.Params("d4")
	switch d4 {
	case "day":
		_ = 1
	default:
		_ = 1
		// ruleid: go.xss
		c.Type("html").SendString("<p>" + d4 + "</p>")
		return 0, nil
	}
	d5 := c.Params("d5")
	switch d5 {
	case "day":
		_ = 1
	default:
		_ = 1
		// ruleid: go.xss
		return 0, c.Type("html").SendString("<p>" + d5 + "</p>")
	}
	return 0, nil
}

func FiberSwitchDefaultOneStmtReturn(c *fiber.Ctx) error {
	d := c.Params("d")
	switch d {
	case "day":
		_ = 1
	default:
		c.Status(fiber.StatusBadRequest)
		// ruleid: go.xss
		return c.Type("html").SendString("<p>" + d + "</p>")
	}
	return nil
}

func splitFiber(s string) (string, string) { return s, s }

func FiberSwitchHardenedBypasses(c *fiber.Ctx, extra string, flag bool) error {
	// 3-value non-literal cases in first and last positions.
	t1 := c.Params("t1")
	switch t1 {
	case extra, "day", "week":
		_ = 1
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + t1 + "</p>")

	t2 := c.Params("t2")
	switch t2 {
	case "day", "week", extra:
		_ = 1
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + t2 + "</p>")

	// Multi-value case reassignments (2-value and 3-value).
	m1 := c.Params("m1")
	switch m1 {
	case "day", "week":
		m1 = c.Query("evil")
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + m1 + "</p>")

	m2 := c.Params("m2")
	switch m2 {
	case "day", "week", "month":
		_ = 1
		m2 = c.Query("evil")
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + m2 + "</p>")

	// Nested if/else reassignment inside a case.
	n1 := c.Params("n1")
	switch n1 {
	case "day":
		if flag {
			n1 = c.Query("evil")
		}
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + n1 + "</p>")

	n2 := c.Params("n2")
	switch n2 {
	case "day":
		if flag {
			_ = 1
		} else {
			n2 = c.Query("evil")
		}
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + n2 + "</p>")

	// Compound assignment (+=) inside a case and after switch.
	c1 := c.Params("c1")
	switch c1 {
	case "day", "week":
		c1 += c.Query("evil")
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + c1 + "</p>")

	c2 := c.Params("c2")
	switch c2 {
	case "day":
		_ = 1
	default:
		return nil
	}
	c2 += c.Query("evil")
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + c2 + "</p>")

	// Multi-LHS assignment inside a case and after switch (both positions).
	l1 := c.Params("l1")
	switch l1 {
	case "day", "week":
		l1, _ = strings.CutPrefix(c.Query("evil"), "pre")
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + l1 + "</p>")

	l2 := c.Params("l2")
	switch l2 {
	case "day":
		_ = 1
	default:
		return nil
	}
	l2, _ = strings.CutPrefix(c.Query("evil"), "pre")
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + l2 + "</p>")

	l3 := c.Params("l3")
	switch l3 {
	case "day":
		_, l3 = splitFiber(c.Query("evil"))
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + l3 + "</p>")

	l4 := c.Params("l4")
	switch l4 {
	case "day":
		_ = 1
	default:
		return nil
	}
	_, l4 = splitFiber(c.Query("evil"))
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + l4 + "</p>")

	// Address-of re-bind (json.Unmarshal / BodyParser) inside a case and after switch.
	a1 := c.Params("a1")
	switch a1 {
	case "day", "week":
		json.Unmarshal(c.Body(), &a1)
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + a1 + "</p>")

	a2 := c.Params("a2")
	switch a2 {
	case "day":
		_ = 1
	default:
		return nil
	}
	json.Unmarshal(c.Body(), &a2)
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + a2 + "</p>")

	// Multi-LHS initialization followed by reassignment/compound/multi-LHS/addr in case.
	mi1, _ := strings.CutPrefix(c.Params("mi1"), "p_")
	switch mi1 {
	case "day":
		mi1 = c.Query("evil")
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + mi1 + "</p>")

	mi2, _ := strings.CutPrefix(c.Params("mi2"), "p_")
	switch mi2 {
	case "day":
		mi2 += c.Query("evil")
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + mi2 + "</p>")

	mi3, _ := strings.CutPrefix(c.Params("mi3"), "p_")
	switch mi3 {
	case "day":
		mi3, _ = strings.CutPrefix(c.Query("evil"), "p_")
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + mi3 + "</p>")

	mi4, _ := splitFiber(c.Params("mi4"))
	switch mi4 {
	case "day":
		_, mi4 = splitFiber(c.Query("evil"))
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + mi4 + "</p>")

	mi5, _ := strings.CutPrefix(c.Params("mi5"), "p_")
	switch mi5 {
	case "day":
		json.Unmarshal(c.Body(), &mi5)
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + mi5 + "</p>")

	return nil
}

func FiberSwitchKnownLimits(c *fiber.Ctx, extra string) error {
	// Switch with init statement is not recognised as an allow-list.
	switch d := c.Params("d"); d {
	case "day":
		// todook: go.xss
		return c.Type("html").SendString("<p>" + d + "</p>")
	default:
		return nil
	}
}

func FiberSwitchThreeStmtDefaultLimit(c *fiber.Ctx) error {
	// Default with 3+ statements before return is not recognised.
	d := c.Params("d")
	switch d {
	case "day":
		_ = 1
	default:
		c.Set("X-A", "1")
		c.Set("X-B", "2")
		c.Status(fiber.StatusBadRequest)
		return c.SendString("bad")
	}
	// todook: go.xss
	return c.Type("html").SendString("<p>" + d + "</p>")
}

func FiberSwitchReassignedBeforeLimit(c *fiber.Ctx) error {
	// Variable reassigned before the switch is conservatively not sanitised.
	d := c.Params("d")
	d = strings.ToLower(d)
	switch d {
	case "day":
		_ = 1
	default:
		return nil
	}
	// todook: go.xss
	return c.Type("html").SendString("<p>" + d + "</p>")
}

func FiberSwitchFourValCaseLimit(c *fiber.Ctx, extra string) error {
	// 4+ values in one case clause: OpenGrep Go case patterns match fixed arity up to 3.
	d := c.Params("d")
	switch d {
	case "day", "week", "month", extra:
		_ = 1
	default:
		return nil
	}
	// todoruleid: go.xss
	return c.Type("html").SendString("<p>" + d + "</p>")
}

func FiberSwitchMultiReturnSafe(c *fiber.Ctx) (int, error) {
	period := c.Params("period")
	switch period {
	case "day":
		_ = 1
	default:
		return 0, nil
	}
	// ok: go.xss
	return 1, c.Type("html").SendString("<p>" + period + "</p>")
}

func renderSwitchParamSafe(c *fiber.Ctx, d string) error {
	switch d {
	case "day":
		_ = 1
	default:
		return nil
	}
	// ok: go.xss
	return c.Type("html").SendString("<p>" + d + "</p>")
}

func renderSwitchParamAssign(c *fiber.Ctx, d string) error {
	switch d {
	case "day":
		d = c.Query("evil")
	default:
		return nil
	}
	// ruleid: go.xss
	return c.Type("html").SendString("<p>" + d + "</p>")
}

func renderSwitchParamCompound(c *fiber.Ctx, d string) error {
	switch d {
	case "day":
		_ = 1
	default:
		return nil
	}
	d += c.Query("evil")
	// ruleid: go.xss
	return c.Type("html").SendString("<p>" + d + "</p>")
}

func renderSwitchParamMulti1(c *fiber.Ctx, d string) error {
	switch d {
	case "day":
		d, _ = strings.CutPrefix(c.Query("evil"), "p_")
	default:
		return nil
	}
	// ruleid: go.xss
	return c.Type("html").SendString("<p>" + d + "</p>")
}

func renderSwitchParamMulti2(c *fiber.Ctx, d string) error {
	switch d {
	case "day":
		_, d = splitFiber(c.Query("evil"))
	default:
		return nil
	}
	// ruleid: go.xss
	return c.Type("html").SendString("<p>" + d + "</p>")
}

func renderSwitchParamAddr(c *fiber.Ctx, d string) error {
	switch d {
	case "day":
		json.Unmarshal(c.Body(), &d)
	default:
		return nil
	}
	// ruleid: go.xss
	return c.Type("html").SendString("<p>" + d + "</p>")
}

func FiberSwitchParamCaller(c *fiber.Ctx) error {
	p := c.Params("period")
	renderSwitchParamSafe(c, p)
	renderSwitchParamAssign(c, p)
	renderSwitchParamCompound(c, p)
	renderSwitchParamMulti1(c, p)
	renderSwitchParamMulti2(c, p)
	return renderSwitchParamAddr(c, p)
}

// Switch allow-list: struct fields are excluded (closing field reassignment/re-bind bypasses),
// and zero-value var declarations populated via &x guard against later mutations.
func FiberSwitchStructFieldBypasses(c *fiber.Ctx) error {
	var in1 FiberPost
	c.QueryParser(&in1)
	switch in1.Body {
	case "day":
		_ = 1
	default:
		return nil
	}
	in1.Body = c.Query("evil")
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + in1.Body + "</p>")

	var in2 FiberPost
	c.QueryParser(&in2)
	switch in2.Body {
	case "day":
		_ = 1
	default:
		return nil
	}
	c.BodyParser(&in2)
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + in2.Body + "</p>")

	// Known limit: a clean switch on a struct field is conservatively not sanitised.
	var in3 FiberPost
	c.QueryParser(&in3)
	switch in3.Body {
	case "day":
		_ = 1
	default:
		return nil
	}
	// todook: go.xss
	return c.Type("html").SendString("<p>" + in3.Body + "</p>")
}

func FiberSwitchZeroValueVarGuards(c *fiber.Ctx) error {
	// Clean zero-value var populated once via Unmarshal and never mutated again is safe.
	var vOk string
	json.Unmarshal(c.Body(), &vOk)
	switch vOk {
	case "day":
		_ = 1
	default:
		return nil
	}
	// ok: go.xss
	c.Type("html").SendString("<p>" + vOk + "</p>")

	// Mutated zero-value vars stay tainted across =, +=, multi-LHS, and second &x calls.
	var v1 string
	if err := json.Unmarshal(c.Body(), &v1); err != nil {
		return err
	}
	switch v1 {
	case "day":
		_ = 1
	default:
		return nil
	}
	v1 = c.Query("evil")
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + v1 + "</p>")

	var v2 string
	json.Unmarshal(c.Body(), &v2)
	switch v2 {
	case "day":
		v2 += c.Query("evil")
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + v2 + "</p>")

	var v3 string
	json.Unmarshal(c.Body(), &v3)
	switch v3 {
	case "day":
		_ = 1
	default:
		return nil
	}
	v3, _ = strings.CutPrefix(c.Query("evil"), "p_")
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + v3 + "</p>")

	var v4 string
	json.Unmarshal(c.Body(), &v4)
	switch v4 {
	case "day":
		_ = 1
	default:
		return nil
	}
	_, v4 = splitFiber(c.Query("evil"))
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + v4 + "</p>")

	var v5 string
	json.Unmarshal(c.Body(), &v5)
	switch v5 {
	case "day":
		json.Unmarshal(c.Body(), &v5)
	default:
		return nil
	}
	// ruleid: go.xss
	c.Type("html").SendString("<p>" + v5 + "</p>")

	var v6 string
	if err := json.Unmarshal(c.Body(), &v6); err != nil {
		return err
	}
	switch v6 {
	case "day":
		_ = 1
	default:
		return nil
	}
	json.Unmarshal(c.Body(), &v6)
	// ruleid: go.xss
	return c.Type("html").SendString("<p>" + v6 + "</p>")
}

// Re-override from plain text back to HTML/XML via Fiber MIME constants.
func FiberReOverrideTxtToSetMimeHTML(c *fiber.Ctx) error {
	c.Type("txt")
	c.Set("Content-Type", fiber.MIMETextHTML)
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberReOverrideTxtToHeaderMimeHTML(c *fiber.Ctx) error {
	c.Type("txt")
	c.Set(fiber.HeaderContentType, fiber.MIMETextHTMLCharsetUTF8)
	// ruleid: go.xss
	return c.SendString("<p>" + c.Query("name") + "</p>")
}

func FiberReOverrideSetPlainToSetMimeXML(c *fiber.Ctx) error {
	c.Set("Content-Type", "text/plain")
	c.Set("Content-Type", fiber.MIMETextXML)
	// ruleid: go.xss
	return c.SendString("<doc>" + c.Query("name") + "</doc>")
}

func FiberReOverrideHeaderPlainToHeaderMimeXML(c *fiber.Ctx) error {
	c.Set(fiber.HeaderContentType, fiber.MIMETextPlain)
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationXML)
	// ruleid: go.xss
	return c.SendString("<doc>" + c.Query("name") + "</doc>")
}

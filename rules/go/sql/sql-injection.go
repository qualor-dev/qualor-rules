package shop

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	fiberv3 "github.com/gofiber/fiber/v3"
	"github.com/gorilla/mux"
	"github.com/jmoiron/sqlx"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"

	"example.com/shop/models"
)

type Handler struct {
	db *sql.DB
}

func (h *Handler) Orders(w http.ResponseWriter, r *http.Request) {
	customer := r.URL.Query().Get("customer")
	// ruleid: go.sql-injection
	rows, _ := h.db.Query("SELECT * FROM orders WHERE customer = '" + customer + "'")
	defer rows.Close()
	// ruleid: go.sql-injection
	h.db.QueryRow(fmt.Sprintf("SELECT * FROM orders WHERE id = %s", r.FormValue("id")))
	query := "DELETE FROM orders WHERE note = '" + r.PostFormValue("note") + "'"
	// ruleid: go.sql-injection
	h.db.Exec(query)
	// ruleid: go.sql-injection
	h.db.QueryContext(r.Context(), "SELECT * FROM items WHERE sku = '"+r.Header.Get("X-Sku")+"'")
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM orders WHERE customer = ?", customer)
	// ok: go.sql-injection
	h.db.QueryContext(r.Context(), "SELECT * FROM orders WHERE id = $1", r.FormValue("id"))
	// ok: go.sql-injection
	h.db.Exec("DELETE FROM orders WHERE expired")
	column := "name"
	if r.FormValue("sort") == "price" {
		column = "price"
	}
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items ORDER BY " + column)
	id, _ := strconv.Atoi(r.FormValue("id"))
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE id = %d", id))
	fmt.Fprintln(w, "ok")
}

// net/http (Go 1.22 ServeMux patterns): r.PathValue, and transactions and prepared statements.
func (h *Handler) Order(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.sql-injection
	h.db.QueryRow("SELECT * FROM orders WHERE id = " + r.PathValue("id"))
	// ok: go.sql-injection
	h.db.QueryRow("SELECT * FROM orders WHERE id = $1", r.PathValue("id"))
	tx, _ := h.db.Begin()
	// ruleid: go.sql-injection
	tx.Exec("UPDATE orders SET note = '" + r.URL.Query().Get("note") + "'")
	// ok: go.sql-injection
	tx.Exec("UPDATE orders SET note = ? WHERE id = ?", r.URL.Query().Get("note"), r.PathValue("id"))
	stmt, _ := h.db.Prepare("SELECT * FROM orders WHERE id = ?")
	// ok: go.sql-injection
	stmt.Query(r.PathValue("id"))
	conn, _ := h.db.Conn(r.Context())
	// ruleid: go.sql-injection
	conn.ExecContext(r.Context(), "DELETE FROM orders WHERE id = "+r.PathValue("id"))
	fmt.Fprintln(w, "ok")
}

// Routers on net/http: chi and gorilla/mux route variables.
func (h *Handler) Article(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM articles WHERE slug = '" + chi.URLParam(r, "slug") + "'")
	vars := mux.Vars(r)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM articles WHERE category = '" + vars["category"] + "'")
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM articles WHERE slug = ? AND category = ?", chi.URLParam(r, "slug"), vars["category"])
	fmt.Fprintln(w, "ok")
}

// Gin: path parameters, query strings, forms and headers on *gin.Context.
func (h *Handler) GinItem(c *gin.Context) {
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE id = '" + c.Param("id") + "'")
	// ruleid: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE name = '%s'", c.Query("name")))
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET note = '" + c.PostForm("note") + "'")
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO log (agent) VALUES ('" + c.GetHeader("User-Agent") + "')")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE sku = '" + c.Request.URL.Query().Get("sku") + "'")
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE id = ? AND name = ?", c.Param("id"), c.DefaultQuery("name", ""))
	// ok: go.sql-injection
	h.db.QueryContext(c.Request.Context(), "SELECT * FROM items WHERE id = ?", c.Param("id"))
	c.String(http.StatusOK, "ok")
}

// Echo: path parameters, query parameters and form values on echo.Context.
func (h *Handler) EchoItem(c echo.Context) error {
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE id = '" + c.Param("id") + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + c.QueryParam("name") + "'")
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET note = '" + c.FormValue("note") + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE sku = '" + c.Request().URL.Query().Get("sku") + "'")
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE id = ? AND name = ?", c.Param("id"), c.QueryParam("name"))
	return c.String(http.StatusOK, "ok")
}

// GORM: conditions with placeholders, structs and maps bind their values; the methods the GORM
// security guide names take SQL text.
type Item struct {
	ID   uint
	Name string
}

type Store struct {
	gdb *gorm.DB
	xdb *sqlx.DB
}

func (s *Store) Items(c *gin.Context) {
	var item Item
	var items []Item
	// ok: go.sql-injection
	s.gdb.Where("name = ?", c.Query("name")).First(&item)
	// ok: go.sql-injection
	s.gdb.First(&item, "id = ?", c.Param("id"))
	// ok: go.sql-injection
	s.gdb.Where(&Item{Name: c.Query("name")}).Find(&items)
	// ok: go.sql-injection
	s.gdb.Where(map[string]interface{}{"name": c.Query("name")}).Find(&items)
	// ok: go.sql-injection
	s.gdb.Raw("SELECT * FROM items WHERE name = ?", c.Query("name")).Scan(&item)
	// ok: go.sql-injection
	s.gdb.Exec("UPDATE items SET name = ? WHERE id = ?", c.PostForm("name"), c.Param("id"))
	// ruleid: go.sql-injection
	s.gdb.Raw("SELECT * FROM items WHERE name = '" + c.Query("name") + "'").Scan(&item)
	// ruleid: go.sql-injection
	s.gdb.Where(fmt.Sprintf("name = '%s'", c.Query("name"))).First(&item)
	// ruleid: go.sql-injection
	s.gdb.Exec("DELETE FROM items WHERE name = '" + c.PostForm("name") + "'")
	// ruleid: go.sql-injection
	s.gdb.Order(c.Query("sort")).Find(&items)
	// ruleid: go.sql-injection
	s.gdb.First(&item, c.Param("id"))
	// ruleid: go.sql-injection
	s.gdb.Where("deleted_at IS NULL").Where("name = '" + c.Query("name") + "'").Find(&items)
	id, _ := strconv.Atoi(c.Param("id"))
	// ok: go.sql-injection
	s.gdb.First(&item, id)
	// sqlx is not followed yet.
	// todoruleid: go.sql-injection
	s.xdb.Select(&items, "SELECT * FROM items WHERE name = '"+c.Query("name")+"'")
	c.JSON(http.StatusOK, items)
}

// Request bodies decoded or bound into a struct: encoding/json, Gin and Echo binding.
type ItemInput struct {
	Name string `json:"name"`
}

func (h *Handler) CreateItem(w http.ResponseWriter, r *http.Request) {
	var in ItemInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return
	}
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO items (name) VALUES ('" + in.Name + "')")
	// ok: go.sql-injection
	h.db.Exec("INSERT INTO items (name) VALUES (?)", in.Name)
	body, _ := io.ReadAll(r.Body)
	var other ItemInput
	json.Unmarshal(body, &other)
	// ruleid: go.sql-injection
	h.db.Exec("DELETE FROM items WHERE name = '" + other.Name + "'")
	fmt.Fprintln(w, "ok")
}

func (h *Handler) GinCreateItem(c *gin.Context) {
	var in ItemInput
	if err := c.ShouldBindJSON(&in); err != nil {
		return
	}
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO items (name) VALUES ('" + in.Name + "')")
	// ok: go.sql-injection
	h.db.Exec("INSERT INTO items (name) VALUES (?)", in.Name)
	var query ItemInput
	c.BindQuery(&query)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + query.Name + "'")
}

func (h *Handler) EchoCreateItem(c echo.Context) error {
	var in ItemInput
	if err := c.Bind(&in); err != nil {
		return err
	}
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO items (name) VALUES ('" + in.Name + "')")
	var body ItemInput
	if err := echo.BindBody(c, &body); err != nil {
		return err
	}
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET name = '" + body.Name + "'")
	// ok: go.sql-injection
	h.db.Exec("UPDATE items SET name = ?", body.Name)
	return nil
}

// Echo's DefaultBinder used directly: its BindBody, BindQueryParams, BindPathParams and
// BindHeaders methods, and Bind (v4 argument order: target first).
type ItemFilter struct {
	Name  string `query:"name"`
	Slug  string `param:"slug"`
	Agent string `header:"User-Agent"`
}

func (h *Handler) EchoBinderItems(c echo.Context) error {
	var body ItemInput
	if err := (&echo.DefaultBinder{}).BindBody(c, &body); err != nil {
		return err
	}
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO items (name) VALUES ('" + body.Name + "')")
	// ok: go.sql-injection
	h.db.Exec("INSERT INTO items (name) VALUES (?)", body.Name)
	binder := new(echo.DefaultBinder)
	var filter ItemFilter
	if err := binder.BindQueryParams(c, &filter); err != nil {
		return err
	}
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + filter.Name + "'")
	var route ItemFilter
	binder.BindPathParams(c, &route)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE slug = '" + route.Slug + "'")
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE slug = ?", route.Slug)
	hb := &echo.DefaultBinder{}
	var headers ItemFilter
	hb.BindHeaders(c, &headers)
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO log (agent) VALUES ('" + headers.Agent + "')")
	var all ItemFilter
	binder.Bind(&all, c)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + all.Name + "'")
	var fixed ItemFilter
	fixed.Name = "default"
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + fixed.Name + "'")
	return nil
}

// OpenGrep 1.30.0 gives the field h.db the type of a local variable with the same name, so the
// typed *sql.DB receiver no longer matches.
func (h *Handler) ShadowedField(c echo.Context) error {
	db := &echo.DefaultBinder{}
	var filter ItemFilter
	db.BindQueryParams(c, &filter)
	// todoruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + filter.Name + "'")
	return nil
}

// Bind targets made with new(T) or &T{} and passed without `&`.
func (h *Handler) EchoNewTargets(c echo.Context) error {
	u := new(ItemInput)
	if err := c.Bind(u); err != nil {
		return err
	}
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO items (name) VALUES ('" + u.Name + "')")
	// ok: go.sql-injection
	h.db.Exec("INSERT INTO items (name) VALUES (?)", u.Name)
	filter := &ItemFilter{}
	(&echo.DefaultBinder{}).BindQueryParams(c, filter)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + filter.Name + "'")
	binder := new(echo.DefaultBinder)
	route := new(ItemFilter)
	binder.BindPathParams(c, route)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE slug = '" + route.Slug + "'")
	all := new(ItemFilter)
	binder.Bind(all, c)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + all.Name + "'")
	headers := new(ItemFilter)
	echo.BindHeaders(c, headers)
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO log (agent) VALUES ('" + headers.Agent + "')")
	preset := new(ItemFilter)
	preset.Name = "featured"
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + preset.Name + "'")
	// The binder of the Echo instance (an echo.Binder interface) is not followed.
	var viaEcho ItemFilter
	c.Echo().Binder.Bind(&viaEcho, c)
	// todoruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + viaEcho.Name + "'")
	return nil
}

func (h *Handler) GinNewTargets(c *gin.Context) {
	in := new(ItemInput)
	if err := c.ShouldBindJSON(in); err != nil {
		return
	}
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET name = '" + in.Name + "'")
	query := &ItemInput{}
	c.ShouldBindQuery(query)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + query.Name + "'")
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = ?", query.Name)
}

// A bind or decode call inside a condition (`if c.ShouldBindJSON(&in) == nil`) fills the struct
// with request data like the `err :=` form. A bound value used only in a comparison does not
// taint what the branch chooses.
type SortInput struct {
	Name string   `json:"name" query:"name"`
	Sort string   `json:"sort" query:"sort"`
	Tags []string `json:"tags" query:"tags"`
}

func (h *Handler) GinBindInCondition(c *gin.Context) {
	var in SortInput
	if c.ShouldBindJSON(&in) == nil {
		// ruleid: go.sql-injection
		h.db.Query("SELECT * FROM items WHERE name = '" + in.Name + "'")
	}
	var query SortInput
	if c.ShouldBindQuery(&query) != nil {
		return
	}
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items ORDER BY " + query.Sort)
	target := new(SortInput)
	if c.ShouldBind(target) == nil && target.Sort != "" {
		// ruleid: go.sql-injection
		h.db.Query("SELECT * FROM items ORDER BY " + target.Sort)
	}
	var strict SortInput
	if errors.Is(c.ShouldBindJSON(&strict), io.EOF) {
		return
	}
	// ruleid: go.sql-injection
	h.db.Exec("DELETE FROM items WHERE name = '" + strict.Name + "'")
	var empty SortInput
	if c.ShouldBindJSON(&empty) == io.EOF {
		return
	}
	// ruleid: go.sql-injection
	h.db.Exec("DELETE FROM items WHERE name = '" + empty.Name + "'")
	// The bound values only compared: the branches choose constants.
	column := "name"
	if query.Sort == "price" {
		column = "price"
	}
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items ORDER BY " + column)
	descending := in.Sort == "desc" && in.Name != ""
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items ORDER BY id %s", map[bool]string{true: "DESC", false: "ASC"}[descending]))
	tagged := in.Tags != nil
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE tagged = %t", tagged))
	switch query.Sort {
	case "price":
		// ok: go.sql-injection
		h.db.Query("SELECT * FROM items ORDER BY price")
	}
	// Other comparisons with nil, and calls that fill a variable, stay booleans.
	multi := c.QueryArray("color") != nil
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE colored = %t", multi))
	var stock int
	known := h.db.QueryRow("SELECT stock FROM items WHERE name = ?", c.Query("item")).Scan(&stock) == nil
	// ok: go.sql-injection
	h.db.Exec(fmt.Sprintf("UPDATE lookups SET found = %t", known))
	// The success flag of a bind call is a boolean: only its value is clean, and the struct the
	// call fills stays request data.
	var draft SortInput
	parsed := c.ShouldBindJSON(&draft) == nil
	// ok: go.sql-injection
	h.db.Exec(fmt.Sprintf("UPDATE drafts SET valid = %t", parsed))
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM drafts WHERE name = '" + draft.Name + "'")
}

func (h *Handler) EchoBindInCondition(c echo.Context) error {
	var in SortInput
	if c.Bind(&in) != nil {
		return nil
	}
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + in.Name + "'")
	var filter SortInput
	if echo.BindQueryParams(c, &filter) == nil {
		// ruleid: go.sql-injection
		h.db.Query("SELECT * FROM items ORDER BY " + filter.Sort)
	}
	order := "id"
	if filter.Sort == "name" {
		order = "name"
	}
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items ORDER BY " + order)
	return nil
}

func (h *Handler) DecodeInCondition(w http.ResponseWriter, r *http.Request) {
	var in SortInput
	if json.NewDecoder(r.Body).Decode(&in) != nil {
		return
	}
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + in.Name + "'")
	tagged := in.Name == "featured"
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE featured = %t", tagged))
}

// A sink called inside a comparison is still a sink: only the comparison's value is a boolean.
// The same for a sink nested in a call whose result is compared, and for one inside a callback
// given to a compared call.
func (s *Store) SinkInComparison(c *gin.Context) {
	// ruleid: go.sql-injection
	if s.gdb.Exec("DELETE FROM items WHERE name = '" + c.Query("name") + "'").Error != nil {
		c.Status(http.StatusInternalServerError)
		return
	}
	// ruleid: go.sql-injection
	changed := s.gdb.Exec("UPDATE items SET seen = 1 WHERE tag = '" + c.Param("tag") + "'").RowsAffected > 0
	// ok: go.sql-injection
	s.gdb.Exec(fmt.Sprintf("UPDATE stats SET changed = %t", changed))
	// ruleid: go.sql-injection
	if errors.Unwrap(s.gdb.Raw("SELECT * FROM items WHERE name = '" + c.Query("raw") + "'").Error) == nil {
		c.Status(http.StatusOK)
	}
}

func withRetry(op func() error) error { return op() }

func (h *Handler) RetryInCondition(w http.ResponseWriter, r *http.Request) {
	if withRetry(func() error {
		// ruleid: go.sql-injection
		_, err := h.db.Exec("DELETE FROM sessions WHERE token = '" + r.FormValue("token") + "'")
		return err
	}) != nil {
		http.Error(w, "not deleted", http.StatusInternalServerError)
	}
}

// A binder held in a struct field, typed as *echo.DefaultBinder.
type EchoAPI struct {
	db     *sql.DB
	binder *echo.DefaultBinder
	saved  *SavedFilters
}

// SavedFilters fills a filter from server-side presets, not from the request.
type SavedFilters struct{}

func (s *SavedFilters) BindQueryParams(c echo.Context, f *ItemFilter) error {
	f.Name = "featured"
	return nil
}

func (a *EchoAPI) Search(c echo.Context) error {
	var filter ItemFilter
	if err := a.binder.BindQueryParams(c, &filter); err != nil {
		return err
	}
	// ruleid: go.sql-injection
	a.db.Query("SELECT * FROM items WHERE name = '" + filter.Name + "'")
	// ok: go.sql-injection
	a.db.Query("SELECT * FROM items WHERE name = ?", filter.Name)
	var preset ItemFilter
	a.saved.BindQueryParams(c, &preset)
	// ok: go.sql-injection
	a.db.Query("SELECT * FROM items WHERE name = '" + preset.Name + "'")
	return nil
}

// GORM handles derived from a *gorm.DB (WithContext, Session, Debug, a transaction).
func (s *Store) Scoped(c *gin.Context) {
	var items []Item
	db := s.gdb.WithContext(c.Request.Context())
	// ruleid: go.sql-injection
	db.Where("name = '" + c.Query("name") + "'").Find(&items)
	// ok: go.sql-injection
	db.Where("name = ?", c.Query("name")).Find(&items)
	sess := s.gdb.Session(&gorm.Session{PrepareStmt: true})
	// ruleid: go.sql-injection
	sess.Order(c.Query("sort")).Find(&items)
	dbg := s.gdb.Debug()
	// ruleid: go.sql-injection
	dbg.Raw("SELECT * FROM items WHERE name = '" + c.Query("name") + "'").Scan(&items)
	tx := s.gdb.Begin()
	// ruleid: go.sql-injection
	tx.Exec("DELETE FROM items WHERE name = '" + c.Query("name") + "'")
	// ok: go.sql-injection
	tx.Exec("DELETE FROM items WHERE name = ?", c.Query("name"))
	tx.Commit()
	c.JSON(http.StatusOK, items)
}

// Numeric and boolean fields of a bound struct cannot carry SQL text: the decoder or binder has
// already parsed them into numbers. Its string fields stay tainted.
type OrderInput struct {
	Customer string  `json:"customer" form:"customer" query:"customer"`
	ID       int     `json:"id" form:"id" query:"id"`
	Page     int64   `json:"page" form:"page" query:"page"`
	Limit    uint32  `json:"limit" form:"limit" query:"limit"`
	MinTotal float64 `json:"min_total" form:"min_total" query:"min_total"`
	Paid     bool    `json:"paid" form:"paid" query:"paid"`
	Status   Status  `json:"status" form:"status" query:"status"`
}

// Status is a named numeric type.
type Status int

func (h *Handler) NumericOrders(w http.ResponseWriter, r *http.Request) {
	var in OrderInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		return
	}
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE id = %d", in.ID))
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE total >= %f AND paid = %t", in.MinTotal, in.Paid))
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM orders LIMIT " + strconv.FormatUint(uint64(in.Limit), 10))
	// ruleid: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE id = %d AND customer = '%s'", in.ID, in.Customer))
	body, _ := io.ReadAll(r.Body)
	var other OrderInput
	json.Unmarshal(body, &other)
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders OFFSET %d", other.Page*20))
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM orders WHERE customer = '" + other.Customer + "'")
	// A struct declared in another package: its field types are not known here, so the whole
	// struct stays tainted.
	var ext models.Order
	json.NewDecoder(r.Body).Decode(&ext)
	// todook: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE quantity = %d", ext.Quantity))
	// OpenGrep 1.30.0 gives a field of such a struct the type of a same-named field of a struct
	// declared here (OrderInput.ID is an int), so a string field called ID counts as a number.
	// todoruleid: go.sql-injection
	h.db.Query("SELECT * FROM orders WHERE ref = '" + ext.ID + "'")
	fmt.Fprintln(w, "ok")
}

func (h *Handler) GinNumericOrders(c *gin.Context) {
	var in OrderInput
	if err := c.ShouldBindQuery(&in); err != nil {
		return
	}
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders LIMIT %d OFFSET %d", in.Limit, in.Page))
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM orders WHERE customer = '" + in.Customer + "'")
	var form OrderInput
	c.ShouldBind(&form)
	// ok: go.sql-injection
	h.db.Exec("DELETE FROM orders WHERE id = " + strconv.Itoa(form.ID))
}

func (h *Handler) EchoNumericOrders(c echo.Context) error {
	var in OrderInput
	if err := c.Bind(&in); err != nil {
		return err
	}
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE id = %d", in.ID))
	// ruleid: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE customer = '%s'", in.Customer))
	// A number turned back into a character (string(rune(n)), %c) can be a quote; the numeric
	// field already counts as clean, so this is missed.
	// todoruleid: go.sql-injection
	h.db.Query("SELECT * FROM orders WHERE grade = '" + string(rune(in.ID)) + "'")
	var q OrderInput
	echo.BindQueryParams(c, &q)
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders LIMIT %d", q.Limit))
	// A named numeric type is not in the list of clean types, so it stays tainted.
	// todook: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE status = %d", q.Status))
	return nil
}

// Test support: a handler inside a function that takes a *testing.T, *testing.B, *testing.F,
// *testing.M or testing.TB serves only the requests of its own test (an httptest server, a
// subtest, TestMain), in a _test.go file or in a helper package.
var fixtureDB *sql.DB

func NewFixtureServer(t *testing.T, db *sql.DB) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ok: go.sql-injection
		db.Query("SELECT body FROM fixtures WHERE path = '" + r.URL.Path + "'")
	}))
}

func recordingServer(tb testing.TB, db *sql.DB) (*httptest.Server, error) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		// ok: go.sql-injection
		db.Exec("INSERT INTO requests (method, body) VALUES ('" + r.Method + "', '" + string(body) + "')")
	}))
	return srv, nil
}

func TestOrders(t *testing.T) {
	t.Run("served", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// ok: go.sql-injection
			fixtureDB.QueryRow(fmt.Sprintf("SELECT * FROM orders WHERE id = %s", r.FormValue("id")))
		}))
		defer srv.Close()
	})
}

func BenchmarkGinOrders(b *testing.B) {
	router := gin.New()
	router.GET("/orders/:id", func(c *gin.Context) {
		// ok: go.sql-injection
		fixtureDB.Query("SELECT * FROM orders WHERE id = " + c.Param("id"))
	})
}

func FuzzEchoOrders(f *testing.F) {
	e := echo.New()
	e.GET("/orders/:id", func(c echo.Context) error {
		// ok: go.sql-injection
		_, err := fixtureDB.Exec("DELETE FROM orders WHERE id = " + c.Param("id"))
		return err
	})
}

var fixtureCase = func(t *testing.T) {
	http.HandleFunc("/cases/", func(w http.ResponseWriter, r *http.Request) {
		// ok: go.sql-injection
		fixtureDB.Query("SELECT * FROM cases WHERE name = '" + r.FormValue("case") + "'")
	})
}

func TestMain(m *testing.M) {
	http.HandleFunc("/fixtures/", func(w http.ResponseWriter, r *http.Request) {
		// ok: go.sql-injection
		fixtureDB.Query("SELECT * FROM fixtures WHERE name = '" + r.URL.Query().Get("name") + "'")
	})
	os.Exit(m.Run())
}

type fixtureSuite struct{ db *sql.DB }

func (s *fixtureSuite) handler(t *testing.T) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// ok: go.sql-injection
		rows, _ := s.db.Query("SELECT * FROM orders WHERE customer = '" + r.URL.Query().Get("customer") + "'")
		defer rows.Close()
	}
}

// The same handlers outside test support are reported: a parameter of another type named T, or
// a handler whose name starts with Test, is not a test.
type Theme struct{ T string }

func Preview(t *Theme, w http.ResponseWriter, r *http.Request) {
	// ruleid: go.sql-injection
	fixtureDB.Query("SELECT * FROM themes WHERE owner = '" + t.T + "' AND name = '" + r.URL.Query().Get("name") + "'")
}

func TestPage(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.sql-injection
	fixtureDB.Query("SELECT body FROM pages WHERE path = '" + r.URL.Path + "'")
}

func ServeFixtures(db *sql.DB) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ruleid: go.sql-injection
		db.Query("SELECT body FROM fixtures WHERE path = '" + r.URL.Path + "'")
	}))
}

// A handler declared at the top level of a test file, outside any function that takes a testing
// parameter, is still reported.
func fixtureHandler(w http.ResponseWriter, r *http.Request) {
	// todook: go.sql-injection
	fixtureDB.Query("SELECT body FROM fixtures WHERE path = '" + r.URL.Path + "'")
}

func TestFixtureHandler(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(fixtureHandler))
	defer srv.Close()
}

// Fiber v2: direct request accessors, scalar helpers, and *Parser binders on *fiber.Ctx.
func (h *Handler) FiberV2Items(c *fiber.Ctx) error {
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + c.Query("name") + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + c.Queries()["name"] + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE id = '" + c.Params("id") + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE id = '" + c.AllParams()["id"] + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE sku = '" + c.Get("X-Sku") + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE sku = '" + c.GetReqHeaders()["X-Sku"][0] + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE session = '" + c.Cookies("session") + "'")
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO log (body) VALUES ('" + string(c.Body()) + "')")
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO log (raw) VALUES ('" + string(c.BodyRaw()) + "')")
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET note = '" + c.FormValue("note") + "'")
	mf, _ := c.MultipartForm()
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET note = '" + mf.Value["note"][0] + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM pages WHERE url = '" + c.OriginalURL() + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM pages WHERE path = '" + c.Path() + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM sites WHERE base = '" + c.BaseURL() + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM audit WHERE ip = '" + c.IP() + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM audit WHERE ip = '" + c.IPs()[0] + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM tenants WHERE host = '" + c.Hostname() + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM tenants WHERE sub = '" + c.Subdomains()[0] + "'")
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO log (body) VALUES ('" + string(c.Request().Body()) + "')")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE sku = '" + string(c.Request().Header.Peek("X-Sku")) + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM pages WHERE path = '" + string(c.Request().URI().Path()) + "'")
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET note = '" + string(c.Request().PostArgs().Peek("note")) + "'")
	// Parameterized queries and scalar accessors are safe.
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE id = ? AND name = ?", c.Params("id"), c.Query("name"))
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items LIMIT %d", c.QueryInt("limit")))
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE price >= %f", c.QueryFloat("min")))
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE active = %t", c.QueryBool("active")))
	paramID, _ := c.ParamsInt("id")
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE id = %d", paramID))
	// Body decoded with encoding/json.
	var decoded OrderInput
	json.Unmarshal(c.Body(), &decoded)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM orders WHERE customer = '" + decoded.Customer + "'")
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE id = %d", decoded.ID))
	return c.SendString("ok")
}

func (h *Handler) FiberV2Binders(c *fiber.Ctx) error {
	var body OrderInput
	if err := c.BodyParser(&body); err != nil {
		return err
	}
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO orders (customer) VALUES ('" + body.Customer + "')")
	// ok: go.sql-injection
	h.db.Exec("INSERT INTO orders (customer) VALUES (?)", body.Customer)
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE id = %d", body.ID))
	var query ItemInput
	if c.QueryParser(&query) == nil {
		// ruleid: go.sql-injection
		h.db.Query("SELECT * FROM items WHERE name = '" + query.Name + "'")
	}
	var params ItemInput
	c.ParamsParser(&params)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + params.Name + "'")
	var hdr ItemInput
	c.ReqHeaderParser(&hdr)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + hdr.Name + "'")
	var ck ItemInput
	c.CookieParser(&ck)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + ck.Name + "'")
	// Pointer targets created with new(T) or &T{} and passed without `&`.
	ptrBody := new(ItemInput)
	c.BodyParser(ptrBody)
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET name = '" + ptrBody.Name + "'")
	ptrQuery := &ItemInput{}
	c.QueryParser(ptrQuery)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + ptrQuery.Name + "'")
	ptrParams := new(ItemInput)
	c.ParamsParser(ptrParams)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + ptrParams.Name + "'")
	ptrHdr := &ItemInput{}
	c.ReqHeaderParser(ptrHdr)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + ptrHdr.Name + "'")
	ptrCookie := new(ItemInput)
	c.CookieParser(ptrCookie)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + ptrCookie.Name + "'")
	// The boolean result of a bind comparison is clean, while the struct stays tainted.
	var draft ItemInput
	parsed := c.BodyParser(&draft) == nil
	// ok: go.sql-injection
	h.db.Exec(fmt.Sprintf("UPDATE drafts SET valid = %t", parsed))
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM drafts WHERE name = '" + draft.Name + "'")
	return nil
}

// Fiber v3: fiber.Ctx interface (non-pointer) direct accessors and unified c.Bind() API.
func (h *Handler) FiberV3Items(c fiberv3.Ctx) error {
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + c.Query("name") + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE id = '" + c.Params("id") + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE sku = '" + c.Get("X-Sku") + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE sku = '" + c.GetHeaders()["X-Sku"][0] + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE session = '" + c.Cookies("session") + "'")
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO log (body) VALUES ('" + string(c.Body()) + "')")
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET note = '" + c.FormValue("note") + "'")
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO log (body) VALUES ('" + string(c.Request().Body()) + "')")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE sku = '" + string(c.Request().Header.Peek("X-Sku")) + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM pages WHERE path = '" + string(c.Request().URI().Path()) + "'")
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET note = '" + string(c.Request().PostArgs().Peek("note")) + "'")
	// Fiber v3 generic package-level accessors: string carries input, numeric/bool stay clean.
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + fiberv3.Query[string](c, "name") + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE id = '" + fiberv3.Params[string](c, "id") + "'")
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE sku = '" + fiberv3.GetReqHeader[string](c, "X-Sku") + "'")
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE id = ?", c.Params("id"))
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items LIMIT %d", fiberv3.Query[int](c, "limit")))
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE id = %d", fiberv3.Params[int](c, "id")))
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE ver = %d", fiberv3.GetReqHeader[int](c, "X-Ver")))
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM items WHERE active = %t", fiberv3.Query[bool](c, "active")))
	var b1 OrderInput
	if err := c.Bind().Body(&b1); err != nil {
		return err
	}
	// ruleid: go.sql-injection
	h.db.Exec("INSERT INTO orders (customer) VALUES ('" + b1.Customer + "')")
	// ok: go.sql-injection
	h.db.Query(fmt.Sprintf("SELECT * FROM orders WHERE id = %d", b1.ID))
	var b2 ItemInput
	if c.Bind().Query(&b2) == nil {
		// ruleid: go.sql-injection
		h.db.Query("SELECT * FROM items WHERE name = '" + b2.Name + "'")
	}
	var b3 ItemInput
	c.Bind().URI(&b3)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + b3.Name + "'")
	var b4 ItemInput
	c.Bind().Header(&b4)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + b4.Name + "'")
	var b5 ItemInput
	c.Bind().Cookie(&b5)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + b5.Name + "'")
	var b6 ItemInput
	c.Bind().Form(&b6)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + b6.Name + "'")
	var b7 ItemInput
	c.Bind().JSON(&b7)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + b7.Name + "'")
	var b8 ItemInput
	c.Bind().XML(&b8)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + b8.Name + "'")
	var b9 ItemInput
	c.Bind().CBOR(&b9)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + b9.Name + "'")
	var b10 ItemInput
	c.Bind().All(&b10)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + b10.Name + "'")
	// Chained Bind options (WithAutoHandling, SkipValidation).
	var auto ItemInput
	if err := c.Bind().WithAutoHandling().Body(&auto); err != nil {
		return err
	}
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + auto.Name + "'")
	var skip ItemInput
	c.Bind().SkipValidation(true).Query(&skip)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + skip.Name + "'")
	// Pointer targets passed without `&`.
	ptrV3 := new(ItemInput)
	c.Bind().Body(ptrV3)
	// ruleid: go.sql-injection
	h.db.Exec("UPDATE items SET name = '" + ptrV3.Name + "'")
	ptrAuto := &ItemInput{}
	c.Bind().WithAutoHandling().All(ptrAuto)
	// ruleid: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + ptrAuto.Name + "'")
	// RespHeader reads response headers, not request input.
	var resp1 ItemInput
	c.Bind().RespHeader(&resp1)
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + resp1.Name + "'")
	var resp2 ItemInput
	c.Bind().WithAutoHandling().RespHeader(&resp2)
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + resp2.Name + "'")
	ptrResp1 := new(ItemInput)
	c.Bind().RespHeader(ptrResp1)
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + ptrResp1.Name + "'")
	ptrResp2 := &ItemInput{}
	c.Bind().WithAutoHandling().RespHeader(ptrResp2)
	// ok: go.sql-injection
	h.db.Query("SELECT * FROM items WHERE name = '" + ptrResp2.Name + "'")
	return c.SendString("ok")
}

func TestFiberOrders(t *testing.T) {
	app := fiber.New()
	app.Get("/orders/:id", func(c *fiber.Ctx) error {
		// ok: go.sql-injection
		_, err := fixtureDB.Query("SELECT * FROM orders WHERE id = " + c.Params("id"))
		return err
	})
}

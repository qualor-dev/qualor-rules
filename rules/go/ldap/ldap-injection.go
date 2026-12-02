package ldapfixture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/go-ldap/ldap/v3"
	"github.com/gofiber/fiber/v2"
	fiberv3 "github.com/gofiber/fiber/v3"
	"github.com/gorilla/mux"
	"github.com/labstack/echo/v4"
)

type DirectoryHandler struct {
	conn *ldap.Conn
}

type UserLookup struct {
	UID string `json:"uid"`
	OU  string `json:"ou"`
	ID  int    `json:"id"`
}

// Look-alike struct with BaseDN and Filter fields, not go-ldap.
type CustomSearchRequest struct {
	BaseDN string
	Filter string
}

// net/http: NewSearchRequest, SearchRequest struct literal, field assignment, DN requests,
// and strict distinction between ldap.EscapeFilter (Filter) and ldap.EscapeDN (BaseDN).
func (h *DirectoryHandler) NetHTTPHandlers(w http.ResponseWriter, r *http.Request) {
	uid := r.URL.Query().Get("uid")
	ou := r.FormValue("ou")

	// Unescaped Filter and BaseDN in ldap.NewSearchRequest.
	// ruleid: go.ldap-injection
	req1 := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uid=%s)", uid), []string{"dn"}, nil)
	// ruleid: go.ldap-injection
	req2 := ldap.NewSearchRequest("ou="+ou+",dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", []string{"dn"}, nil)
	_, _ = h.conn.Search(req1)
	_, _ = h.conn.Search(req2)

	// CRITICAL escaper distinction:
	// Matching escapers are safe (including in the same NewSearchRequest call).
	// ok: go.ldap-injection
	safeReq1 := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uid=%s)", ldap.EscapeFilter(uid)), []string{"dn"}, nil)
	// ok: go.ldap-injection
	safeReq2 := ldap.NewSearchRequest("ou="+ldap.EscapeDN(ou)+",dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", []string{"dn"}, nil)
	// ok: go.ldap-injection
	safeReq3 := ldap.NewSearchRequest("ou="+ldap.EscapeDN(ou)+",dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uid=%s)", ldap.EscapeFilter(uid)), []string{"dn"}, nil)
	_, _, _ = safeReq1, safeReq2, safeReq3

	// Mismatched escapers MUST be reported!
	// EscapeDN does NOT sanitize Filter (RFC 4515 vs RFC 4514):
	// ruleid: go.ldap-injection
	badEsc1 := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uid=%s)", ldap.EscapeDN(uid)), []string{"dn"}, nil)
	// EscapeFilter does NOT sanitize BaseDN:
	// ruleid: go.ldap-injection
	badEsc2 := ldap.NewSearchRequest("ou="+ldap.EscapeFilter(ou)+",dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", []string{"dn"}, nil)
	// Mixing EscapeFilter(a) and EscapeDN(b) in a Filter MUST still be reported:
	// ruleid: go.ldap-injection
	badEsc3 := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(&(uid=%s)(ou=%s))", ldap.EscapeFilter(uid), ldap.EscapeDN(ou)), []string{"dn"}, nil)
	// Mixing EscapeDN(a) and EscapeFilter(b) in BaseDN MUST still be reported:
	// ruleid: go.ldap-injection
	badEsc4 := ldap.NewSearchRequest(fmt.Sprintf("uid=%s,ou=%s,dc=example,dc=com", ldap.EscapeDN(uid), ldap.EscapeFilter(ou)), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", []string{"dn"}, nil)
	_, _, _, _ = badEsc1, badEsc2, badEsc3, badEsc4

	// Exact ESC_FILTER and ESC_DN: direct escaped calls stay clean, wrong escapers fire,
	// and nested sinks inside escaper arguments still fire.
	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, ldap.EscapeFilter(uid), []string{"dn"}, nil)
	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest(ldap.EscapeDN(ou), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", []string{"dn"}, nil)
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, ldap.EscapeDN(uid), []string{"dn"}, nil)
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest(ldap.EscapeFilter(ou), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", []string{"dn"}, nil)
	// ruleid: go.ldap-injection
	_ = ldap.EscapeFilter(func() string { _ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+uid+")", nil, nil); return uid }())
	// ruleid: go.ldap-injection
	_ = ldap.EscapeDN(func() string { _ = ldap.NewAddRequest("uid="+uid+",dc=example,dc=com", nil); return uid }())

	// Struct literal ldap.SearchRequest (value and pointer) and field assignments.
	// ruleid: go.ldap-injection
	lit1 := &ldap.SearchRequest{BaseDN: "dc=example,dc=com", Filter: "(uid=" + r.PostFormValue("uid") + ")"}
	// ruleid: go.ldap-injection
	lit2 := ldap.SearchRequest{BaseDN: "ou=" + r.PathValue("ou") + ",dc=example,dc=com", Filter: "(objectClass=*)"}
	// ok: go.ldap-injection
	litSafe := &ldap.SearchRequest{BaseDN: "ou=" + ldap.EscapeDN(ou) + ",dc=example,dc=com", Filter: "(uid=" + ldap.EscapeFilter(uid) + ")"}
	_, _, _ = lit1, lit2, litSafe

	// Field assignments on local SearchRequest from NewSearchRequest or &ldap.SearchRequest{}.
	mut1 := ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", nil, nil)
	// ruleid: go.ldap-injection
	mut1.Filter = "(cn=" + r.Header.Get("X-User") + ")"
	// ruleid: go.ldap-injection
	mut1.BaseDN = "ou=" + r.Header.Get("X-Org") + ",dc=example,dc=com"

	mut2 := &ldap.SearchRequest{BaseDN: "dc=example,dc=com"}
	// ruleid: go.ldap-injection
	mut2.Filter = "(uid=" + uid + ")"
	// ruleid: go.ldap-injection
	mut2.BaseDN = "ou=" + ou + ",dc=example,dc=com"

	var typedReq ldap.SearchRequest
	// ruleid: go.ldap-injection
	typedReq.Filter = "(uid=" + uid + ")"
	// ruleid: go.ldap-injection
	typedReq.BaseDN = "ou=" + ou + ",dc=example,dc=com"

	var typedPtr *ldap.SearchRequest = &ldap.SearchRequest{}
	// ruleid: go.ldap-injection
	typedPtr.Filter = "(uid=" + uid + ")"
	// ruleid: go.ldap-injection
	typedPtr.BaseDN = "ou=" + ou + ",dc=example,dc=com"
	// ok: go.ldap-injection
	typedPtr.Filter = "(uid=" + ldap.EscapeFilter(uid) + ")"
	// ok: go.ldap-injection
	typedPtr.BaseDN = "ou=" + ldap.EscapeDN(ou) + ",dc=example,dc=com"

	// Other go-ldap DN request constructors and struct literals (Add, Del, Modify, ModifyDN, Compare).
	dn := "uid=" + uid + ",ou=users,dc=example,dc=com"
	safeDN := "uid=" + ldap.EscapeDN(uid) + ",ou=users,dc=example,dc=com"
	wrongDN := "uid=" + ldap.EscapeFilter(uid) + ",ou=users,dc=example,dc=com"

	// ruleid: go.ldap-injection
	_ = ldap.NewAddRequest(dn, nil)
	// ruleid: go.ldap-injection
	_ = ldap.NewAddRequest(wrongDN, nil)
	// ok: go.ldap-injection
	_ = ldap.NewAddRequest(safeDN, nil)
	// ruleid: go.ldap-injection
	_ = &ldap.AddRequest{DN: dn}

	// ruleid: go.ldap-injection
	_ = ldap.NewDelRequest(dn, nil)
	// ok: go.ldap-injection
	_ = ldap.NewDelRequest(safeDN, nil)
	// ruleid: go.ldap-injection
	_ = &ldap.DelRequest{DN: dn}

	// ruleid: go.ldap-injection
	_ = ldap.NewModifyRequest(dn, nil)
	// ok: go.ldap-injection
	_ = ldap.NewModifyRequest(safeDN, nil)
	// ruleid: go.ldap-injection
	_ = &ldap.ModifyRequest{DN: dn}

	// ruleid: go.ldap-injection
	_ = ldap.NewModifyDNRequest(dn, "uid=fixed", true, "")
	// ruleid: go.ldap-injection
	_ = ldap.NewModifyDNRequest("uid=fixed,dc=example,dc=com", "uid="+uid, true, "")
	// ruleid: go.ldap-injection
	_ = ldap.NewModifyDNRequest("uid=fixed,dc=example,dc=com", "uid=fixed", true, "ou="+ou+",dc=example,dc=com")
	// ok: go.ldap-injection
	_ = ldap.NewModifyDNRequest(safeDN, "uid="+ldap.EscapeDN(uid), true, "ou="+ldap.EscapeDN(ou)+",dc=example,dc=com")
	// ruleid: go.ldap-injection
	_ = &ldap.ModifyDNRequest{DN: dn}
	// ruleid: go.ldap-injection
	_ = &ldap.ModifyDNRequest{DN: "uid=fixed,dc=example,dc=com", NewRDN: "uid=" + uid}
	// ruleid: go.ldap-injection
	_ = &ldap.ModifyDNRequest{DN: "uid=fixed,dc=example,dc=com", NewSuperior: "ou=" + ou + ",dc=example,dc=com"}

	// ruleid: go.ldap-injection
	_, _ = h.conn.Compare(dn, "member", "alice")
	// ok: go.ldap-injection
	_, _ = h.conn.Compare(safeDN, "member", uid)

	// Local connections from ldap.DialURL, ldap.Dial, and ldap.DialTLS calling Compare.
	cURL, _ := ldap.DialURL("ldaps://ldap.example.com:636")
	// ruleid: go.ldap-injection
	_, _ = cURL.Compare(dn, "member", "alice")
	// ruleid: go.ldap-injection
	_, _ = cURL.Compare(wrongDN, "member", "alice")
	// ok: go.ldap-injection
	_, _ = cURL.Compare(safeDN, "member", "alice")
	// ok: go.ldap-injection
	_, _ = cURL.Compare(ldap.EscapeDN(uid), "member", "alice")

	cDial, _ := ldap.Dial("tcp", "ldap.example.com:389")
	// ruleid: go.ldap-injection
	_, _ = cDial.Compare(dn, "member", "alice")

	cTLS, _ := ldap.DialTLS("tcp", "ldap.example.com:636", nil)
	// ruleid: go.ldap-injection
	_, _ = cTLS.Compare(dn, "member", "alice")

	// JSON decoded struct: string fields taint, numeric fields are clean.
	var body UserLookup
	_ = json.NewDecoder(r.Body).Decode(&body)
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uid=%s)", body.UID), nil, nil)
	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uidNumber=%d)", body.ID), nil, nil)

	// strings.Builder and bytes.Buffer assembly.
	var sb strings.Builder
	sb.WriteString("(uid=")
	sb.WriteString(uid)
	sb.WriteString(")")
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, sb.String(), nil, nil)

	var buf bytes.Buffer
	buf.WriteString("ou=")
	buf.WriteString(ou)
	buf.WriteString(",dc=example,dc=com")
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest(buf.String(), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", nil, nil)

	sbPtr := &strings.Builder{}
	sbPtr.WriteString("(cn=" + uid + ")")
	// ruleid: go.ldap-injection
	_ = &ldap.SearchRequest{BaseDN: "dc=example,dc=com", Filter: sbPtr.String()}

	bufPtr := &bytes.Buffer{}
	bufPtr.WriteString("ou=" + ou + ",dc=example,dc=com")
	// ruleid: go.ldap-injection
	_ = &ldap.SearchRequest{BaseDN: bufPtr.String(), Filter: "(objectClass=*)"}

	// Numeric conversions, constants, allow-lists, and look-alikes are safe.
	num, _ := strconv.Atoi(r.URL.Query().Get("id"))
	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uidNumber=%d)", num), nil, nil)

	allowedBases := map[string]string{
		"staff": "ou=staff,dc=example,dc=com",
		"eng":   "ou=eng,dc=example,dc=com",
	}
	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest(allowedBases[r.URL.Query().Get("dept")], ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", nil, nil)

	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", nil, nil)

	// Look-alike non-LDAP SearchRequest stays quiet.
	// ok: go.ldap-injection
	custom := &CustomSearchRequest{BaseDN: ou, Filter: uid}
	// ok: go.ldap-injection
	custom.Filter = uid
	// ok: go.ldap-injection
	custom.BaseDN = ou

	// AD UPN bind is not flagged as a DN sink.
	// ok: go.ldap-injection
	_ = h.conn.Bind(r.FormValue("username"), r.FormValue("password"))
	fmt.Fprintln(w, "ok")
}

// chi and gorilla/mux route variables.
func (h *DirectoryHandler) RouterHandlers(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "uid")
	vars := mux.Vars(r)

	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+slug+")", nil, nil)
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("ou="+vars["ou"]+",dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", nil, nil)
	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest("ou="+ldap.EscapeDN(vars["ou"])+",dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+ldap.EscapeFilter(slug)+")", nil, nil)
}

// Gin: Query, Param, ShouldBindJSON.
func (h *DirectoryHandler) GinHandlers(c *gin.Context) {
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+c.Param("uid")+")", nil, nil)
	// ruleid: go.ldap-injection
	_ = &ldap.SearchRequest{BaseDN: "ou=" + c.Query("ou") + ",dc=example,dc=com", Filter: "(objectClass=person)"}

	var in UserLookup
	_ = c.ShouldBindJSON(&in)
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+in.UID+")", nil, nil)
	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest("ou="+ldap.EscapeDN(in.OU)+",dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+ldap.EscapeFilter(in.UID)+")", nil, nil)
}

// Echo v4 and v5: Param, QueryParam, Bind.
func (h *DirectoryHandler) EchoHandlers(c echo.Context) error {
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+c.Param("uid")+")", nil, nil)
	// ruleid: go.ldap-injection
	_ = &ldap.SearchRequest{BaseDN: "ou=" + c.QueryParam("ou") + ",dc=example,dc=com", Filter: "(objectClass=person)"}

	var in UserLookup
	_ = c.Bind(&in)
	// ruleid: go.ldap-injection
	_ = ldap.NewDelRequest("uid="+in.UID+",dc=example,dc=com", nil)
	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+ldap.EscapeFilter(in.UID)+")", nil, nil)
	return nil
}

// Fiber v2: Params, Query, BodyParser.
func (h *DirectoryHandler) FiberV2Handlers(c *fiber.Ctx) error {
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+c.Params("uid")+")", nil, nil)
	// ruleid: go.ldap-injection
	_ = &ldap.SearchRequest{BaseDN: "ou=" + c.Query("ou") + ",dc=example,dc=com", Filter: "(objectClass=person)"}

	var in UserLookup
	_ = c.BodyParser(&in)
	// ruleid: go.ldap-injection
	_ = ldap.NewModifyRequest("uid="+in.UID+",dc=example,dc=com", nil)
	// ok: go.ldap-injection
	_ = ldap.NewModifyRequest("uid="+ldap.EscapeDN(in.UID)+",dc=example,dc=com", nil)
	return c.SendString("ok")
}

// Fiber v3: Bind().JSON, fiber.Query[string] vs fiber.Query[int].
func (h *DirectoryHandler) FiberV3Handlers(c fiberv3.Ctx) error {
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+fiberv3.Query[string](c, "uid")+")", nil, nil)
	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(uidNumber=%d)", fiberv3.Query[int](c, "id")), nil, nil)

	var in UserLookup
	_ = c.Bind().JSON(&in)
	// ruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("ou="+in.OU+",dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", nil, nil)
	// ok: go.ldap-injection
	_ = ldap.NewSearchRequest("ou="+ldap.EscapeDN(in.OU)+",dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+ldap.EscapeFilter(in.UID)+")", nil, nil)
	return c.SendString("ok")
}

// Test support: handlers inside a *testing.T function are skipped.
func TestLDAPHandler(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ok: go.ldap-injection
		_ = ldap.NewSearchRequest("ou="+r.URL.Query().Get("ou")+",dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(uid="+r.URL.Query().Get("uid")+")", nil, nil)
	}))
	defer srv.Close()
}

// Known limits:
// - Combining an EscapeFilter-escaped value and a raw unescaped request value in the same filter
//   string (or an EscapeDN-escaped value and a raw unescaped value in the same DN string) merges
//   taint labels on the resulting string, so the unescaped part is missed.
func (h *DirectoryHandler) KnownLimits(r *http.Request) {
	a := r.URL.Query().Get("a")
	b := r.URL.Query().Get("b")
	// todoruleid: go.ldap-injection
	_ = ldap.NewSearchRequest("dc=example,dc=com", ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, fmt.Sprintf("(&(uid=%s)(cn=%s))", ldap.EscapeFilter(a), b), nil, nil)
	// todoruleid: go.ldap-injection
	_ = ldap.NewSearchRequest(fmt.Sprintf("uid=%s,ou=%s,dc=example,dc=com", ldap.EscapeDN(a), b), ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=person)", nil, nil)
}

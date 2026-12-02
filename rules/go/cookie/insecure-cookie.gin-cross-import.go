package fakeecho

// go.insecure-cookie when github.com/gin-gonic/gin is imported alongside a non-Echo package named
// echo: real Gin calls must still fire while fake echo.Context / *echo.Context stay quiet.
// OpenGrep runs this file as an additional test of insecure-cookie.yml.

import (
	"net/http"

	"github.com/gin-gonic/gin"

	"example.com/fake/echo"
)

func RealGinAndFakeEcho(g *gin.Context, c echo.Context, c5 *echo.Context) {
	// ruleid: go.insecure-cookie
	g.SetCookie("session", "tok", 3600, "/", "", false, true)
	// ok: go.insecure-cookie
	g.SetCookie("session", "tok", 3600, "/", "", true, true)
	// ok: go.insecure-cookie
	c.SetCookie(&http.Cookie{Name: "fake-v4", Value: "tok"})
	// ok: go.insecure-cookie
	c5.SetCookie(&http.Cookie{Name: "fake-v5", Value: "tok"})
}

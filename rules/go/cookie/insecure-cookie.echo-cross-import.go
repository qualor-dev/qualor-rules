package fakegin

// go.insecure-cookie when github.com/labstack/echo/v4 is imported alongside a non-Gin package named
// gin: real Echo calls must still fire while fake *gin.Context calls stay quiet.
// OpenGrep runs this file as an additional test of insecure-cookie.yml.

import (
	"net/http"

	"github.com/labstack/echo/v4"

	"example.com/fake/gin"
)

func RealEchoAndFakeGin(e echo.Context, c *gin.Context) {
	// ruleid: go.insecure-cookie
	e.SetCookie(&http.Cookie{Name: "real-echo", Value: "tok"})
	// ok: go.insecure-cookie
	e.SetCookie(&http.Cookie{Name: "real-echo", Value: "tok", Secure: true, HttpOnly: true})
	// ok: go.insecure-cookie
	c.SetCookie("fake-gin", "tok", 3600, "/", "", false, false)
	// ok: go.insecure-cookie
	c.SetCookieData(&http.Cookie{Name: "fake-gin-data", Value: "tok"})
}

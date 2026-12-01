package corsdemo

import (
	"net/http"
	"strings"

	gincors "github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
	fiberv2 "github.com/gofiber/fiber/v2"
	fibercors2 "github.com/gofiber/fiber/v2/middleware/cors"
	fibercors3 "github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/labstack/echo/v4"
	echomw "github.com/labstack/echo/v4/middleware"
	echov5mw "github.com/labstack/echo/v5/middleware"
	rscors "github.com/rs/cors"

	othercors "example.com/other/cors"
	"example.com/other/policy"
)

var allowedOrigins = map[string]bool{
	"https://app.example.com": true,
}

func alwaysAllow(origin string) bool {
	return true
}

// --- rs/cors ---

func RsCorsWildcardWithCreds(h http.Handler) http.Handler {
	// ruleid: go.cors-credentials
	c := rscors.New(rscors.Options{
		AllowedOrigins:   []string{"*"},
		AllowCredentials: true,
	})
	return c.Handler(h)
}

func RsCorsWildcardInListWithCreds(h http.Handler) http.Handler {
	// ruleid: go.cors-credentials
	c := rscors.New(rscors.Options{
		AllowedOrigins:   []string{"https://app.example.com", "*"},
		AllowCredentials: true,
	})
	return c.Handler(h)
}

func RsCorsDefaultOriginsWithCreds(h http.Handler) http.Handler {
	// AllowedOrigins defaults to ["*"] in rs/cors.
	// ruleid: go.cors-credentials
	c := rscors.New(rscors.Options{
		AllowCredentials: true,
	})
	return c.Handler(h)
}

func RsCorsAlwaysTrueFuncWithCreds(h http.Handler) http.Handler {
	// ruleid: go.cors-credentials
	c := rscors.New(rscors.Options{
		AllowOriginFunc: func(origin string) bool {
			return true
		},
		AllowCredentials: true,
	})
	return c.Handler(h)
}

func RsCorsAlwaysTrueRequestFuncWithCreds(h http.Handler) http.Handler {
	// ruleid: go.cors-credentials
	c := rscors.New(rscors.Options{
		AllowOriginRequestFunc: func(r *http.Request, origin string) bool {
			return true
		},
		AllowCredentials: true,
	})
	return c.Handler(h)
}

func RsCorsVarMutatedWildcard(h http.Handler) http.Handler {
	opts := rscors.Options{AllowedOrigins: []string{"*"}}
	// ruleid: go.cors-credentials
	opts.AllowCredentials = true
	return rscors.New(opts).Handler(h)
}

func RsCorsVarDefaultOrigins(h http.Handler) http.Handler {
	// ruleid: go.cors-credentials
	opts := rscors.Options{AllowCredentials: true}
	return rscors.New(opts).Handler(h)
}

// --- gin-contrib/cors ---

func GinCorsAllowAllWithCreds(r *gin.Engine) {
	// ruleid: go.cors-credentials
	r.Use(gincors.New(gincors.Config{
		AllowAllOrigins:  true,
		AllowCredentials: true,
	}))
}

func GinCorsWildcardWithCreds(r *gin.Engine) {
	// ruleid: go.cors-credentials
	r.Use(gincors.New(gincors.Config{
		AllowOrigins:     []string{"*"},
		AllowCredentials: true,
	}))
}

func GinCorsAlwaysTrueFuncWithCreds(r *gin.Engine) {
	// ruleid: go.cors-credentials
	r.Use(gincors.New(gincors.Config{
		AllowOriginFunc: func(origin string) bool {
			return true
		},
		AllowCredentials: true,
	}))
}

func GinCorsAlwaysTrueContextFuncWithCreds(r *gin.Engine) {
	// ruleid: go.cors-credentials
	r.Use(gincors.New(gincors.Config{
		AllowOriginWithContextFunc: func(c *gin.Context, origin string) bool {
			return true
		},
		AllowCredentials: true,
	}))
}

func GinCorsDefaultConfigMutatedAllowAll(r *gin.Engine) {
	cfg := gincors.DefaultConfig()
	cfg.AllowAllOrigins = true
	// ruleid: go.cors-credentials
	cfg.AllowCredentials = true
	r.Use(gincors.New(cfg))
}

func GinCorsDefaultConfigMutatedCredsThenAllowAll(r *gin.Engine) {
	cfg := gincors.DefaultConfig()
	cfg.AllowCredentials = true
	// ruleid: go.cors-credentials
	cfg.AllowAllOrigins = true
	r.Use(gincors.New(cfg))
}

func GinCorsDefaultConfigMutatedWildcard(r *gin.Engine) {
	cfg := gincors.DefaultConfig()
	cfg.AllowCredentials = true
	// ruleid: go.cors-credentials
	cfg.AllowOrigins = []string{"*"}
	r.Use(gincors.New(cfg))
}

func GinCorsDefaultConfigMutatedFunc(r *gin.Engine) {
	cfg := gincors.DefaultConfig()
	cfg.AllowCredentials = true
	// ruleid: go.cors-credentials
	cfg.AllowOriginFunc = func(origin string) bool { return true }
	r.Use(gincors.New(cfg))
}

// --- labstack/echo v4 & v5 ---

func EchoV4UnsafeWildcard(e *echo.Echo) {
	// ruleid: go.cors-credentials
	e.Use(echomw.CORSWithConfig(echomw.CORSConfig{
		AllowOrigins:                             []string{"https://*.example.com"},
		AllowCredentials:                         true,
		UnsafeWildcardOriginWithAllowCredentials: true,
	}))
}

func EchoV4WildcardWithCreds(e *echo.Echo) {
	// ruleid: go.cors-credentials
	e.Use(echomw.CORSWithConfig(echomw.CORSConfig{
		AllowOrigins:     []string{"*"},
		AllowCredentials: true,
	}))
}

func EchoV4DefaultOriginsWithCreds(e *echo.Echo) {
	// Omitted AllowOrigins defaults to ["*"] in Echo CORSConfig.
	// ruleid: go.cors-credentials
	e.Use(echomw.CORSWithConfig(echomw.CORSConfig{
		AllowCredentials: true,
	}))
}

func EchoV4AlwaysTrueOriginFunc(e *echo.Echo) {
	// ruleid: go.cors-credentials
	e.Use(echomw.CORSWithConfig(echomw.CORSConfig{
		AllowCredentials: true,
		AllowOriginFunc: func(origin string) (bool, error) {
			return true, nil
		},
	}))
}

func EchoV4UnsafeAllowOriginFuncAlwaysTrue(e *echo.Echo) {
	// ruleid: go.cors-credentials
	e.Use(echomw.CORSWithConfig(echomw.CORSConfig{
		AllowCredentials: true,
		UnsafeAllowOriginFunc: func(c echo.Context, origin string) (string, bool, error) {
			return origin, true, nil
		},
	}))
}

func EchoV4DefaultConfigMutatedCreds(e *echo.Echo) {
	cfg := echomw.DefaultCORSConfig
	// ruleid: go.cors-credentials
	cfg.AllowCredentials = true
	e.Use(echomw.CORSWithConfig(cfg))
}

func EchoV5UnsafeWildcard() echov5mw.CORSConfig {
	// ruleid: go.cors-credentials
	return echov5mw.CORSConfig{
		AllowOrigins:                             []string{"*"},
		AllowCredentials:                         true,
		UnsafeWildcardOriginWithAllowCredentials: true,
	}
}

func EchoV5AlwaysTrueOriginFunc() echov5mw.CORSConfig {
	// ruleid: go.cors-credentials
	return echov5mw.CORSConfig{
		AllowCredentials: true,
		AllowOriginFunc: func(origin string) (bool, error) {
			return true, nil
		},
	}
}

// --- gofiber/fiber v2 & v3 ---

func FiberV2WildcardWithCreds(app *fiberv2.App) {
	// ruleid: go.cors-credentials
	app.Use(fibercors2.New(fibercors2.Config{
		AllowOrigins:     "*",
		AllowCredentials: true,
	}))
}

func FiberV2DefaultOriginsWithCreds(app *fiberv2.App) {
	// ruleid: go.cors-credentials
	app.Use(fibercors2.New(fibercors2.Config{
		AllowCredentials: true,
	}))
}

func FiberV2AlwaysTrueFuncWithCreds(app *fiberv2.App) {
	// Fiber panics on literal "*" + AllowCredentials: true, so constant-true AllowOriginsFunc is the live bypass.
	// ruleid: go.cors-credentials
	app.Use(fibercors2.New(fibercors2.Config{
		AllowOriginsFunc: func(origin string) bool {
			return true
		},
		AllowCredentials: true,
	}))
}

func FiberV2VarMutatedFunc(app *fiberv2.App) {
	cfg := fibercors2.Config{AllowCredentials: true}
	// ruleid: go.cors-credentials
	cfg.AllowOriginsFunc = func(origin string) bool { return true }
	app.Use(fibercors2.New(cfg))
}

func FiberV3WildcardWithCreds() fibercors3.Config {
	// ruleid: go.cors-credentials
	return fibercors3.Config{
		AllowOrigins:     []string{"*"},
		AllowCredentials: true,
	}
}

func FiberV3AlwaysTrueFuncWithCreds() fibercors3.Config {
	// ruleid: go.cors-credentials
	return fibercors3.Config{
		AllowOriginsFunc: func(origin string) bool {
			return true
		},
		AllowCredentials: true,
	}
}

// --- Manual HTTP headers ---

func ManualWildcardWithCreds(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	// ruleid: go.cors-credentials
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func ManualCredsThenWildcard(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.cors-credentials
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func ManualReflectOriginInline(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
	// ruleid: go.cors-credentials
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func ManualReflectOriginVar(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	w.Header().Set("Access-Control-Allow-Origin", origin)
	// ruleid: go.cors-credentials
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func ManualReflectOriginNonEmptyCheck(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		// ruleid: go.cors-credentials
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}

func ManualReflectOriginSeparateNonEmptyCheck(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if origin != "" {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		// ruleid: go.cors-credentials
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}

func ManualAddWildcardWithCreds(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Access-Control-Allow-Origin", "*")
	// ruleid: go.cors-credentials
	w.Header().Add("Access-Control-Allow-Credentials", "true")
}

func ManualGinWildcard(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", "*")
	// ruleid: go.cors-credentials
	c.Header("Access-Control-Allow-Credentials", "true")
}

func ManualGinReflectOrigin(c *gin.Context) {
	c.Header("Access-Control-Allow-Origin", c.GetHeader("Origin"))
	// ruleid: go.cors-credentials
	c.Header("Access-Control-Allow-Credentials", "true")
}

func ManualEchoWildcard(c echo.Context) {
	c.Response().Header().Set("Access-Control-Allow-Origin", "*")
	// ruleid: go.cors-credentials
	c.Response().Header().Set("Access-Control-Allow-Credentials", "true")
}

func ManualFiberWildcard(c *fiberv2.Ctx) error {
	c.Set("Access-Control-Allow-Origin", "*")
	// ruleid: go.cors-credentials
	c.Set("Access-Control-Allow-Credentials", "true")
	return nil
}

// --- Safe configurations (ok:) ---

func SafeRsCors(h http.Handler) http.Handler {
	// Explicit allow-list with credentials.
	// ok: go.cors-credentials
	_ = rscors.New(rscors.Options{
		AllowedOrigins:   []string{"https://app.example.com"},
		AllowCredentials: true,
	})
	// Wildcard without credentials.
	// ok: go.cors-credentials
	_ = rscors.New(rscors.Options{
		AllowedOrigins: []string{"*"},
	})
	// Wildcard with AllowCredentials explicitly false.
	// ok: go.cors-credentials
	_ = rscors.New(rscors.Options{
		AllowedOrigins:   []string{"*"},
		AllowCredentials: false,
	})
	// AllowAll and Default do not enable credentials.
	// ok: go.cors-credentials
	_ = rscors.AllowAll()
	// ok: go.cors-credentials
	_ = rscors.Default()
	// Dynamic check against an allow-list.
	// ok: go.cors-credentials
	_ = rscors.New(rscors.Options{
		AllowOriginFunc: func(origin string) bool {
			return origin == "https://app.example.com"
		},
		AllowCredentials: true,
	})
	// ok: go.cors-credentials
	_ = rscors.New(rscors.Options{
		AllowOriginRequestFunc: func(r *http.Request, origin string) bool {
			return allowedOrigins[origin]
		},
		AllowCredentials: true,
	})
	// ok: go.cors-credentials
	_ = rscors.New(rscors.Options{
		AllowOriginVaryRequestFunc: func(r *http.Request, origin string) (bool, []string) {
			return allowedOrigins[origin], nil
		},
		AllowCredentials: true,
	})
	// AllowedOrigins / AllowOriginFunc set on variable before use.
	// ok: go.cors-credentials
	opts := rscors.Options{AllowCredentials: true}
	opts.AllowedOrigins = []string{"https://app.example.com"}
	// ok: go.cors-credentials
	opts2 := rscors.Options{AllowCredentials: true}
	opts2.AllowOriginFunc = func(origin string) bool { return allowedOrigins[origin] }
	_ = rscors.New(opts2)
	return rscors.New(opts).Handler(h)
}

func SafeGinCors(r *gin.Engine) {
	// ok: go.cors-credentials
	r.Use(gincors.New(gincors.Config{
		AllowOrigins:     []string{"https://app.example.com"},
		AllowCredentials: true,
	}))
	// ok: go.cors-credentials
	r.Use(gincors.New(gincors.Config{
		AllowAllOrigins: true,
	}))
	// ok: go.cors-credentials
	r.Use(gincors.Default())
	// ok: go.cors-credentials
	r.Use(gincors.New(gincors.Config{
		AllowCredentials: true,
		AllowOriginFunc: func(origin string) bool {
			return strings.HasSuffix(origin, ".example.com")
		},
	}))
	// ok: go.cors-credentials
	r.Use(gincors.New(gincors.Config{
		AllowCredentials: true,
		AllowOriginWithContextFunc: func(c *gin.Context, origin string) bool {
			return allowedOrigins[origin]
		},
	}))
	// Mutated DefaultConfig without AllowCredentials.
	cfg1 := gincors.DefaultConfig()
	// ok: go.cors-credentials
	cfg1.AllowOrigins = []string{"*"}
	cfg2 := gincors.DefaultConfig()
	// ok: go.cors-credentials
	cfg2.AllowOriginFunc = func(origin string) bool { return true }
	_, _ = cfg1, cfg2
}

func SafeEchoCors(e *echo.Echo) {
	// ok: go.cors-credentials
	e.Use(echomw.CORSWithConfig(echomw.CORSConfig{
		AllowOrigins:     []string{"https://app.example.com"},
		AllowCredentials: true,
	}))
	// ok: go.cors-credentials
	e.Use(echomw.CORSWithConfig(echomw.CORSConfig{
		AllowOrigins: []string{"*"},
	}))
	// ok: go.cors-credentials
	e.Use(echomw.CORSWithConfig(echomw.CORSConfig{
		AllowCredentials: true,
		AllowOriginFunc: func(origin string) (bool, error) {
			return allowedOrigins[origin], nil
		},
	}))
	// ok: go.cors-credentials
	e.Use(echomw.CORSWithConfig(echomw.CORSConfig{
		AllowCredentials: true,
		UnsafeAllowOriginFunc: func(c echo.Context, origin string) (string, bool, error) {
			if allowedOrigins[origin] {
				return origin, true, nil
			}
			return "", false, nil
		},
	}))
	cfg := echomw.DefaultCORSConfig
	cfg.AllowOrigins = []string{"https://app.example.com"}
	// ok: go.cors-credentials
	cfg.AllowCredentials = true
	e.Use(echomw.CORSWithConfig(cfg))
	cfg2 := echomw.DefaultCORSConfig
	cfg2.AllowOriginFunc = func(origin string) (bool, error) { return allowedOrigins[origin], nil }
	// ok: go.cors-credentials
	cfg2.AllowCredentials = true
	e.Use(echomw.CORSWithConfig(cfg2))
}

func SafeFiberCors(app *fiberv2.App) {
	// ok: go.cors-credentials
	app.Use(fibercors2.New(fibercors2.Config{
		AllowOrigins:     "https://app.example.com",
		AllowCredentials: true,
	}))
	// ok: go.cors-credentials
	app.Use(fibercors2.New(fibercors2.Config{
		AllowOrigins: "*",
	}))
	// ok: go.cors-credentials
	app.Use(fibercors2.New(fibercors2.Config{
		AllowCredentials: true,
		AllowOriginsFunc: func(origin string) bool {
			return allowedOrigins[origin]
		},
	}))
	// ok: go.cors-credentials
	fcfg := fibercors2.Config{AllowCredentials: true}
	fcfg.AllowOrigins = "https://app.example.com"
	_ = fcfg
	// Without AllowCredentials, constant-true AllowOriginsFunc is not a credentials hotspot.
	fcfg2 := fibercors2.Config{}
	// ok: go.cors-credentials
	fcfg2.AllowOriginsFunc = func(origin string) bool { return true }
	_ = fcfg2
	// ok: go.cors-credentials
	_ = fibercors3.Config{
		AllowOrigins:     []string{"https://app.example.com"},
		AllowCredentials: true,
	}
}

func SafeManualHeaders(w http.ResponseWriter, r *http.Request) {
	// Explicit origin with credentials.
	w.Header().Set("Access-Control-Allow-Origin", "https://app.example.com")
	// ok: go.cors-credentials
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func SafeManualWildcardNoCreds(w http.ResponseWriter, r *http.Request) {
	// ok: go.cors-credentials
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

func SafeManualCredsFalse(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	// ok: go.cors-credentials
	w.Header().Set("Access-Control-Allow-Credentials", "false")
}

func SafeManualAllowListedOrigin(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if allowedOrigins[origin] {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		// ok: go.cors-credentials
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}

func SafeManualAllowListedOriginIfInit(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); allowedOrigins[origin] {
		w.Header().Set("Access-Control-Allow-Origin", origin)
		// ok: go.cors-credentials
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}

func SafeLookAlike() {
	// ok: go.cors-credentials
	_ = policy.Config{
		AllowAllOrigins:  true,
		AllowCredentials: true,
	}
	p := policy.Config{}
	p.AllowAllOrigins = true
	// ok: go.cors-credentials
	p.AllowCredentials = true
	p2 := policy.Config{}
	p2.AllowCredentials = true
	// ok: go.cors-credentials
	p2.AllowAllOrigins = true
	// ok: go.cors-credentials
	p2.AllowOrigins = []string{"*"}
	// ok: go.cors-credentials
	p2.AllowOriginFunc = func(origin string) bool { return true }
}

func setWildcardOrigin(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
}

// --- Known limits ---

func KnownLimits(h http.Handler, w http.ResponseWriter) http.Handler {
	// A named function returning true passed to AllowOriginFunc is not followed.
	// todoruleid: go.cors-credentials
	_ = rscors.New(rscors.Options{
		AllowOriginFunc:  alwaysAllow,
		AllowCredentials: true,
	})
	// A boolean variable holding true for AllowCredentials is not followed.
	creds := true
	// todoruleid: go.cors-credentials
	_ = rscors.New(rscors.Options{
		AllowedOrigins:   []string{"*"},
		AllowCredentials: creds,
	})
	// Access-Control-Allow-Origin and Access-Control-Allow-Credentials set in separate functions are not correlated.
	setWildcardOrigin(w)
	// todoruleid: go.cors-credentials
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	// A package of another path whose last element is also cors, imported under an alias next
	// to gin-contrib/cors, is taken for gin-contrib/cors.
	// todook: go.cors-credentials
	_ = othercors.Config{
		AllowAllOrigins:  true,
		AllowCredentials: true,
	}
	return h
}

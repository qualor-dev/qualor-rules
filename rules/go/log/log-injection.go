package logfixture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	fiberv3 "github.com/gofiber/fiber/v3"
	"github.com/gorilla/mux"
	"github.com/labstack/echo/v4"
	"github.com/sirupsen/logrus"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

type AuditPayload struct {
	User  string `json:"user"`
	Count int    `json:"count"`
}

type LogHandler struct {
	stdLogger *log.Logger
	slogger   *slog.Logger
	zapLog    *zap.Logger
	sugar     *zap.SugaredLogger
	lr        *logrus.Logger
	lrEntry   *logrus.Entry
}

// Look-alike logger type with Info/Printf/Error methods, not stdlib/slog/zap/logrus.
type CustomAudit struct{}

func (c *CustomAudit) Info(msg string, args ...any)   {}
func (c *CustomAudit) Printf(f string, args ...any)   {}
func (c *CustomAudit) Error(msg string, args ...any)  {}
func (c *CustomAudit) Infow(msg string, args ...any)  {}
func (c *CustomAudit) Println(args ...any)            {}

var pkgReplacer = strings.NewReplacer("\r", "", "\n", "")

// Stdlib log: package functions and *log.Logger methods.
func (h *LogHandler) StdlibLogHandlers(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("user")

	// ruleid: go.log-injection
	log.Print("login failed: ", u)
	// ruleid: go.log-injection
	log.Printf("login failed for %s", u)
	// ruleid: go.log-injection
	log.Println("login failed:", u)
	// ruleid: go.log-injection
	log.Fatal("fatal input: ", u)
	// ruleid: go.log-injection
	log.Fatalf("fatal input: %s", u)
	// ruleid: go.log-injection
	log.Fatalln("fatal input:", u)
	// ruleid: go.log-injection
	log.Panic("panic input: ", u)
	// ruleid: go.log-injection
	log.Panicf("panic input: %s", u)
	// ruleid: go.log-injection
	log.Panicln("panic input:", u)
	// ruleid: go.log-injection
	_ = log.Output(2, "user: "+u)

	// Typed *log.Logger field.
	// ruleid: go.log-injection
	h.stdLogger.Print("user: ", u)
	// ruleid: go.log-injection
	h.stdLogger.Printf("user: %s", r.FormValue("user"))
	// ruleid: go.log-injection
	h.stdLogger.Println("user:", r.PostFormValue("user"))
	// ruleid: go.log-injection
	h.stdLogger.Fatal("user: ", u)
	// ruleid: go.log-injection
	h.stdLogger.Fatalf("user: %s", u)
	// ruleid: go.log-injection
	h.stdLogger.Fatalln("user:", u)
	// ruleid: go.log-injection
	h.stdLogger.Panic("user: ", u)
	// ruleid: go.log-injection
	h.stdLogger.Panicf("user: %s", u)
	// ruleid: go.log-injection
	h.stdLogger.Panicln("user:", u)
	// ruleid: go.log-injection
	_ = h.stdLogger.Output(2, "user: "+u)

	// Local *log.Logger from log.New / log.Default.
	lNew := log.New(os.Stdout, "", 0)
	// ruleid: go.log-injection
	lNew.Printf("path=%s", r.PathValue("id"))
	// ruleid: go.log-injection
	_ = lNew.Output(2, "path="+r.PathValue("id"))

	lDef := log.Default()
	// ruleid: go.log-injection
	lDef.Println("hdr:", r.Header.Get("X-User"))

	// strings.Builder and bytes.Buffer assembly.
	var sb strings.Builder
	sb.WriteString("req=")
	sb.WriteString(u)
	// ruleid: go.log-injection
	log.Println(sb.String())

	var buf bytes.Buffer
	buf.WriteString("req=")
	buf.WriteString(u)
	// ruleid: go.log-injection
	log.Println(buf.String())

	// Sanitizers: strings.ReplaceAll, strings.Replace(..., -1), strings.NewReplacer, strconv.Quote*,
	// %q-only Printf, numeric conversions, allow-lists, and constants.
	// ok: go.log-injection
	log.Println("user:", strings.ReplaceAll(u, "\n", ""))
	// ok: go.log-injection
	log.Println("user:", strings.ReplaceAll(u, "\r", ""))
	// ok: go.log-injection
	log.Println("user:", strings.ReplaceAll(u, "\r\n", " "))
	// ok: go.log-injection
	log.Println("user:", strings.Replace(u, "\r", "", -1))
	// ok: go.log-injection
	log.Println("user:", strings.Replace(u, "\n", "", -1))
	// ok: go.log-injection
	log.Println("user:", strings.Replace(u, "\r\n", "", -1))
	// Replacing only the first newline (n = 1) leaves subsequent newlines intact!
	// ruleid: go.log-injection
	log.Println("user:", strings.Replace(u, "\n", "", 1))
	// Replacing with a newline does not sanitize!
	// ruleid: go.log-injection
	log.Println("user:", strings.ReplaceAll(u, "\r", "\n"))

	// ok: go.log-injection
	log.Println("user:", strings.NewReplacer("\r", "", "\n", "").Replace(u))
	locRep := strings.NewReplacer("\n", " ", "\r", " ")
	// ok: go.log-injection
	log.Println("user:", locRep.Replace(u))
	// ok: go.log-injection
	log.Println("user:", pkgReplacer.Replace(u))
	// A replacer that does not strip CR or LF does not sanitize!
	badRep := strings.NewReplacer("a", "b")
	// ruleid: go.log-injection
	log.Println("user:", badRep.Replace(u))

	// ok: go.log-injection
	log.Println("user:", strconv.Quote(u))
	// ok: go.log-injection
	log.Println("user:", strconv.QuoteToASCII(u))
	// ok: go.log-injection
	log.Println("user:", strconv.QuoteToGraphic(u))

	// %q-only format strings escape CR/LF safely; mixed %q + %s stays reported.
	// ok: go.log-injection
	log.Printf("login failed for %q", u)
	// ok: go.log-injection
	h.stdLogger.Printf("login failed for %+q", u)
	// ruleid: go.log-injection
	log.Printf("user %q action %s", u, r.FormValue("action"))

	// Numeric conversions, typed numeric struct fields, allow-list, and constants.
	n, _ := strconv.Atoi(r.URL.Query().Get("n"))
	// ok: go.log-injection
	log.Printf("count=%d", n)
	var p AuditPayload
	_ = json.NewDecoder(r.Body).Decode(&p)
	// ruleid: go.log-injection
	log.Printf("audit user=%s", p.User)
	// ok: go.log-injection
	log.Printf("audit count=%d", p.Count)

	actions := map[string]string{"a": "approved", "d": "denied"}
	// ok: go.log-injection
	log.Println("action:", actions[r.URL.Query().Get("action")])
	// ok: go.log-injection
	log.Println("health check ok")

	// Look-alike custom logger stays quiet.
	custom := &CustomAudit{}
	// ok: go.log-injection
	custom.Info("user: " + u)
	// ok: go.log-injection
	custom.Printf("user: %s", u)
	// ok: go.log-injection
	custom.Error("user: " + u)
	// ok: go.log-injection
	custom.Infow("user: " + u)
	// ok: go.log-injection
	custom.Println("user:", u)
	fmt.Fprintln(w, "ok")
}

// Stdlib log/slog: ONLY the msg argument is a sink; structured key-value attributes with a
// constant message are ok.
func (h *LogHandler) SlogHandlers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := r.URL.Query().Get("user")

	// Package-level slog functions: tainted msg -> ruleid.
	// ruleid: go.log-injection
	slog.Debug("debug user: " + u)
	// ruleid: go.log-injection
	slog.Info("login failed for " + u)
	// ruleid: go.log-injection
	slog.Warn(fmt.Sprintf("warn user=%s", u))
	// ruleid: go.log-injection
	slog.Error("error user: " + u)
	// ruleid: go.log-injection
	slog.DebugContext(ctx, "debug user: "+u)
	// ruleid: go.log-injection
	slog.InfoContext(ctx, "info user: "+u)
	// ruleid: go.log-injection
	slog.WarnContext(ctx, "warn user: "+u)
	// ruleid: go.log-injection
	slog.ErrorContext(ctx, "error user: "+u)
	// ruleid: go.log-injection
	slog.Log(ctx, slog.LevelInfo, "log user: "+u)
	// ruleid: go.log-injection
	slog.LogAttrs(ctx, slog.LevelWarn, "attrs user: "+u, slog.Int("status", 400))

	// Typed *slog.Logger methods: tainted msg -> ruleid.
	// ruleid: go.log-injection
	h.slogger.Debug("debug: " + u)
	// ruleid: go.log-injection
	h.slogger.Info("info: " + u)
	// ruleid: go.log-injection
	h.slogger.Warn("warn: " + u)
	// ruleid: go.log-injection
	h.slogger.Error("error: " + u)
	// ruleid: go.log-injection
	h.slogger.DebugContext(ctx, "debug: "+u)
	// ruleid: go.log-injection
	h.slogger.InfoContext(ctx, "info: "+u)
	// ruleid: go.log-injection
	h.slogger.WarnContext(ctx, "warn: "+u)
	// ruleid: go.log-injection
	h.slogger.ErrorContext(ctx, "error: "+u)
	// ruleid: go.log-injection
	h.slogger.Log(ctx, slog.LevelError, "log: "+u)
	// ruleid: go.log-injection
	h.slogger.LogAttrs(ctx, slog.LevelError, "attrs: "+u)

	// Local *slog.Logger derived from slog.New, slog.Default, slog.With, or With/WithGroup.
	sl1 := slog.New(slog.NewTextHandler(os.Stdout, nil))
	// ruleid: go.log-injection
	sl1.Info("new: " + u)
	sl2 := slog.Default()
	// ruleid: go.log-injection
	sl2.WarnContext(ctx, "default: "+u)
	sl3 := slog.With("svc", "api")
	// ruleid: go.log-injection
	sl3.Log(ctx, slog.LevelInfo, "with: "+u)
	sl4 := h.slogger.With("req", "1")
	// ruleid: go.log-injection
	sl4.Error("child: " + u)
	sl5 := h.slogger.WithGroup("http")
	// ruleid: go.log-injection
	sl5.Info("group: " + u)

	// Structured slog key-value attributes with a constant message are SAFE (ok)!
	// ok: go.log-injection
	slog.Info("login failed", "user", u)
	// ok: go.log-injection
	slog.Info("login failed", slog.String("user", u))
	// ok: go.log-injection
	slog.InfoContext(ctx, "login failed", "user", u)
	// ok: go.log-injection
	slog.Log(ctx, slog.LevelInfo, "login failed", "user", u)
	// ok: go.log-injection
	slog.LogAttrs(ctx, slog.LevelInfo, "login failed", slog.String("user", u))
	// ok: go.log-injection
	h.slogger.Error("login failed", "user", u)
	// ok: go.log-injection
	sl1.Info("login failed", "user", u)
	// ok: go.log-injection
	slog.Info("login failed for " + strings.ReplaceAll(u, "\n", ""))
}

// Uber Zap: *zap.Logger (msg arg only; structured zap.Field args are ok) and *zap.SugaredLogger.
func (h *LogHandler) ZapHandlers(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("user")

	// *zap.Logger: tainted msg -> ruleid.
	// ruleid: go.log-injection
	h.zapLog.Debug("debug: " + u)
	// ruleid: go.log-injection
	h.zapLog.Info("info: " + u)
	// ruleid: go.log-injection
	h.zapLog.Warn("warn: " + u)
	// ruleid: go.log-injection
	h.zapLog.Error("error: " + u)
	// ruleid: go.log-injection
	h.zapLog.DPanic("dpanic: " + u)
	// ruleid: go.log-injection
	h.zapLog.Panic("panic: " + u)
	// ruleid: go.log-injection
	h.zapLog.Fatal("fatal: " + u)
	// ruleid: go.log-injection
	h.zapLog.Log(zapcore.WarnLevel, "log: "+u)
	// ruleid: go.log-injection
	zap.L().Info("global: " + u)
	// ruleid: go.log-injection
	zap.L().Log(zapcore.ErrorLevel, "global log: "+u)

	// Local *zap.Logger from constructors and child builders.
	zl1, _ := zap.NewProduction()
	// ruleid: go.log-injection
	zl1.Info("prod: " + u)
	zl2, _ := zap.NewDevelopment()
	// ruleid: go.log-injection
	zl2.Warn("dev: " + u)
	zl3 := zap.NewExample()
	// ruleid: go.log-injection
	zl3.Error("example: " + u)
	zl4 := zap.L()
	// ruleid: go.log-injection
	zl4.Debug("l: " + u)
	zl5 := h.zapLog.With(zap.String("svc", "auth"))
	// ruleid: go.log-injection
	zl5.Info("with: " + u)
	zl6 := h.zapLog.Named("http")
	// ruleid: go.log-injection
	zl6.Log(zapcore.InfoLevel, "named: "+u)

	// Structured zap.Logger fields with a constant message are SAFE (ok)!
	// ok: go.log-injection
	h.zapLog.Info("login failed", zap.String("user", u))
	// ok: go.log-injection
	h.zapLog.Log(zapcore.WarnLevel, "login failed", zap.String("user", u))
	// ok: go.log-injection
	zap.L().Error("login failed", zap.String("user", u))
	// ok: go.log-injection
	zl1.Info("login failed", zap.String("user", u))

	// *zap.SugaredLogger: print/printf/println/log message args -> ruleid; -w msg arg only -> ruleid.
	// ruleid: go.log-injection
	h.sugar.Debug("debug: ", u)
	// ruleid: go.log-injection
	h.sugar.Info("info: ", u)
	// ruleid: go.log-injection
	h.sugar.Warn("warn: ", u)
	// ruleid: go.log-injection
	h.sugar.Error("error: ", u)
	// ruleid: go.log-injection
	h.sugar.DPanic("dpanic: ", u)
	// ruleid: go.log-injection
	h.sugar.Panic("panic: ", u)
	// ruleid: go.log-injection
	h.sugar.Fatal("fatal: ", u)
	// ruleid: go.log-injection
	h.sugar.Debugf("debug: %s", u)
	// ruleid: go.log-injection
	h.sugar.Infof("info: %s", u)
	// ruleid: go.log-injection
	h.sugar.Warnf("warn: %s", u)
	// ruleid: go.log-injection
	h.sugar.Errorf("error: %s", u)
	// ruleid: go.log-injection
	h.sugar.DPanicf("dpanic: %s", u)
	// ruleid: go.log-injection
	h.sugar.Panicf("panic: %s", u)
	// ruleid: go.log-injection
	h.sugar.Fatalf("fatal: %s", u)
	// ruleid: go.log-injection
	h.sugar.Debugln("debug:", u)
	// ruleid: go.log-injection
	h.sugar.Infoln("info:", u)
	// ruleid: go.log-injection
	h.sugar.Warnln("warn:", u)
	// ruleid: go.log-injection
	h.sugar.Errorln("error:", u)
	// ruleid: go.log-injection
	h.sugar.DPanicln("dpanic:", u)
	// ruleid: go.log-injection
	h.sugar.Panicln("panic:", u)
	// ruleid: go.log-injection
	h.sugar.Fatalln("fatal:", u)
	// ruleid: go.log-injection
	h.sugar.Debugw("debug: " + u)
	// ruleid: go.log-injection
	h.sugar.Infow("info: "+u, "ip", "1.2.3.4")
	// ruleid: go.log-injection
	h.sugar.Warnw("warn: " + u)
	// ruleid: go.log-injection
	h.sugar.Errorw("error: " + u)
	// ruleid: go.log-injection
	h.sugar.DPanicw("dpanic: " + u)
	// ruleid: go.log-injection
	h.sugar.Panicw("panic: " + u)
	// ruleid: go.log-injection
	h.sugar.Fatalw("fatal: " + u)
	// ruleid: go.log-injection
	h.sugar.Log(zapcore.InfoLevel, "log: ", u)
	// ruleid: go.log-injection
	h.sugar.Logf(zapcore.InfoLevel, "log: %s", u)
	// ruleid: go.log-injection
	h.sugar.Logln(zapcore.InfoLevel, "log:", u)
	// ruleid: go.log-injection
	h.sugar.Logw(zapcore.InfoLevel, "log: "+u)
	// ruleid: go.log-injection
	zap.S().Infof("sugar global: %s", u)
	// ruleid: go.log-injection
	h.zapLog.Sugar().Warnf("chained sugar: %s", u)

	sg1 := h.zapLog.Sugar()
	// ruleid: go.log-injection
	sg1.Infof("local sugar: %s", u)
	// ruleid: go.log-injection
	sg1.Infow("local sugar w: " + u)
	sg2 := zap.S()
	// ruleid: go.log-injection
	sg2.Infow("local S: " + u)
	// ruleid: go.log-injection
	sg2.Infof("local S f: %s", u)

	// Safe SugaredLogger: -w structured key-value args with constant message, and %q-only format.
	// ok: go.log-injection
	h.sugar.Infow("login failed", "user", u)
	// ok: go.log-injection
	h.sugar.Logw(zapcore.WarnLevel, "login failed", "user", u)
	// ok: go.log-injection
	sg2.Infow("login failed", "user", u)
	// ok: go.log-injection
	h.sugar.Infof("login failed for %q", u)
	// ok: go.log-injection
	h.sugar.Logf(zapcore.InfoLevel, "login failed for %q", u)
}

// Logrus: package functions, *logrus.Logger, *logrus.Entry, and WithField/WithFields chains.
func (h *LogHandler) LogrusHandlers(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("user")

	// Package-level functions.
	// ruleid: go.log-injection
	logrus.Trace("trace: ", u)
	// ruleid: go.log-injection
	logrus.Debug("debug: ", u)
	// ruleid: go.log-injection
	logrus.Info("info: ", u)
	// ruleid: go.log-injection
	logrus.Print("print: ", u)
	// ruleid: go.log-injection
	logrus.Warn("warn: ", u)
	// ruleid: go.log-injection
	logrus.Warning("warning: ", u)
	// ruleid: go.log-injection
	logrus.Error("error: ", u)
	// ruleid: go.log-injection
	logrus.Fatal("fatal: ", u)
	// ruleid: go.log-injection
	logrus.Panic("panic: ", u)
	// ruleid: go.log-injection
	logrus.Tracef("trace: %s", u)
	// ruleid: go.log-injection
	logrus.Debugf("debug: %s", u)
	// ruleid: go.log-injection
	logrus.Infof("info: %s", u)
	// ruleid: go.log-injection
	logrus.Printf("print: %s", u)
	// ruleid: go.log-injection
	logrus.Warnf("warn: %s", u)
	// ruleid: go.log-injection
	logrus.Warningf("warning: %s", u)
	// ruleid: go.log-injection
	logrus.Errorf("error: %s", u)
	// ruleid: go.log-injection
	logrus.Fatalf("fatal: %s", u)
	// ruleid: go.log-injection
	logrus.Panicf("panic: %s", u)
	// ruleid: go.log-injection
	logrus.Traceln("trace:", u)
	// ruleid: go.log-injection
	logrus.Debugln("debug:", u)
	// ruleid: go.log-injection
	logrus.Infoln("info:", u)
	// ruleid: go.log-injection
	logrus.Println("print:", u)
	// ruleid: go.log-injection
	logrus.Warnln("warn:", u)
	// ruleid: go.log-injection
	logrus.Warningln("warning:", u)
	// ruleid: go.log-injection
	logrus.Errorln("error:", u)
	// ruleid: go.log-injection
	logrus.Fatalln("fatal:", u)
	// ruleid: go.log-injection
	logrus.Panicln("panic:", u)

	// Typed *logrus.Logger, *logrus.Entry, chained WithField*, and local logrus.New().
	// ruleid: go.log-injection
	h.lr.Infof("lr: %s", u)
	// ruleid: go.log-injection
	h.lr.Log(logrus.InfoLevel, "lr log: ", u)
	// ruleid: go.log-injection
	h.lr.Logf(logrus.WarnLevel, "lr logf: %s", u)
	// ruleid: go.log-injection
	h.lr.Logln(logrus.ErrorLevel, "lr logln:", u)
	// ruleid: go.log-injection
	h.lrEntry.Error("entry: ", u)
	// ruleid: go.log-injection
	h.lrEntry.Logf(logrus.InfoLevel, "entry logf: %s", u)
	// ruleid: go.log-injection
	logrus.WithField("ip", "1.2.3.4").Infof("user: %s", u)
	// ruleid: go.log-injection
	logrus.WithFields(logrus.Fields{"ip": "1.2.3.4"}).Error("user: ", u)
	// ruleid: go.log-injection
	h.lr.WithField("ip", "1.2.3.4").Warn("user: ", u)

	lrNew := logrus.New()
	// ruleid: go.log-injection
	lrNew.Infof("new lr: %s", u)
	lrEnt := logrus.WithField("svc", "api")
	// ruleid: go.log-injection
	lrEnt.Error("local entry: ", u)

	// Safe Logrus: structured WithField/WithFields with constant message, %q-only format, or stripped CR/LF.
	// ok: go.log-injection
	logrus.WithField("user", u).Info("login failed")
	// ok: go.log-injection
	logrus.WithFields(logrus.Fields{"user": u}).Warn("login failed")
	// ok: go.log-injection
	h.lr.WithField("user", u).Error("login failed")
	// ok: go.log-injection
	logrus.Infof("login failed for %q", u)
	// ok: go.log-injection
	h.lr.Logf(logrus.InfoLevel, "login failed for %q", u)
	// ok: go.log-injection
	logrus.Info("user: ", strings.ReplaceAll(u, "\n", ""))
}

// Framework coverage: chi, gorilla/mux, Gin, Echo, Fiber v2 and Fiber v3.
func (h *LogHandler) RouterHandlers(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.log-injection
	slog.Info("slug: " + chi.URLParam(r, "slug"))
	vars := mux.Vars(r)
	// ruleid: go.log-injection
	log.Printf("cat=%s", vars["cat"])
	// ok: go.log-injection
	slog.Info("route hit", "slug", chi.URLParam(r, "slug"), "cat", vars["cat"])
}

func (h *LogHandler) GinHandlers(c *gin.Context) {
	// ruleid: go.log-injection
	slog.Info("gin user: " + c.Param("id"))
	// ruleid: go.log-injection
	h.zapLog.Warn("gin query: " + c.Query("q"))
	var p AuditPayload
	_ = c.ShouldBindJSON(&p)
	// ruleid: go.log-injection
	logrus.Infof("gin bound: %s", p.User)
	// ok: go.log-injection
	h.zapLog.Info("gin request", zap.String("id", c.Param("id")), zap.String("user", p.User))
}

func (h *LogHandler) EchoHandlers(c echo.Context) error {
	// ruleid: go.log-injection
	slog.Info("echo user: " + c.Param("id"))
	// ruleid: go.log-injection
	h.sugar.Errorf("echo query: %s", c.QueryParam("q"))
	var p AuditPayload
	_ = c.Bind(&p)
	// ruleid: go.log-injection
	log.Println("echo bound:", p.User)
	// ok: go.log-injection
	slog.Info("echo request", "id", c.Param("id"), "user", p.User)
	return nil
}

func (h *LogHandler) FiberV2Handlers(c *fiber.Ctx) error {
	// ruleid: go.log-injection
	slog.Info("fiber2 param: " + c.Params("id"))
	// ruleid: go.log-injection
	h.zapLog.Error("fiber2 query: " + c.Query("q"))
	var p AuditPayload
	_ = c.BodyParser(&p)
	// ruleid: go.log-injection
	logrus.Warn("fiber2 bound: ", p.User)
	// ok: go.log-injection
	slog.Info("fiber2 request", "id", c.Params("id"), "user", p.User)
	return c.SendString("ok")
}

func (h *LogHandler) FiberV3Handlers(c fiberv3.Ctx) error {
	// ruleid: go.log-injection
	slog.Info("fiber3 query: " + fiberv3.Query[string](c, "q"))
	// ok: go.log-injection
	log.Printf("fiber3 limit=%d", fiberv3.Query[int](c, "limit"))
	var p AuditPayload
	_ = c.Bind().JSON(&p)
	// ruleid: go.log-injection
	h.sugar.Infow("fiber3 bound: " + p.User)
	// ok: go.log-injection
	h.sugar.Infow("fiber3 request", "user", p.User)
	return c.SendString("ok")
}

// Test support: handlers inside a *testing.T function are skipped.
func TestLogHandler(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ok: go.log-injection
		log.Println("test:", r.URL.Query().Get("u"))
		// ok: go.log-injection
		slog.Info("test: " + r.URL.Query().Get("u"))
	}))
	defer srv.Close()
}

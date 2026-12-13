using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;
using HttpUtility = System.Web.HttpUtility;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Logging;

var app = WebApplication.Create(args);

// Minimal APIs: message templates, interpolated strings, and WebApplication.Logger.
app.MapGet("/login", (string user, ILogger<Program> logger) =>
{
    // ruleid: csharp.log-injection
    logger.LogInformation("Login attempt for {User}", user);
    // ruleid: csharp.log-injection
    logger.LogWarning($"Failed login for {user}");
    // ruleid: csharp.log-injection
    app.Logger.LogInformation("Audit user: " + user);
    // ruleid: csharp.log-injection
    app.Logger.Log(LogLevel.Warning, "Audit log user: {User}", user);
    // ok: csharp.log-injection
    logger.LogInformation("Login attempt for {User}", user.Replace("\r", "").Replace("\n", ""));
    return Results.Ok();
});

app.MapGet("/ping", (string tag, ILogger logger) => LogAndOk(logger, tag));

app.MapPost("/events", async (HttpContext ctx, ILoggerFactory factory) =>
{
    var form = await ctx.Request.ReadFormAsync();
    var note = form["note"].ToString();
    var localLogger = factory.CreateLogger("Events");
    // ruleid: csharp.log-injection
    localLogger.LogDebug("Event note: {Note}", note);
    // ruleid: csharp.log-injection
    factory.CreateLogger<Program>().LogTrace("Raw query: {Q}", ctx.Request.Query["q"].ToString());
    // ok: csharp.log-injection
    localLogger.LogInformation("Event received");
    return Results.Ok();
});

// Non-handler lambda: not request data.
LogRunner.Run("startup", (string item, ILogger logger) =>
{
    // ok: csharp.log-injection
    logger.LogInformation("Warmup item {Item}", item);
});

app.Run();

static IResult LogAndOk(ILogger logger, string tag)
{
    // ruleid: csharp.log-injection
    logger.LogInformation("Ping tag {Tag}", tag);
    return Results.Ok();
}

public record AuditPayload(string Actor, string Replacement, int Limit);
public enum LogMode { Brief, Verbose }

[ApiController]
[Route("api/[controller]")]
public partial class AuditController : ControllerBase
{
    private static readonly Dictionary<string, string> EventLabels = new()
    {
        ["login"] = "user-login",
        ["logout"] = "user-logout",
    };

    private static readonly HashSet<string> AllowedActions = new(StringComparer.OrdinalIgnoreCase)
    {
        "view",
        "export",
    };

    private static readonly Regex CrLfRegex = new Regex(@"[\r\n]+", RegexOptions.Compiled);
    private static readonly Regex TargetTypedCrLf = new(@"[\r\n]+");
    private static readonly Regex IgnoreWsFieldRx = new(@"[\r\n]+", RegexOptions.Compiled | RegexOptions.IgnorePatternWhitespace);

    [GeneratedRegex(@"[\r\n]+")]
    private static partial Regex GeneratedCrLfRegex();

    [GeneratedRegex(@"[\r\n]+", RegexOptions.IgnorePatternWhitespace)]
    private static partial Regex GeneratedIgnoreWsRegex();

    private readonly ILogger<AuditController> _logger;
    private readonly ILogger _plainLogger;
    private readonly ILoggerFactory _factory;
    private readonly CustomAuditSink _audit;
    public ILogger PublicLogger { get; }

    public AuditController(
        ILogger<AuditController> logger,
        ILogger plainLogger,
        ILoggerFactory factory,
        CustomAuditSink audit)
    {
        _logger = logger;
        _plainLogger = plainLogger;
        _factory = factory;
        _audit = audit;
        PublicLogger = plainLogger;
    }

    // All ILogger / LoggerExtensions severity methods and overloads.
    [HttpGet("levels")]
    public IActionResult Levels(string user, string detail)
    {
        var eventId = new EventId(100, "Audit");
        var ex = new InvalidOperationException("failure");

        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User} signed in", user);
        // ruleid: csharp.log-injection
        _logger.LogInformation(eventId, "User {User} signed in", user);
        // ruleid: csharp.log-injection
        _logger.LogInformation(ex, "User {User} signed in", user);
        // ruleid: csharp.log-injection
        _logger.LogInformation(eventId, ex, "User {User} signed in", user);
        // ruleid: csharp.log-injection
        _logger.LogInformation("Action {Action} by {User}", "login", user);
        // ruleid: csharp.log-injection
        _logger.LogWarning("Rejected {User}", user);
        // ruleid: csharp.log-injection
        _logger.LogError(ex, "Failed for {User}: {Detail}", user, detail);
        // ruleid: csharp.log-injection
        _logger.LogDebug("Debug payload: " + user);
        // ruleid: csharp.log-injection
        _logger.LogTrace(string.Format("Trace: {0}", user));
        // ruleid: csharp.log-injection
        _logger.LogCritical(eventId, ex, "Critical error for {User}", user);
        // ruleid: csharp.log-injection
        _logger.Log(LogLevel.Warning, "Generic log for {User}", user);
        // ruleid: csharp.log-injection
        _logger.Log(LogLevel.Error, eventId, ex, "Generic error for {User}", user);
        // ruleid: csharp.log-injection
        _plainLogger.Log(LogLevel.Information, eventId, user, null, (s, _) => s);
        // ruleid: csharp.log-injection
        LoggerExtensions.LogInformation(_logger, "Static extension call for {User}", user);
        // ruleid: csharp.log-injection
        PublicLogger.LogWarning("Property logger for {User}", user);

        var sb = new StringBuilder();
        sb.Append("Actor=").Append(user);
        // ruleid: csharp.log-injection
        _logger.LogInformation(sb.ToString());

        var sbLine = new StringBuilder();
        sbLine.AppendLine(user);
        // ruleid: csharp.log-injection
        _logger.LogInformation(sbLine.ToString());

        var sbFmt = new StringBuilder();
        sbFmt.AppendFormat("Actor={0}", user);
        // ruleid: csharp.log-injection
        _logger.LogInformation(sbFmt.ToString());

        if (Request.Query.TryGetValue("tag", out var tag))
        {
            // ruleid: csharp.log-injection
            _logger.LogInformation("Tag {Tag}", tag.ToString());
        }

        // ruleid: csharp.log-injection
        _logger.LogInformation("Header {H}", Request.Headers["X-Actor"].ToString());
        // ruleid: csharp.log-injection
        _logger.LogInformation("Cookie {C}", Request.Cookies["session"]);
        // ruleid: csharp.log-injection
        _logger.LogInformation("Route {R}", Request.RouteValues["slug"]);
        // ruleid: csharp.log-injection
        _logger.LogInformation("Path {P}", Request.Path.Value);
        // ruleid: csharp.log-injection
        _logger.LogInformation("PathBase {P}", Request.PathBase.Value);
        // ok: csharp.log-injection
        _logger.LogInformation("EncodedPath {P}", Request.Path);
        // ok: csharp.log-injection
        _logger.LogInformation("EncodedPathStr {P}", Request.Path.ToString());
        // ok: csharp.log-injection
        _logger.LogInformation("EncodedPathBase {P}", Request.PathBase);

        var req = HttpContext.Request;
        // ruleid: csharp.log-injection
        _logger.LogInformation("Query {Q}", req.Query["q"].ToString());

        var genericLocal = _factory.CreateLogger<AuditController>();
        // ruleid: csharp.log-injection
        genericLocal.LogWarning("Factory generic {User}", user);
        // ruleid: csharp.log-injection
        genericLocal.Log(LogLevel.Error, "Factory generic local log {User}", user);
        var namedLocal = _factory.CreateLogger("LocalCat");
        // ruleid: csharp.log-injection
        namedLocal.Log(LogLevel.Warning, "Factory named local log {User}", user);
        var dynamicLevel = LogLevel.Warning;
        // ruleid: csharp.log-injection
        _plainLogger.Log(dynamicLevel, "Dynamic level {User}", user);
        // ruleid: csharp.log-injection
        _factory.CreateLogger("Inline").LogInformation("Factory inline {User}", user);
        // ruleid: csharp.log-injection
        _factory.CreateLogger("Inline").Log(LogLevel.Warning, "Factory inline log {User}", user);
        // ruleid: csharp.log-injection
        _factory.CreateLogger<AuditController>().Log(LogLevel.Error, "Factory generic log {User}", user);
        // ruleid: csharp.log-injection
        LoggerExtensions.Log(_plainLogger, LogLevel.Information, "Static log {User}", user);

        // ok: csharp.log-injection
        _logger.LogError(ex, "Request failed without untrusted input");
        // ok: csharp.log-injection
        _logger.Log(LogLevel.Information, eventId, "Constant state", null, (s, _) => s);
        return Ok();
    }

    // Chained CR+LF Replace and ReplaceLineEndings: safe forms vs bypasses.
    [HttpPost("replace")]
    public IActionResult ReplaceCases([FromBody] AuditPayload payload)
    {
        var user = payload.Actor;
        var repl = payload.Replacement;

        // Safe chained CR+LF replacements (both orders, string and char, StringComparison).
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\r", "").Replace("\n", ""));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\n", "").Replace("\r", ""));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace('\r', ' ').Replace('\n', ' '));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace('\n', '_').Replace('\r', '_'));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\r", string.Empty).Replace("\n", string.Empty));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\n", " ", StringComparison.OrdinalIgnoreCase).Replace("\r", " ", StringComparison.OrdinalIgnoreCase));

        // Safe ReplaceLineEndings with explicit CR/LF-free replacement, and safe 3-step chains.
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", user.ReplaceLineEndings(""));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", user.ReplaceLineEndings(" "));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", user.ReplaceLineEndings(string.Empty));
        // ok: csharp.log-injection
        _logger.LogInformation("Safe3 {User}", user.Replace("\r", "").Replace("\n", "").Replace("\t", " "));
        // ok: csharp.log-injection
        _logger.LogInformation("SafeLineEnd3 {User}", user.ReplaceLineEndings("").Replace("\t", " "));
        // Template substitution passing a sanitized value as the replacement argument stays clean.
        // ok: csharp.log-injection
        _logger.LogInformation("Tpl2 {User}", "User={u}".Replace("{u}", user.Replace("\r", "").Replace("\n", "")));
        // ok: csharp.log-injection
        _logger.LogInformation("TplLineEnd {User}", "User={u}".Replace("{u}", user.ReplaceLineEndings("")));
        // ok: csharp.log-injection
        _logger.LogInformation("Tpl3 {User}", "User={u}".Replace("{u}", user.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal)));

        // Incomplete or unsafe replacements (including 3-step chains re-introducing CR/LF) must still fire.
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\n", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\r", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace('\n', '_'));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\r\n", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\r", "\n").Replace("\n", "\r"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\r", repl).Replace("\n", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("a", "b").Replace("c", "d"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.ReplaceLineEndings());
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.ReplaceLineEndings("\n"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.ReplaceLineEndings(repl));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", user.Replace("\r", "", StringComparison.CurrentCulture).Replace("\n", "", StringComparison.CurrentCulture));
        // ruleid: csharp.log-injection
        _logger.LogInformation("ReintroLf {User}", user.Replace("\r", "").Replace("\n", "").Replace(" ", "\n"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("ReintroCr {User}", user.Replace("\r", "").Replace("\n", "").Replace("a", "\r"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("ReintroNr {User}", user.Replace("\n", "").Replace("\r", "").Replace(" ", "\n"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("ReintroOrdRn {User}", user.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal).Replace(" ", "\n"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("ReintroOrdNr {User}", user.Replace("\n", "", StringComparison.Ordinal).Replace("\r", "", StringComparison.Ordinal).Replace("a", "\r"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("ReintroLineEnd {User}", user.ReplaceLineEndings("").Replace(" ", "\n"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("Reintro4_2arg {User}", user.Replace("\r", "").Replace("\n", "").Replace("\t", " ").Replace(" ", "\n"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("Reintro4_3arg {User}", user.Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal).Replace("\t", " ").Replace(" ", "\n"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("Reintro4_LineEnd {User}", user.ReplaceLineEndings("").Replace("\t", " ").Replace(" ", "\n"));

        // Sanitizer must be exact: a sink inside an argument to a sanitizer still fires.
        var nested = new Func<string>(() =>
        {
            // ruleid: csharp.log-injection
            _logger.LogWarning("Nested replace {User}", user);
            return user;
        })().Replace("\r", "").Replace("\n", "");
        var nestedNr = new Func<string>(() =>
        {
            // ruleid: csharp.log-injection
            _logger.LogWarning("Nested replace nr {User}", user);
            return user;
        })().Replace("\n", "").Replace("\r", "");
        var nestedOrdRn = new Func<string>(() =>
        {
            // ruleid: csharp.log-injection
            _logger.LogWarning("Nested replace ord rn {User}", user);
            return user;
        })().Replace("\r", "", StringComparison.Ordinal).Replace("\n", "", StringComparison.Ordinal);
        var nestedOrdNr = new Func<string>(() =>
        {
            // ruleid: csharp.log-injection
            _logger.LogWarning("Nested replace ord nr {User}", user);
            return user;
        })().Replace("\n", "", StringComparison.Ordinal).Replace("\r", "", StringComparison.Ordinal);
        var nestedLineEndings = new Func<string>(() =>
        {
            // ruleid: csharp.log-injection
            _logger.LogWarning("Nested line endings {User}", user);
            return user;
        })().ReplaceLineEndings("");
        var nestedEscaped = Uri.EscapeDataString(new Func<string>(() =>
        {
            // ruleid: csharp.log-injection
            _logger.LogWarning("Nested escape {User}", user);
            return user;
        })());
        var nestedArith = new Func<int>(() =>
        {
            // ruleid: csharp.log-injection
            _logger.LogWarning("Nested arith {User}", user);
            return payload.Limit;
        })() / 2;

        // Numeric binary arithmetic on DTO fields produces numbers, never CR/LF strings.
        // ok: csharp.log-injection
        _logger.LogInformation("Arith {A} {B} {C} {D}", payload.Limit - 1, payload.Limit * 2, 24 / payload.Limit, payload.Limit % 10);

        return Ok(nested + nestedNr + nestedOrdRn + nestedOrdNr + nestedLineEndings + nestedEscaped + nestedArith);
    }

    // Regex.Replace: safe forms vs bypasses.
    [HttpPost("regex")]
    public IActionResult RegexCases([FromBody] AuditPayload payload)
    {
        var user = payload.Actor;
        var repl = payload.Replacement;

        // Safe static, inline, field, local, and generated Regex.Replace forms.
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\r\n]+", " "));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\n\r]", ""));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, "[\\r\\n]+", ""));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, "[\r\n]+", ""));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"\r|\n", "_"));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"\r\n|\r|\n", " "));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"\s+", " "));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\x00-\x1f]+", ""));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"\p{Cc}+", ""));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[^a-zA-Z0-9._-]", ""));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[^\w.-]+", "_"));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\r\n]+", string.Empty, RegexOptions.CultureInvariant));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\r\n]+", "", RegexOptions.None, TimeSpan.FromSeconds(1)));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", new Regex(@"[\r\n]+").Replace(user, " "));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", CrLfRegex.Replace(user, ""));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", TargetTypedCrLf.Replace(user, " "));
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", GeneratedCrLfRegex().Replace(user, ""));

        var localRx = new Regex(@"[\r\n]+");
        // ok: csharp.log-injection
        _logger.LogInformation("User {User}", localRx.Replace(user, ""));

        // Unsafe Regex.Replace bypasses: incomplete class, backreferences, CR/LF replacement,
        // double-escaped verbatim class, bad negated classes, anchors, lazy quantifier, count limit.
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"\n", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"\r\n", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"([\r\n]+)", "$0"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\r\n]+", "$&"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"([\r\n])", "$1"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\r\n]+", "\n"));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\\r\\n]", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[^\x00-\x1f]", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[^\W]", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[^\D]", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[^\t-~]", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[^a]b]", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[^\s]", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"^[\r\n]+", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\r\n]*?", ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\r\n]+", repl));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", new Regex(@"[\r\n]+").Replace(user, "", 1));

        var reassignedRx = new Regex(@"[\r\n]+");
        reassignedRx = new Regex(@"a");
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", reassignedRx.Replace(user, ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("User {User}", Regex.Replace(user, @"[\r\n]+", "", RegexOptions.IgnorePatternWhitespace));
        // ruleid: csharp.log-injection
        _logger.LogInformation("InlineIgnoreWs {User}", new Regex(@"[\r\n]+", RegexOptions.Compiled | RegexOptions.IgnorePatternWhitespace).Replace(user, ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("FieldIgnoreWs {User}", IgnoreWsFieldRx.Replace(user, ""));
        var localIgnoreWs = new Regex(@"[\r\n]+", RegexOptions.IgnorePatternWhitespace);
        // ruleid: csharp.log-injection
        _logger.LogInformation("LocalIgnoreWs {User}", localIgnoreWs.Replace(user, ""));
        // ruleid: csharp.log-injection
        _logger.LogInformation("GenIgnoreWs {User}", GeneratedIgnoreWsRegex().Replace(user, ""));
        var nestedRx = Regex.Replace(new Func<string>(() =>
        {
            // ruleid: csharp.log-injection
            _logger.LogWarning("Nested regex {User}", user);
            return user;
        })(), @"[\r\n]+", "");

        return Ok(nestedRx);
    }

    // Encoders, serializers, scalar conversions, allow-lists, and look-alikes.
    [HttpGet("safe")]
    public IActionResult SafeCases(
        string raw,
        string action,
        string checkedAction,
        int id,
        Guid correlationId,
        DateTime when,
        LogMode mode,
        [FromServices] ILogHelper helper,
        [FromKeyedServices("audit")] ILogHelper keyed)
    {
        // ok: csharp.log-injection
        _logger.LogInformation("Escaped {V}", Uri.EscapeDataString(raw));
        // ok: csharp.log-injection
        _logger.LogInformation("UrlEncoded {V}", WebUtility.UrlEncode(raw));
        // ok: csharp.log-injection
        _logger.LogInformation("HttpEncoded {V}", HttpUtility.UrlEncode(raw));
        // ok: csharp.log-injection
        _logger.LogInformation("EncoderUrl {V}", UrlEncoder.Default.Encode(raw));
        // ok: csharp.log-injection
        _logger.LogInformation("EncoderJs {V}", JavaScriptEncoder.Default.Encode(raw));
        // ok: csharp.log-injection
        _logger.LogInformation("Base64 {V}", Convert.ToBase64String(Encoding.UTF8.GetBytes(raw)));
        // ok: csharp.log-injection
        _logger.LogInformation("Hex {V}", Convert.ToHexString(Encoding.UTF8.GetBytes(raw)));
        // ok: csharp.log-injection
        _logger.LogInformation("Json {V}", JsonSerializer.Serialize(raw));

        // HTML encoding does not escape CR/LF and must still fire.
        // ruleid: csharp.log-injection
        _logger.LogInformation("HtmlWeb {V}", WebUtility.HtmlEncode(raw));
        // ruleid: csharp.log-injection
        _logger.LogInformation("HtmlHttp {V}", HttpUtility.HtmlEncode(raw));
        // ruleid: csharp.log-injection
        _logger.LogInformation("HtmlEnc {V}", HtmlEncoder.Default.Encode(raw));

        // Scalar parameters and shared parsers.
        // ok: csharp.log-injection
        _logger.LogInformation("Id {Id} Corr {Corr} At {When} Mode {Mode}", id, correlationId, when, mode);
        // ok: csharp.log-injection
        _logger.LogInformation("Parsed {A} {B} {C} {D} {E} {F} {G}",
            int.Parse(raw),
            long.Parse(raw),
            Guid.Parse(raw),
            DateTime.Parse(raw),
            Convert.ToInt32(raw),
            Convert.ToInt64(raw),
            Enum.Parse<LogMode>(raw));
        // ok: csharp.log-injection
        _logger.LogInformation("EnumObj {E}", Enum.Parse(typeof(LogMode), raw));

        // DI services are not request data.
        // ok: csharp.log-injection
        _logger.LogInformation("Helper {H} {K}", helper.Tag, keyed.Tag);

        // Allow-lists.
        // ok: csharp.log-injection
        _logger.LogInformation("Label {L}", EventLabels[action]);
        // ok: csharp.log-injection
        _logger.LogInformation("LabelDefault {L}", EventLabels.GetValueOrDefault(action, "unknown"));
        // ok: csharp.log-injection
        _logger.LogInformation("ActionTernary {A}", AllowedActions.Contains(action) ? action : "view");
        if (!AllowedActions.Contains(checkedAction))
        {
            return BadRequest();
        }
        // ok: csharp.log-injection
        _logger.LogInformation("ActionGuarded {A}", checkedAction);

        // Look-alikes: Math.Log and non-ILogger custom classes must never fire.
        // ok: csharp.log-injection
        var mathVal = Math.Log(id);
        // ok: csharp.log-injection
        _audit.Log(raw);
        // ok: csharp.log-injection
        _audit.LogInformation(raw);
        var logger = new CustomAuditSink();
        // ok: csharp.log-injection
        logger.Log(1, raw);

        return Ok(mathVal);
    }

    // Known limits: shared C# source block + log-specific limits.
    [HttpGet("limits")]
    public IActionResult Limits(string other, string region, string action, string twoStep, string feed, SeverityRank rank)
    {
        // todoruleid: csharp.log-injection
        _logger.LogInformation("ExprHelper {V}", QueryOf(Request));
        // todoruleid: csharp.log-injection
        _logger.LogInformation("ExprProp {V}", ActorProp);
        // todoruleid: csharp.log-injection
        _logger.LogInformation("BlockProp {V}", ChannelProp);

        if (!EventLabels.ContainsKey(other)) return BadRequest();
        other = Request.Query["again"].ToString();
        // todoruleid: csharp.log-injection
        _logger.LogInformation("Reassigned {V}", other);

        // todook: csharp.log-injection
        _logger.LogInformation("LateEnum {R}", rank);

        if (region != "eu" && region != "us")
        {
            return BadRequest();
        }
        // todook: csharp.log-injection
        _logger.LogInformation("EqualityGuard {R}", region);

        var chosen = Enumerable.Contains(AllowedActions, action) ? action : "view";
        // todook: csharp.log-injection
        _logger.LogInformation("StaticContains {A}", chosen);

        // Two-statement sequential CR+LF stripping is not tracked across statements.
        var step = twoStep.Replace("\r", "");
        step = step.Replace("\n", "");
        // todook: csharp.log-injection
        _logger.LogInformation("SequentialReplace {S}", step);

        // Chained Replace("\r", "\n").Replace("\n", " ") where the first replacement feeds the second target.
        // todook: csharp.log-injection
        _logger.LogInformation("FeedingReplace {F}", feed.Replace("\r", "\n").Replace("\n", " "));

        // PathString stored in a local variable before reading unescaped .Value (shared limit of OpenGrep and Roslyn).
        var heldPath = Request.Path;
        // todoruleid: csharp.log-injection
        _logger.LogInformation("HeldPath {P}", heldPath.Value);

        // Non-ILogger receiver named `logger` in a file importing Microsoft.Extensions.Logging (OpenGrep limit).
        var logger = new CustomAuditSink();
        // todook: csharp.log-injection
        logger.LogInformation(other);

        return Ok();
    }

    [NonAction]
    public void InternalLog(string note)
    {
        // ok: csharp.log-injection
        _logger.LogInformation("Internal {Note}", note);
    }

    private static string QueryOf(HttpRequest request) => request.Query["actor"].ToString();

    private string ActorProp => Request.Query["actor"].ToString();

    private string ChannelProp
    {
        get { return Request.Headers["X-Channel"].ToString(); }
    }
}

// Primary constructor controller (C# 12).
public class PrimaryCtorController(ILogger<PrimaryCtorController> primaryLogger) : ControllerBase
{
    public IActionResult Record(string note)
    {
        // ruleid: csharp.log-injection
        primaryLogger.LogInformation("Primary ctor {Note}", note);
        // ruleid: csharp.log-injection
        primaryLogger.Log(LogLevel.Information, "Primary ctor log {Note}", note);
        return Ok();
    }
}

// Inherited Logger property declared in another file, with `using Microsoft.Extensions.Logging;` here.
public class InheritedLoggerController : BaseLoggingController
{
    public IActionResult Record(string note)
    {
        // ruleid: csharp.log-injection
        Logger.LogInformation("Inherited logger {Note}", note);
        // ruleid: csharp.log-injection
        Logger.Log(LogLevel.Warning, "Inherited log {Note}", note);
        // ruleid: csharp.log-injection
        _logger.LogWarning("Inherited field {Note}", note);
        return Ok();
    }
}

// Mutated table is no allow-list.
public class MutableLabelsController : ControllerBase
{
    private static readonly Dictionary<string, string> Labels = new() { ["ok"] = "ok" };
    private readonly ILogger<MutableLabelsController> _logger;

    public MutableLabelsController(ILogger<MutableLabelsController> logger) => _logger = logger;

    public IActionResult Add(string key, string value)
    {
        Labels[key] = value;
        return Ok();
    }

    public IActionResult Show(string key)
    {
        // ruleid: csharp.log-injection
        _logger.LogInformation("Label {L}", Labels[key]);
        return Ok();
    }
}

// Minimal API extension class: DTO without [FromBody], same-class handler, and other-class handler.
public static class AuditEndpoints
{
    public static IEndpointRouteBuilder MapAudit(this IEndpointRouteBuilder routes)
    {
        routes.MapPost("/audit/body", (AuditPayload payload, ILogger<AuditController> logger) =>
        {
            // todoruleid: csharp.log-injection
            logger.LogInformation("Body actor {Actor}", payload.Actor);
            return Results.Ok();
        });
        routes.MapGet("/audit/same", HandleSame);
        routes.MapGet("/audit/other", OtherAuditHandlers.Handle);
        return routes;
    }

    public static IResult HandleSame(string actor, ILogger<AuditController> logger)
    {
        // ruleid: csharp.log-injection
        logger.LogInformation("Same class {Actor}", actor);
        return Results.Ok();
    }
}

public static class OtherAuditHandlers
{
    public static IResult Handle(string actor, ILogger<AuditController> logger)
    {
        // ruleid: csharp.log-injection
        logger.LogInformation("Other class {Actor}", actor);
        return Results.Ok();
    }

    public static IResult Unmapped(string actor, ILogger<AuditController> logger)
    {
        // ok: csharp.log-injection
        logger.LogInformation("Other class {Actor}", actor);
        return Results.Ok();
    }
}

public abstract class CustomBase : ControllerBase
{
}

public class IndirectController : CustomBase
{
    private readonly ILogger<IndirectController> _logger;

    public IndirectController(ILogger<IndirectController> logger) => _logger = logger;

    public IActionResult Write(string note)
    {
        // todoruleid: csharp.log-injection
        _logger.LogInformation("Indirect base {Note}", note);
        return Ok();
    }
}

// Razor Pages: [BindProperty] and On<Verb> handler.
public class AuditPageModel : PageModel
{
    private readonly ILogger<AuditPageModel> _logger;

    public AuditPageModel(ILogger<AuditPageModel> logger) => _logger = logger;

    [BindProperty]
    public string Username { get; set; } = "";

    public void OnPost()
    {
        // ruleid: csharp.log-injection
        _logger.LogInformation("Submitted {Username}", Username);
    }

    public void OnGetSearch(string filter)
    {
        // ruleid: csharp.log-injection
        _logger.LogWarning("Search {Filter}", filter);
    }
}

// Plain service: parameters are not request data.
public class BackgroundAuditService
{
    private readonly ILogger<BackgroundAuditService> _logger;

    public BackgroundAuditService(ILogger<BackgroundAuditService> logger) => _logger = logger;

    public void Record(string message)
    {
        // ok: csharp.log-injection
        _logger.LogInformation("Background {Message}", message);
    }
}

public interface ILogHelper
{
    string Tag { get; }
}

public class CustomAuditSink
{
    public void Log(string message) { }
    public void Log(int level, string message) { }
    public void LogInformation(string message) { }
}

// Readonly Regex fields overwritten in static or instance constructors are not sanitizers.
public class StaticCtorRegexController : ControllerBase
{
    private static readonly Regex OverwrittenRx = new(@"[\r\n]+");
    private readonly ILogger<StaticCtorRegexController> _logger;

    static StaticCtorRegexController()
    {
        OverwrittenRx = new Regex("a");
    }

    public StaticCtorRegexController(ILogger<StaticCtorRegexController> logger) => _logger = logger;

    public IActionResult Track(string user)
    {
        // ruleid: csharp.log-injection
        _logger.LogInformation("StaticCtorRx {U}", OverwrittenRx.Replace(user, ""));
        return Ok();
    }
}

public class InstanceCtorRegexController : ControllerBase
{
    private readonly Regex _instanceRx = new(@"[\r\n]+");
    private readonly ILogger<InstanceCtorRegexController> _logger;

    public InstanceCtorRegexController(ILogger<InstanceCtorRegexController> logger)
    {
        _logger = logger;
        _instanceRx = new Regex("a");
    }

    public IActionResult Track(string user)
    {
        // ruleid: csharp.log-injection
        _logger.LogInformation("InstanceCtorRx {U}", _instanceRx.Replace(user, ""));
        return Ok();
    }
}

public static class LogRunner
{
    public static void Run(string name, Action<string, ILogger> work) { }
}

public enum SeverityRank { Low, High }

[ApiController]
[Route("api/null-conditional")]
public class NullConditionalLogController : ControllerBase
{
    private readonly ILogger<NullConditionalLogController> _logger;

    public NullConditionalLogController(ILogger<NullConditionalLogController> logger) => _logger = logger;

    [HttpGet("read")]
    public async Task<IActionResult> Read([FromServices] IHttpContextAccessor accessor)
    {
        // ruleid: csharp.log-injection
        _logger.LogInformation("Query {Q}", HttpContext?.Request.Query["q"]);
        // ruleid: csharp.log-injection
        _logger.LogInformation("Header {H}", accessor.HttpContext?.Request.Headers["X-Actor"]);
        // ruleid: csharp.log-injection
        _logger.LogInformation("Form {F}", accessor.HttpContext?.Request?.Form["f"]);
        // ruleid: csharp.log-injection
        _logger.LogInformation("Cookie {C}", HttpContext.Request?.Cookies["c"]);
        // ruleid: csharp.log-injection
        _logger.LogInformation("Route {R}", Request?.RouteValues["slug"]);
        using var reader = new StreamReader(HttpContext?.Request.Body!);
        // ruleid: csharp.log-injection
        _logger.LogInformation("Body {B}", await reader.ReadToEndAsync());
        // ruleid: csharp.log-injection
        _logger.LogInformation("PathVal {P}", HttpContext?.Request.Path.Value);
        // ruleid: csharp.log-injection
        _logger.LogInformation("PathNullVal {P}", HttpContext?.Request?.Path.Value);
        // ruleid: csharp.log-injection
        _logger.LogInformation("PathBaseVal {B}", HttpContext?.Request.PathBase.Value);
        // ok: csharp.log-injection
        _logger.LogInformation("Path {P}", HttpContext?.Request.Path);
        // ok: csharp.log-injection
        _logger.LogInformation("PathNull {P}", HttpContext?.Request?.Path);
        // ok: csharp.log-injection
        _logger.LogInformation("PathAcc {P}", accessor.HttpContext?.Request.Path);
        // ok: csharp.log-injection
        _logger.LogInformation("PathBase {B}", HttpContext?.Request?.PathBase);
        // ok: csharp.log-injection
        _logger.LogInformation("Method {M}", HttpContext?.Request.Method);
        return Ok();
    }

    // OpenGrep 1.30 stops later taint on the non-throwing path after `?? throw` (Known limit).
    [HttpGet("null-coalescing-throw")]
    public IActionResult NullCoalescingThrow(string q, string? required)
    {
        var checkedValue = required ?? throw new ArgumentNullException(nameof(required));
        // todoruleid: csharp.log-injection
        _logger.LogInformation("Query {Q}", q);
        return Ok(checkedValue);
    }
}

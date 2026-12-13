using Fluid;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using RazorLight;
using Scriban;
using Scriban.Runtime;

var app = WebApplication.Create(args);

// Minimal APIs: route, query and form inputs into RazorLight and Scriban template source text.
app.MapGet("/render", async (string body, IRazorLightEngine razor) =>
{
    // ruleid: csharp.template-injection
    var html = await razor.CompileRenderStringAsync("welcome", body, new { User = "guest" });
    return Results.Ok(html);
});

app.MapGet("/preview/{tpl}", (string tpl, int copies) =>
{
    // ruleid: csharp.template-injection
    var rendered = Template.Parse(tpl).Render(new { Copies = copies });
    // Numbers cannot inject template directives or expressions.
    // ok: csharp.template-injection
    var safeNum = Template.Parse("Count: " + copies).Render();
    return Results.Ok(rendered);
});

app.MapPost("/liquid", async (HttpContext context) =>
{
    var form = await context.Request.ReadFormAsync();
    var source = form["template"].ToString();
    // ruleid: csharp.template-injection
    var tpl = Template.ParseLiquid(source);
    return Results.Ok(tpl.Render());
});

// A lambda given to another API is not a request handler.
Retry.Run("warmup", (string raw) =>
{
    // ok: csharp.template-injection
    Template.Parse(raw);
});

app.Run();

public record TemplateInput(string Content, string Name);
public enum ThemeKind { Light, Dark }

[ApiController]
[Route("api/[controller]")]
public class TemplatesController : ControllerBase
{
    private static readonly Dictionary<string, string> PresetTemplates = new()
    {
        ["welcome"] = "Hello {{ name }}!",
        ["receipt"] = "Order confirmed for {{ name }}",
    };
    private static readonly HashSet<string> AllowedTemplates = new() { "Hello {{ name }}", "Goodbye {{ name }}" };
    private static readonly Dictionary<string, string> MutableTemplates = new() { ["welcome"] = "Hello {{ name }}" };

    private readonly IRazorLightEngine _razor;
    private readonly RazorLightEngine _concreteRazor;

    public TemplatesController(IRazorLightEngine razor, RazorLightEngine concreteRazor)
    {
        _razor = razor;
        _concreteRazor = concreteRazor;
    }

    // RazorLight and Scriban template source sinks.
    [HttpPost("render")]
    public async Task<IActionResult> Render([FromBody] TemplateInput input, string extra)
    {
        // ruleid: csharp.template-injection
        var r1 = await _razor.CompileRenderStringAsync("k1", input.Content, new { input.Name });
        // ruleid: csharp.template-injection
        var r2 = await _concreteRazor.CompileRenderStringAsync("k2", "Hello " + extra, new { });
        var built = new RazorLightEngineBuilder().UseMemoryCachingProvider().Build();
        // ruleid: csharp.template-injection
        var r3 = await built.CompileRenderStringAsync("k3", $"Hi {extra}", new { });
        // ruleid: csharp.template-injection
        var s1 = Template.Parse(input.Content).Render(new { name = "guest" });
        // ruleid: csharp.template-injection
        var s2 = Template.Parse("Hello " + extra).Render();
        // ruleid: csharp.template-injection
        var s3 = await Scriban.Template.Parse(input.Content).RenderAsync();
        // ruleid: csharp.template-injection
        var l1 = Template.ParseLiquid(input.Content).Render(new { name = "guest" });
        // ruleid: csharp.template-injection
        var l2 = Scriban.Template.ParseLiquid($"Hi {extra}").Render();
        return Ok(r1);
    }

    // Request properties (Query, Headers, Cookies, StringBuilder, TryGetValue).
    [HttpGet("request-parts")]
    public async Task<IActionResult> RequestParts()
    {
        var sb = new StringBuilder("Hello ");
        sb.Append(Request.Query["msg"].ToString());
        // ruleid: csharp.template-injection
        await _razor.CompileRenderStringAsync("k", sb.ToString(), new { });
        // ruleid: csharp.template-injection
        Template.Parse(Request.Headers["X-Template"].ToString());
        // ruleid: csharp.template-injection
        Template.ParseLiquid(Request.Cookies["tpl"] ?? "");
        if (Request.Query.TryGetValue("body", out var bodyVal))
        {
            // ruleid: csharp.template-injection
            Template.Parse(bodyVal.ToString());
        }
        return Ok();
    }

    // Safe forms: fixed template files/strings with request data in the model/context, Fluid
    // (safe-by-default MemberAccessStrategy), scalars, constants, allow-lists, and look-alikes.
    [HttpGet("safe")]
    public async Task<IActionResult> Safe(string name, string key, string preset, string rawFluid, ThemeKind theme)
    {
        // RazorLight: fixed file template or constant template string with request data in model/key.
        // ok: csharp.template-injection
        var fileHtml = await _razor.CompileRenderAsync("Views/Welcome", new { Name = name });
        // ok: csharp.template-injection
        var strHtml = await _razor.CompileRenderStringAsync("welcome", "Hello @Model.Name", new { Name = name });
        // ok: csharp.template-injection
        var keyOnly = await _razor.CompileRenderStringAsync(key, "Hello @Model.Name", new { Name = name });

        // Scriban: constant template string with request data in model or TemplateContext.
        // ok: csharp.template-injection
        var sc1 = Template.Parse("Hello {{ name }}").Render(new { name });
        // ok: csharp.template-injection
        var sc2 = Template.ParseLiquid("Hello {{ name }}").Render(new { name });
        var scriptObject = new ScriptObject();
        scriptObject.Add("name", name);
        var ctx = new Scriban.TemplateContext();
        ctx.PushGlobal(scriptObject);
        // ok: csharp.template-injection
        var sc3 = Template.Parse("Hello {{ name }}").Render(ctx);

        // Fluid is intentionally excluded: FluidParser uses a safe-by-default allow-list MemberAccessStrategy.
        var fluidParser = new FluidParser();
        // ok: csharp.template-injection
        fluidParser.TryParse(rawFluid, out var fluidTpl, out _);
        // ok: csharp.template-injection
        var fluidParsed = fluidParser.Parse(rawFluid);

        // Look-alike parser in another class.
        // ok: csharp.template-injection
        var localParsed = CustomTemplate.Parse(name);

        // Scalars, enums, constants, and allow-lists.
        // ok: csharp.template-injection
        Template.Parse("Item #" + int.Parse(name));
        // ok: csharp.template-injection
        Template.Parse("Theme: " + theme);
        // ok: csharp.template-injection
        Template.Parse("Hello world");
        // ok: csharp.template-injection
        Template.Parse(PresetTemplates[preset]);
        // ok: csharp.template-injection
        Template.Parse(PresetTemplates.GetValueOrDefault(preset, "Hello!"));
        var chosen = AllowedTemplates.Contains(name) ? name : "Hello {{ name }}";
        // ok: csharp.template-injection
        Template.Parse(chosen);
        if (!AllowedTemplates.Contains(key)) return BadRequest();
        // ok: csharp.template-injection
        await _razor.CompileRenderStringAsync("ok", key, new { });
        return Ok(fileHtml);
    }

    // Mutated allow-list and tainted fallback must still be reported.
    [HttpPost("unsafe-table")]
    public IActionResult UnsafeTable(string key, string fallback)
    {
        MutableTemplates["custom"] = fallback;
        // ruleid: csharp.template-injection
        Template.Parse(MutableTemplates[key]);
        // ruleid: csharp.template-injection
        Template.Parse(PresetTemplates.GetValueOrDefault(key, fallback));
        return Ok();
    }

    [NonAction]
    public Template InternalParse(string source)
    {
        // ok: csharp.template-injection
        return Template.Parse(source);
    }

    // Shared source-block limits.
    [HttpGet("tried")]
    public IActionResult Tried(string other)
    {
        // todoruleid: csharp.template-injection
        Template.Parse(BodyOf(Request));
        // todoruleid: csharp.template-injection
        Template.Parse(RequestedBody);
        // todoruleid: csharp.template-injection
        Template.Parse(RequestedHeader);
        if (!PresetTemplates.ContainsKey(other)) return BadRequest();
        other = Request.Query["again"].ToString();
        // todoruleid: csharp.template-injection
        Template.Parse(other);
        return Ok();
    }

    [HttpGet("prio")]
    public IActionResult Prio(BannerKind banner, string region, string other)
    {
        // todook: csharp.template-injection
        Template.Parse("Banner: " + banner);
        if (region != "welcome" && region != "receipt")
        {
            return BadRequest();
        }
        // todook: csharp.template-injection
        Template.Parse(region);
        var chosen = Enumerable.Contains(PresetTemplates.Keys, other) ? other : "welcome";
        // todook: csharp.template-injection
        Template.Parse(chosen);
        return Ok();
    }

    private static string BodyOf(HttpRequest request) => request.Query["tpl"].ToString();
    private string RequestedBody => Request.Query["tpl"].ToString();
    private string RequestedHeader
    {
        get { return Request.Headers["X-Tpl"].ToString(); }
    }
}

public static class TemplateEndpoints
{
    public static IEndpointRouteBuilder MapTemplates(this IEndpointRouteBuilder routes)
    {
        routes.MapPost("/templates/render", (TemplateInput input) =>
        {
            // todoruleid: csharp.template-injection
            return Results.Ok(Template.Parse(input.Content).Render());
        });
        routes.MapGet("/templates/by-body", RenderBody);
        routes.MapGet("/templates/other", OtherTemplateHandlers.RenderBody);
        return routes;
    }

    public static IResult RenderBody(string body)
    {
        // ruleid: csharp.template-injection
        return Results.Ok(Template.Parse(body).Render());
    }
}

public static class OtherTemplateHandlers
{
    public static IResult RenderBody(string body)
    {
        // ruleid: csharp.template-injection
        return Results.Ok(Template.Parse(body).Render());
    }

    public static IResult Unmapped(string body)
    {
        // ok: csharp.template-injection
        return Results.Ok(Template.Parse(body).Render());
    }
}

public abstract class TemplateAppBase : ControllerBase { }

public class MailController : TemplateAppBase
{
    public IActionResult Preview(string body)
    {
        // todoruleid: csharp.template-injection
        return Ok(Template.Parse(body).Render());
    }
}

// Razor Pages: [BindProperty] and handler parameter.
public class MailTemplateModel : PageModel
{
    private readonly IRazorLightEngine _razor;
    public MailTemplateModel(IRazorLightEngine razor) => _razor = razor;

    [BindProperty]
    public string Body { get; set; } = "";

    public async Task OnPostAsync()
    {
        // ruleid: csharp.template-injection
        await _razor.CompileRenderStringAsync("mail", Body, new { });
    }

    public void OnGetPreview(string tpl)
    {
        // ruleid: csharp.template-injection
        Template.Parse(tpl);
    }
}

// A plain service: its parameters are not request data.
public class MailRenderer
{
    public string Render(string template)
    {
        // ok: csharp.template-injection
        return Template.Parse(template).Render();
    }
}

public static class CustomTemplate
{
    public static string Parse(string text) => text;
}

public enum BannerKind { Info, Alert }

public record MailModel(string Name);

// C7: RazorLight CompileRenderStringAsync<T> with explicit generic type argument.
[ApiController]
[Route("api/[controller]")]
public class GenericTemplateController : ControllerBase
{
    private readonly IRazorLightEngine _razor;
    public GenericTemplateController(IRazorLightEngine razor) => _razor = razor;

    [HttpPost("generic")]
    public async Task<IActionResult> Generic(string tpl, string name)
    {
        // ruleid: csharp.template-injection
        var a = await _razor.CompileRenderStringAsync<MailModel>("k1", tpl, new MailModel(name));
        // ruleid: csharp.template-injection
        var b = await _razor.CompileRenderStringAsync<object>("k2", tpl, new { Name = name });
        // ok: csharp.template-injection
        var c = await _razor.CompileRenderStringAsync<MailModel>("k3", "Hello @Model.Name", new MailModel(name));
        return Ok(a + b + c);
    }
}

[ApiController]
[Route("api/null-conditional")]
public class NullConditionalTemplateController : ControllerBase
{
    [HttpGet("read")]
    public async Task<IActionResult> Read([FromServices] IHttpContextAccessor accessor)
    {
        // ruleid: csharp.template-injection
        Template.Parse(HttpContext?.Request.Query["tpl"]);
        // ruleid: csharp.template-injection
        Template.Parse(accessor.HttpContext?.Request.Headers["X-Tpl"]);
        // ruleid: csharp.template-injection
        Template.Parse(accessor.HttpContext?.Request?.Form["tpl"]);
        // ruleid: csharp.template-injection
        Template.Parse(HttpContext.Request?.Cookies["tpl"]);
        // ruleid: csharp.template-injection
        Template.Parse(Request?.RouteValues["tpl"]?.ToString());
        using var reader = new StreamReader(HttpContext?.Request.Body!);
        // ruleid: csharp.template-injection
        Template.Parse(await reader.ReadToEndAsync());
        // ok: csharp.template-injection
        Template.Parse("Hello " + HttpContext?.Request.Method).Render();
        return Ok();
    }

    // OpenGrep 1.30 stops later taint on the non-throwing path after `?? throw` (Known limit).
    [HttpGet("null-coalescing-throw")]
    public IActionResult NullCoalescingThrow(string q, string? required)
    {
        var checkedValue = required ?? throw new ArgumentNullException(nameof(required));
        // todoruleid: csharp.template-injection
        Template.Parse(q);
        return Ok(checkedValue);
    }
}

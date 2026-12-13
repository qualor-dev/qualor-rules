using System.Linq;
using System.Linq.Dynamic.Core;
using System.Linq.Expressions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.CodeAnalysis.CSharp.Scripting;
using Microsoft.CodeAnalysis.Scripting;

var app = WebApplication.Create(args);

// Minimal APIs: route, query and form inputs into Roslyn Scripting and Dynamic LINQ.
app.MapGet("/eval", async (string formula) =>
{
    // ruleid: csharp.code-injection
    var res = await CSharpScript.EvaluateAsync(formula);
    return Results.Ok(res);
});

app.MapGet("/items/{sort}", (string sort, int limit, IQueryable<CatalogItem> items) =>
{
    // ruleid: csharp.code-injection
    var ordered = items.OrderBy(sort);
    // Numbers cannot inject code or dynamic expressions.
    // ok: csharp.code-injection
    var fixedExpr = items.Where("Price > " + limit);
    return Results.Ok(ordered);
});

app.MapPost("/script/run", async (HttpContext context) =>
{
    var form = await context.Request.ReadFormAsync();
    var snippet = form["code"].ToString();
    // ruleid: csharp.code-injection
    var state = await CSharpScript.RunAsync(snippet);
    return Results.Ok(state.ReturnValue);
});

// A lambda given to another API is not a request handler.
Retry.Run("warmup", (string code) =>
{
    // ok: csharp.code-injection
    CSharpScript.Create(code);
});

app.Run();

public record QueryInput(string Filter, string Sort, string Selector, string Code);
public record CatalogItem(int Id, string Name, string Category, decimal Price);
public class CalcGlobals { public string Input { get; set; } = ""; }
public enum SortKind { Name, Price }

[ApiController]
[Route("api/[controller]")]
public class FormulaController : ControllerBase
{
    private static readonly Dictionary<string, string> AllowedSorts = new()
    {
        ["name"] = "Name asc",
        ["price"] = "Price desc",
    };
    private static readonly HashSet<string> AllowedFilters = new() { "Price > 10", "Price > 50" };
    private static readonly Dictionary<string, string> MutableSorts = new() { ["name"] = "Name asc" };

    private readonly IQueryable<CatalogItem> _items;

    public FormulaController(IQueryable<CatalogItem> items) => _items = items;

    // Roslyn C# Scripting sinks.
    [HttpPost("roslyn")]
    public async Task<IActionResult> RunRoslyn([FromBody] QueryInput body, string nextStep)
    {
        // ruleid: csharp.code-injection
        var r1 = await CSharpScript.EvaluateAsync(body.Code);
        // ruleid: csharp.code-injection
        var r2 = await CSharpScript.EvaluateAsync<int>("1 + " + body.Code);
        // ruleid: csharp.code-injection
        var s1 = await CSharpScript.RunAsync(body.Code);
        // ruleid: csharp.code-injection
        var s2 = await CSharpScript.RunAsync<int>(body.Code);
        // ruleid: csharp.code-injection
        var compiled = CSharpScript.Create(body.Code);
        // ruleid: csharp.code-injection
        var typed = CSharpScript.Create<int>(body.Code);
        var baseState = await CSharpScript.RunAsync("int x = 1;");
        // ruleid: csharp.code-injection
        await baseState.ContinueWithAsync(nextStep);
        Script baseScript = CSharpScript.Create("int x = 1;");
        // ruleid: csharp.code-injection
        baseScript.ContinueWith(nextStep);
        Script<int> typedScript = CSharpScript.Create<int>("1 + 1");
        // ruleid: csharp.code-injection
        typedScript.ContinueWith(nextStep);
        // ruleid: csharp.code-injection
        CSharpScript.Create("int x = 1;").ContinueWith(nextStep);
        return Ok(r1);
    }

    // System.Linq.Dynamic.Core DynamicQueryableExtensions sinks.
    [HttpPost("dynamic-linq")]
    public IActionResult RunDynamicLinq([FromBody] QueryInput body, string pred, string order, string groupSel)
    {
        var cfg = new ParsingConfig();
        // ruleid: csharp.code-injection
        _items.Where(pred);
        // ruleid: csharp.code-injection
        _items.Where(ParsingConfig.Default, pred);
        // ruleid: csharp.code-injection
        _items.Where(cfg, pred);
        // ruleid: csharp.code-injection
        _items.Where(new ParsingConfig(), pred);
        // ruleid: csharp.code-injection
        _items.OrderBy(order);
        // ruleid: csharp.code-injection
        _items.OrderBy(order).ThenBy(body.Sort);
        // ruleid: csharp.code-injection
        _items.Select(body.Selector);
        // ruleid: csharp.code-injection
        _items.GroupBy(groupSel);
        // ruleid: csharp.code-injection
        _items.GroupBy("Category", groupSel);
        // ruleid: csharp.code-injection
        _items.Any(pred);
        // ruleid: csharp.code-injection
        _items.All(pred);
        // ruleid: csharp.code-injection
        _items.Count(pred);
        // ruleid: csharp.code-injection
        _items.LongCount(pred);
        // ruleid: csharp.code-injection
        _items.First(pred);
        // ruleid: csharp.code-injection
        _items.FirstOrDefault(pred);
        // ruleid: csharp.code-injection
        _items.Last(pred);
        // ruleid: csharp.code-injection
        _items.LastOrDefault(pred);
        // ruleid: csharp.code-injection
        _items.Single(pred);
        // ruleid: csharp.code-injection
        _items.SingleOrDefault(pred);
        // ruleid: csharp.code-injection
        _items.SkipWhile(pred);
        // ruleid: csharp.code-injection
        _items.TakeWhile(pred);
        return Ok();
    }

    // DynamicExpressionParser.ParseLambda overloads.
    [HttpGet("parse-lambda")]
    public IActionResult RunParseLambda(string expr)
    {
        var parameters = new[] { Expression.Parameter(typeof(CatalogItem), "x") };
        var cfg = ParsingConfig.Default;
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda(typeof(CatalogItem), typeof(bool), expr);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda(parameters, typeof(bool), expr);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<CatalogItem, bool>(ParsingConfig.Default, true, expr);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda(true, typeof(CatalogItem), typeof(bool), expr);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda(false, typeof(CatalogItem), typeof(bool), expr);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda(ParsingConfig.Default, typeof(CatalogItem), typeof(bool), expr);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda(cfg, typeof(CatalogItem), typeof(bool), expr);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda(ParsingConfig.Default, typeof(CatalogItem), null, expr);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda(ParsingConfig.Default, true, typeof(CatalogItem), typeof(bool), expr);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda(cfg, false, parameters, typeof(bool), expr);
        return Ok();
    }

    // Request properties (Query, Headers, Cookies, StringBuilder, TryGetValue).
    [HttpGet("request-parts")]
    public async Task<IActionResult> RequestParts()
    {
        var sb = new StringBuilder("Name == \"");
        sb.Append(Request.Query["name"].ToString()).Append("\"");
        // ruleid: csharp.code-injection
        _items.Where(sb.ToString());
        // ruleid: csharp.code-injection
        await CSharpScript.EvaluateAsync(Request.Headers["X-Expr"].ToString());
        // ruleid: csharp.code-injection
        _items.OrderBy(Request.Cookies["sort"] ?? "Name");
        if (Request.Query.TryGetValue("pred", out var predVal))
        {
            // ruleid: csharp.code-injection
            _items.Where(predVal.ToString());
        }
        return Ok();
    }

    // Safe forms: globals in Roslyn scripting, @0 parameters in Dynamic LINQ, standard typed LINQ
    // lambdas, Task.ContinueWith, constants, scalars, and allow-lists.
    [HttpGet("safe")]
    public async Task<IActionResult> Safe(string val, string tag, string sortKey, string filterExpr, SortKind kind)
    {
        // Roslyn scripting with constant code and request data in globals.
        // ok: csharp.code-injection
        await CSharpScript.EvaluateAsync("Input.Length", globals: new CalcGlobals { Input = val });
        // ok: csharp.code-injection
        await CSharpScript.EvaluateAsync<int>("Input.Length", ScriptOptions.Default, new CalcGlobals { Input = val });
        // ok: csharp.code-injection
        await CSharpScript.RunAsync("var n = Input.Length;", globals: new CalcGlobals { Input = val });
        var fixedScript = CSharpScript.Create<int>("Input.Length", globalsType: typeof(CalcGlobals));
        // ok: csharp.code-injection
        await fixedScript.RunAsync(new CalcGlobals { Input = val });

        // Dynamic LINQ with constant expressions and @0/@1 parameters.
        // ok: csharp.code-injection
        _items.Where("Name == @0", val);
        // ok: csharp.code-injection
        _items.Where("Name == @0 && Category == @1", val, tag);
        // ok: csharp.code-injection
        _items.Where(ParsingConfig.Default, "Name == @0", val);
        // ok: csharp.code-injection
        _items.FirstOrDefault("Name == @0", val);
        // ok: csharp.code-injection
        _items.SingleOrDefault("Name == @0", val);
        // ok: csharp.code-injection
        _items.Any("Name == @0", val);
        // ok: csharp.code-injection
        _items.Count("Name == @0", val);
        // ok: csharp.code-injection
        DynamicExpressionParser.ParseLambda(typeof(CatalogItem), typeof(bool), "Name == @0", val);
        // ok: csharp.code-injection
        DynamicExpressionParser.ParseLambda(typeof(CatalogItem), typeof(bool), "Name == @0 && Category == @1", val, tag);
        // ok: csharp.code-injection
        DynamicExpressionParser.ParseLambda<CatalogItem, bool>(ParsingConfig.Default, true, "Name == @0", val);
        // ok: csharp.code-injection
        DynamicExpressionParser.ParseLambda(ParsingConfig.Default, true, typeof(CatalogItem), typeof(bool), "Name == @0", val);

        // Standard typed LINQ lambdas and string.Select / Task.ContinueWith look-alikes.
        // ok: csharp.code-injection
        _items.Where(x => x.Name == val);
        // ok: csharp.code-injection
        _items.OrderBy(x => x.Name);
        // ok: csharp.code-injection
        _items.Select(x => x.Name + val);
        // ok: csharp.code-injection
        _items.FirstOrDefault(x => x.Name == val);
        // ok: csharp.code-injection
        _items.Count(x => x.Name == val);
        // ok: csharp.code-injection
        var upper = val.Select(c => char.ToUpperInvariant(c)).ToArray();
        // ok: csharp.code-injection
        await Task.CompletedTask.ContinueWith(_ => val);

        // Scalars, enums, constants, and allow-lists.
        // ok: csharp.code-injection
        _items.Where("Id == " + int.Parse(val));
        // ok: csharp.code-injection
        _items.OrderBy(kind.ToString());
        // ok: csharp.code-injection
        await CSharpScript.EvaluateAsync("1 + 2");
        // ok: csharp.code-injection
        _items.OrderBy(AllowedSorts[sortKey]);
        // ok: csharp.code-injection
        _items.OrderBy(AllowedSorts.GetValueOrDefault(sortKey, "Name asc"));
        var chosen = AllowedFilters.Contains(filterExpr) ? filterExpr : "Price > 10";
        // ok: csharp.code-injection
        _items.Where(chosen);
        if (!AllowedFilters.Contains(val)) return BadRequest();
        // ok: csharp.code-injection
        _items.Where(val);
        return Ok(upper);
    }

    // Mutated allow-list and tainted fallback must still be reported.
    [HttpPost("unsafe-table")]
    public IActionResult UnsafeTable(string key, string fallback)
    {
        MutableSorts["custom"] = fallback;
        // ruleid: csharp.code-injection
        _items.OrderBy(MutableSorts[key]);
        // ruleid: csharp.code-injection
        _items.OrderBy(AllowedSorts.GetValueOrDefault(key, fallback));
        return Ok();
    }

    [NonAction]
    public Task<object> InternalEval(string code)
    {
        // ok: csharp.code-injection
        return CSharpScript.EvaluateAsync(code);
    }

    // Shared source-block limits.
    [HttpGet("tried")]
    public IActionResult Tried(string other)
    {
        // todoruleid: csharp.code-injection
        _items.Where(ExprOf(Request));
        // todoruleid: csharp.code-injection
        _items.OrderBy(RequestedSort);
        // todoruleid: csharp.code-injection
        _items.Select(RequestedSelector);
        if (!AllowedSorts.ContainsKey(other)) return BadRequest();
        other = Request.Query["again"].ToString();
        // todoruleid: csharp.code-injection
        _items.OrderBy(other);
        return Ok();
    }

    [HttpGet("prio")]
    public IActionResult Prio(SortDirection dir, string region, string other)
    {
        // todook: csharp.code-injection
        _items.OrderBy("Name " + dir);
        if (region != "Name asc" && region != "Price desc")
        {
            return BadRequest();
        }
        // todook: csharp.code-injection
        _items.OrderBy(region);
        var chosen = Enumerable.Contains(AllowedSorts.Keys, other) ? other : "name";
        // todook: csharp.code-injection
        _items.OrderBy(chosen);
        return Ok();
    }

    private static string ExprOf(HttpRequest request) => "Name == \"" + request.Query["n"] + "\"";
    private string RequestedSort => Request.Query["sort"].ToString();
    private string RequestedSelector
    {
        get { return Request.Headers["X-Select"].ToString(); }
    }
}

public static class ScriptEndpoints
{
    public static IEndpointRouteBuilder MapScripts(this IEndpointRouteBuilder routes)
    {
        routes.MapPost("/scripts/eval", async (QueryInput input) =>
        {
            // todoruleid: csharp.code-injection
            return Results.Ok(await CSharpScript.EvaluateAsync(input.Code));
        });
        routes.MapGet("/scripts/run", RunQuery);
        routes.MapGet("/scripts/other", OtherScriptHandlers.RunQuery);
        return routes;
    }

    public static IResult RunQuery(string sort, IQueryable<CatalogItem> items)
    {
        // ruleid: csharp.code-injection
        return Results.Ok(items.OrderBy(sort));
    }
}

public static class OtherScriptHandlers
{
    public static IResult RunQuery(string sort, IQueryable<CatalogItem> items)
    {
        // ruleid: csharp.code-injection
        return Results.Ok(items.OrderBy(sort));
    }

    public static IResult Unmapped(string sort, IQueryable<CatalogItem> items)
    {
        // ok: csharp.code-injection
        return Results.Ok(items.OrderBy(sort));
    }
}

public abstract class CodeAppBase : ControllerBase { }

public class CalcController : CodeAppBase
{
    public Task<object> Compute(string code)
    {
        // todoruleid: csharp.code-injection
        return CSharpScript.EvaluateAsync(code);
    }
}

// Razor Pages: [BindProperty] and handler parameter.
public class ExpressionPageModel : PageModel
{
    private readonly IQueryable<CatalogItem> _items;
    public ExpressionPageModel(IQueryable<CatalogItem> items) => _items = items;

    [BindProperty]
    public string Formula { get; set; } = "";

    public async Task OnPostAsync()
    {
        // ruleid: csharp.code-injection
        await CSharpScript.EvaluateAsync(Formula);
    }

    public void OnGetSort(string sort)
    {
        // ruleid: csharp.code-injection
        _items.OrderBy(sort);
    }
}

// A plain service: its parameters are not request data.
public class FormulaEngine
{
    public Task<object> Evaluate(string code)
    {
        // ok: csharp.code-injection
        return CSharpScript.EvaluateAsync(code);
    }
}

public enum SortDirection { Asc, Desc }

public class RowVm
{
    public string Name { get; set; } = "";
    public string Tag { get; set; } = "";
}

public interface ICustomFilterApi
{
    object Where(string filter);
}

// C4 (LINQ lambdas), C5 (GroupBy @0 params), C6 (generic Dynamic LINQ & var/generic ContinueWith),
// I3 (GroupBy ParsingConfig, ParseLambda<T> / ParseLambda<T,R>(bool, expr) / Type var), M2 (look-alike).
[ApiController]
[Route("api/[controller]")]
public class ExtendedCodeController : ControllerBase
{
    private readonly IQueryable<CatalogItem> _items;
    private readonly Script _baseScript;
    private readonly Script<int> _typedScript;
    private readonly ScriptState _state;
    private readonly ParsingConfig _cfg;
    private readonly ICustomFilterApi _customApi;

    public ExtendedCodeController(
        IQueryable<CatalogItem> items,
        Script baseScript,
        Script<int> typedScript,
        ScriptState state,
        ParsingConfig cfg,
        ICustomFilterApi customApi)
    {
        _items = items;
        _baseScript = baseScript;
        _typedScript = typedScript;
        _state = state;
        _cfg = cfg;
        _customApi = customApi;
    }

    [HttpGet("safe-lambdas")]
    public IActionResult SafeLambdas(string val)
    {
        var arr = new[] { new CatalogItem(1, "a", "b", 1m) };
        // C4: standard typed LINQ lambdas capturing request data must not be reported.
        // ok: csharp.code-injection
        var s1 = _items.Select(x => new { x.Name, Tag = val }).ToList();
        // ok: csharp.code-injection
        var s2 = _items.Select(x => new RowVm { Name = x.Name, Tag = val }).ToList();
        // ok: csharp.code-injection
        var s3 = arr.Select(x => (x.Name, val)).ToList();
        // ok: csharp.code-injection
        var s4 = _items.Select(x => val).ToList();
        // ok: csharp.code-injection
        var s5 = arr.Where(x => { return x.Name == val; }).ToList();
        // ok: csharp.code-injection
        var s6 = _items.Where(x => string.Equals(x.Name, val)).ToList();
        // ok: csharp.code-injection
        var s7 = _items.Any(x => x.Name.StartsWith(val));
        // ok: csharp.code-injection
        var s8 = arr.Select((x, idx) => new { x.Name, val, idx }).ToList();
        // ok: csharp.code-injection
        var s9 = arr.Where<CatalogItem>(x => { return x.Name == val; }).ToList();
        // ok: csharp.code-injection
        var s9b = _items.Any<CatalogItem>(x => x.Name.StartsWith(val));
        // ok: csharp.code-injection
        var s10 = arr.Select(async x => await Task.FromResult(x.Name + val)).ToList();
        // ok: csharp.code-injection
        var s11 = arr.Select(delegate(CatalogItem x) { return new RowVm { Name = x.Name, Tag = val }; }).ToList();

        // C5: parameterized GroupBy with object[] or boxed object value for @0.
        // ok: csharp.code-injection
        var g1 = _items.GroupBy("Category == @0", new object[] { val });
        // ok: csharp.code-injection
        var g2 = _items.GroupBy("Category == @0", (object)val);
        // ok: csharp.code-injection
        var g3 = _items.GroupBy("Category == @0", new[] { val });
        // ok: csharp.code-injection
        var g4 = arr.GroupBy(x => x.Category, x => new { x.Name, val }).ToList();

        // M2: custom look-alike Where(string) in a file importing System.Linq.Dynamic.Core
        // (OpenGrep matches by method name; Roslyn binds by declaring type DynamicQueryableExtensions).
        // todook: csharp.code-injection
        var custom = _customApi.Where(val);
        return Ok(new { s1, s2, s3, s4, s5, s6, s7, s8, s9, s9b, s10, s11, g1, g2, g3, g4, custom });
    }

    [HttpPost("generic-and-var")]
    public async Task<IActionResult> GenericAndVar(string sel, string pred, string code, string grp)
    {
        // C6: explicit generic Dynamic LINQ calls and var/generic Roslyn ContinueWith.
        // ruleid: csharp.code-injection
        _items.Select<CatalogItem>(sel);
        // ruleid: csharp.code-injection
        _items.Select<CatalogItem>(ParsingConfig.Default, sel);
        // ruleid: csharp.code-injection
        _items.Select<CatalogItem>(_cfg, sel);
        // ruleid: csharp.code-injection
        _items.Where<CatalogItem>(pred);
        // ruleid: csharp.code-injection
        _items.OrderBy<CatalogItem>(pred);
        // ruleid: csharp.code-injection
        _items.FirstOrDefault<CatalogItem>(pred);

        var s = CSharpScript.Create("int x = 1;");
        // ruleid: csharp.code-injection
        s.ContinueWith(code);
        var st = CSharpScript.Create<int>("1");
        // ruleid: csharp.code-injection
        st.ContinueWith<int>(code);
        // ruleid: csharp.code-injection
        _baseScript.ContinueWith(code);
        // ruleid: csharp.code-injection
        _baseScript.ContinueWith<int>(code);
        // ruleid: csharp.code-injection
        _typedScript.ContinueWith(code);
        // ruleid: csharp.code-injection
        _typedScript.ContinueWith<int>(code);
        // ruleid: csharp.code-injection
        await _state.ContinueWithAsync<int>(code);
        // ruleid: csharp.code-injection
        CSharpScript.Create("1").ContinueWith<int>(code);

        // I3: GroupBy with ParsingConfig and additional ParseLambda overloads.
        // ruleid: csharp.code-injection
        _items.GroupBy(ParsingConfig.Default, "Category", grp);
        // ruleid: csharp.code-injection
        _items.GroupBy(_cfg, "Category", grp);
        var cfg = ParsingConfig.Default;
        // ruleid: csharp.code-injection
        _items.GroupBy(cfg, "Category", grp);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<bool>(ParsingConfig.Default, true, pred);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<CatalogItem, bool>(true, pred);
        Type rt = typeof(bool);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda(ParsingConfig.Default, typeof(CatalogItem), rt, pred);

        // M3: CSharpScript.Create(Stream).
        // ruleid: csharp.code-injection
        CSharpScript.Create(Request.Body);
        return Ok();
    }

    // R2-C1 (ParsingConfig GroupBy @0 params), R2-C2 (generic ParseLambda @0 params vs tainted expr),
    // R2-I1 (GroupBy block lambda & anonymous delegate).
    [HttpPost("round2-checks")]
    public IActionResult Round2Checks(string val, string pred)
    {
        var arr = new[] { new CatalogItem(1, "a", "b", 1m) };
        var pc = ParsingConfig.Default;

        // R2-C1: ParsingConfig GroupBy with safe constant keySelector and @0 values.
        // ok: csharp.code-injection
        var p1 = _items.GroupBy(ParsingConfig.Default, "Category == @0", new object[] { val });
        // ok: csharp.code-injection
        var p2 = _items.GroupBy(ParsingConfig.Default, "Category == @0", new[] { val });
        // ok: csharp.code-injection
        var p3 = _items.GroupBy(ParsingConfig.Default, "Category == @0", (object)val);
        // ok: csharp.code-injection
        var p4 = _items.GroupBy(pc, "Category == @0", new object[] { val });
        // ok: csharp.code-injection
        var p5 = _items.GroupBy(_cfg, "Category == @0", new object[] { val });

        // R2-I1: GroupBy with block lambda and anonymous delegate elementSelector.
        // ok: csharp.code-injection
        var l1 = arr.GroupBy(x => x.Category, x => { return new { x.Name, val }; }).ToList();
        // ok: csharp.code-injection
        var l2 = arr.GroupBy(x => x.Category, delegate(CatalogItem x) { return new RowVm { Name = x.Name, Tag = val }; }).ToList();

        // R2-C2: generic ParseLambda with safe constant expression and @0 parameter values.
        // ok: csharp.code-injection
        var e1 = DynamicExpressionParser.ParseLambda<CatalogItem, bool>(false, "Name == @0", val);
        // ok: csharp.code-injection
        var e2 = DynamicExpressionParser.ParseLambda<CatalogItem, bool>(true, "Name == @0", val);
        // ok: csharp.code-injection
        var e3 = DynamicExpressionParser.ParseLambda<CatalogItem, bool>("Name == @0", val);
        // ok: csharp.code-injection
        var e4 = DynamicExpressionParser.ParseLambda<CatalogItem, bool>(ParsingConfig.Default, "Name == @0", val);
        // ok: csharp.code-injection
        var e5 = DynamicExpressionParser.ParseLambda<bool>(false, "1 == @0", val);
        // ok: csharp.code-injection
        var e6 = DynamicExpressionParser.ParseLambda<bool>("1 == @0", val);
        // ok: csharp.code-injection
        var e7 = DynamicExpressionParser.ParseLambda<bool>(ParsingConfig.Default, "1 == @0", val);

        // R2-C2: generic ParseLambda with tainted expression strings must still report.
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<CatalogItem, bool>(pred);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<CatalogItem, bool>(false, pred);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<CatalogItem, bool>(ParsingConfig.Default, pred);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<CatalogItem, bool>(_cfg, pred);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<bool>(pred);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<bool>(false, pred);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<bool>(ParsingConfig.Default, pred);
        // ruleid: csharp.code-injection
        DynamicExpressionParser.ParseLambda<bool>(_cfg, pred);

        return Ok(new { p1, p2, p3, p4, p5, l1, l2, e1, e2, e3, e4, e5, e6, e7 });
    }
}

[ApiController]
[Route("api/null-conditional")]
public class NullConditionalCodeController : ControllerBase
{
    private readonly IQueryable<CatalogItem> _items;

    public NullConditionalCodeController(IQueryable<CatalogItem> items) => _items = items;

    [HttpGet("read")]
    public async Task<IActionResult> Read([FromServices] IHttpContextAccessor accessor)
    {
        // ruleid: csharp.code-injection
        _items.Where(HttpContext?.Request.Query["q"]!);
        // ruleid: csharp.code-injection
        await CSharpScript.EvaluateAsync(accessor.HttpContext?.Request.Headers["X-Expr"]);
        // ruleid: csharp.code-injection
        await CSharpScript.EvaluateAsync(accessor.HttpContext?.Request?.Form["f"]);
        // ruleid: csharp.code-injection
        _items.OrderBy(HttpContext.Request?.Cookies["sort"] ?? "Name");
        // ruleid: csharp.code-injection
        _items.Where(Request?.RouteValues["slug"]?.ToString()!);
        using var reader = new StreamReader(HttpContext?.Request.Body!);
        // ruleid: csharp.code-injection
        await CSharpScript.RunAsync(await reader.ReadToEndAsync());
        // ok: csharp.code-injection
        _items.Where("Name == @0", HttpContext?.Request.Method);
        return Ok();
    }

    // OpenGrep 1.30 stops later taint on the non-throwing path after `?? throw` (Known limit).
    [HttpGet("null-coalescing-throw")]
    public IActionResult NullCoalescingThrow(string q, string? required)
    {
        var checkedValue = required ?? throw new ArgumentNullException(nameof(required));
        // todoruleid: csharp.code-injection
        _items.Where(q);
        return Ok(checkedValue);
    }
}

using System.Collections.Concurrent;
using System.Reflection;
using System.Runtime.Loader;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

var app = WebApplication.Create(args);

// Minimal APIs: route, query and form inputs into type/assembly loading APIs.
app.MapGet("/plugin", (string typeName) =>
{
    // ruleid: csharp.unsafe-reflection
    var type = Type.GetType(typeName);
    return Results.Ok(type?.FullName);
});

app.MapGet("/load/{asm}", (string asm, int version) =>
{
    // ruleid: csharp.unsafe-reflection
    var loaded = Assembly.Load(asm);
    // Numbers cannot select arbitrary classes or assemblies.
    // ok: csharp.unsafe-reflection
    var fixedType = Type.GetType("MyApp.PluginV" + version);
    return Results.Ok(loaded.FullName);
});

app.MapPost("/context/load", async (HttpContext context) =>
{
    var form = await context.Request.ReadFormAsync();
    var path = form["dll"].ToString();
    // ruleid: csharp.unsafe-reflection
    var loaded = AssemblyLoadContext.Default.LoadFromAssemblyPath(path);
    return Results.Ok(loaded.FullName);
});

// A lambda given to another API is not a request handler.
ReflectionRetry.Run("warmup", (string typeName) =>
{
    // ok: csharp.unsafe-reflection
    Type.GetType(typeName);
});

app.Run();

public record PluginRequest(string AssemblyName, string TypeName, string AssemblyPath);
public enum PluginKind { Csv, Json }
public class DefaultPlugin
{
    public DefaultPlugin() { }
    public DefaultPlugin(string label) { }
}
public class CsvPlugin : DefaultPlugin { }
public class JsonPlugin : DefaultPlugin { }

[ApiController]
[Route("api/[controller]")]
public class PluginsController : ControllerBase
{
    private static readonly Dictionary<string, string> AllowedTypeNames = new()
    {
        ["csv"] = "MyApp.CsvPlugin",
        ["json"] = "MyApp.JsonPlugin",
    };
    private static readonly Dictionary<string, Type> AllowedTypes = new()
    {
        ["csv"] = typeof(CsvPlugin),
        ["json"] = typeof(JsonPlugin),
    };
    private static readonly HashSet<string> AllowedAssemblies = new() { "MyApp.Csv", "MyApp.Json" };
    private static readonly Dictionary<string, string> MutableTypeNames = new() { ["csv"] = "MyApp.CsvPlugin" };

    private readonly Assembly _pluginAssembly;
    private readonly AssemblyLoadContext _loadContext;
    private readonly ICustomTypeRegistry _registry;

    public PluginsController(Assembly pluginAssembly, AssemblyLoadContext loadContext, ICustomTypeRegistry registry)
    {
        _pluginAssembly = pluginAssembly;
        _loadContext = loadContext;
        _registry = registry;
    }

    // Type.GetType, Assembly.GetType, Assembly.CreateInstance, Assembly.Load*, AssemblyLoadContext, Activator.
    [HttpPost("resolve")]
    public IActionResult Resolve([FromBody] PluginRequest req, string asmName, string typeName)
    {
        // ruleid: csharp.unsafe-reflection
        var t1 = Type.GetType(req.TypeName);
        // Not double-reported at Activator.CreateInstance(Type) or (Type, args).
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(t1!);
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(t1!, typeName);
        // ruleid: csharp.unsafe-reflection
        var t2 = Type.GetType(typeName, throwOnError: false);
        // ruleid: csharp.unsafe-reflection
        var t3 = _pluginAssembly.GetType(typeName);
        // ruleid: csharp.unsafe-reflection
        var t4 = typeof(PluginsController).Assembly.GetType(typeName);
        // ruleid: csharp.unsafe-reflection
        var t5 = Assembly.GetExecutingAssembly().GetType(typeName);
        // ruleid: csharp.unsafe-reflection
        var t6 = Assembly.GetCallingAssembly().GetType(typeName);
        // ruleid: csharp.unsafe-reflection
        var t7 = Assembly.GetEntryAssembly()!.GetType(typeName);
        // ruleid: csharp.unsafe-reflection
        var t8 = Assembly.GetAssembly(typeof(PluginsController))!.GetType(typeName);
        var localAsm = Assembly.GetExecutingAssembly();
        // ruleid: csharp.unsafe-reflection
        var t9 = localAsm.GetType(typeName);
        var fromType = typeof(PluginsController).Assembly;
        // ruleid: csharp.unsafe-reflection
        var t10 = fromType.GetType(typeName);
        // ruleid: csharp.unsafe-reflection
        var inst1 = _pluginAssembly.CreateInstance(typeName);
        // ruleid: csharp.unsafe-reflection
        var inst2 = Assembly.GetExecutingAssembly().CreateInstance(req.TypeName);
        // ruleid: csharp.unsafe-reflection
        var a1 = Assembly.Load(req.AssemblyName);
        // ruleid: csharp.unsafe-reflection
        var a2 = Assembly.Load(new AssemblyName(asmName));
        // ruleid: csharp.unsafe-reflection
        var a3 = Assembly.LoadFrom(req.AssemblyPath);
        // ruleid: csharp.unsafe-reflection
        var a4 = Assembly.LoadFile(req.AssemblyPath);
        // ruleid: csharp.unsafe-reflection
        var a5 = Assembly.UnsafeLoadFrom(req.AssemblyPath);
        // ruleid: csharp.unsafe-reflection
        var a6 = _loadContext.LoadFromAssemblyName(new AssemblyName(asmName));
        // ruleid: csharp.unsafe-reflection
        var a7 = AssemblyLoadContext.Default.LoadFromAssemblyPath(req.AssemblyPath);
        // ruleid: csharp.unsafe-reflection
        var h1 = Activator.CreateInstance(asmName, "MyApp.DefaultPlugin");
        // ruleid: csharp.unsafe-reflection
        var h2 = Activator.CreateInstance("MyApp", typeName);
        string fixedAsm = "MyApp";
        // ruleid: csharp.unsafe-reflection
        var h3 = Activator.CreateInstance(fixedAsm, typeName);
        // ruleid: csharp.unsafe-reflection
        var h3b = Activator.CreateInstance(null, typeName);
        // ruleid: csharp.unsafe-reflection
        var h4 = Activator.CreateInstanceFrom(req.AssemblyPath, "MyApp.DefaultPlugin");
        // ruleid: csharp.unsafe-reflection
        var h5 = Activator.CreateInstanceFrom("plugins/default.dll", typeName);
        return Ok(t1?.Name);
    }

    // Request properties (Query, Headers, Cookies, StringBuilder, TryGetValue).
    [HttpGet("request-parts")]
    public IActionResult RequestParts()
    {
        var sb = new StringBuilder("MyApp.");
        sb.Append(Request.Query["name"].ToString());
        // ruleid: csharp.unsafe-reflection
        Type.GetType(sb.ToString());
        // ruleid: csharp.unsafe-reflection
        Assembly.Load(Request.Headers["X-Plugin"].ToString());
        // ruleid: csharp.unsafe-reflection
        Assembly.LoadFrom(Request.Cookies["dll"] ?? "");
        if (Request.Query.TryGetValue("cls", out var cls))
        {
            // ruleid: csharp.unsafe-reflection
            Type.GetType(cls.ToString());
        }
        return Ok();
    }

    // Safe forms: constants, fixed Type with request constructor args, static readonly allow-lists,
    // TryGetValue, enum/switch dispatch, scalars, and look-alikes.
    [HttpGet("safe")]
    public IActionResult Safe(string name, string key, string reqArg, PluginKind kind)
    {
        // Constant type and assembly names.
        // ok: csharp.unsafe-reflection
        var fixedT = Type.GetType("MyApp.DefaultPlugin");
        // ok: csharp.unsafe-reflection
        Assembly.Load("MyApp.Plugins");
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance("MyApp", "MyApp.DefaultPlugin");

        // Fixed Type with request data passed only as constructor arguments.
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(typeof(DefaultPlugin), reqArg);
        Type knownType = typeof(DefaultPlugin);
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(knownType, reqArg);

        // Static readonly allow-list tables (both string-valued and Type-valued).
        // ok: csharp.unsafe-reflection
        Type.GetType(AllowedTypeNames[key]);
        // ok: csharp.unsafe-reflection
        Type.GetType(AllowedTypeNames.GetValueOrDefault(key, "MyApp.DefaultPlugin"));
        if (AllowedTypes.TryGetValue(key, out var allowedType))
        {
            // ok: csharp.unsafe-reflection
            Activator.CreateInstance(allowedType);
            // ok: csharp.unsafe-reflection
            Activator.CreateInstance(allowedType, reqArg);
        }
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(AllowedTypes[key]);
        var chosenAsm = AllowedAssemblies.Contains(name) ? name : "MyApp.Csv";
        // ok: csharp.unsafe-reflection
        Assembly.Load(chosenAsm);
        if (!AllowedAssemblies.Contains(key)) return BadRequest();
        // ok: csharp.unsafe-reflection
        Assembly.Load(key);

        // Enum and switch expression dispatch yielding constants.
        var dispatched = name switch
        {
            "csv" => "MyApp.CsvPlugin",
            "json" => "MyApp.JsonPlugin",
            _ => "MyApp.DefaultPlugin",
        };
        // ok: csharp.unsafe-reflection
        Type.GetType(dispatched);
        // ok: csharp.unsafe-reflection
        Type.GetType("MyApp." + kind + "Plugin");
        // ok: csharp.unsafe-reflection
        Type.GetType("MyApp.Handler" + int.Parse(reqArg));

        // Object.GetType() (0 args) and unrelated look-alike methods.
        // ok: csharp.unsafe-reflection
        var runtimeType = reqArg.GetType();
        // ok: csharp.unsafe-reflection
        var looked = _registry.GetType(name);
        // ok: csharp.unsafe-reflection
        var created = _registry.CreateInstance(name);
        return Ok(runtimeType.Name);
    }

    // Mutated allow-list and tainted fallback must still be reported.
    [HttpPost("unsafe-table")]
    public IActionResult UnsafeTable(string key, string fallback)
    {
        MutableTypeNames["custom"] = fallback;
        // ruleid: csharp.unsafe-reflection
        Type.GetType(MutableTypeNames[key]);
        // ruleid: csharp.unsafe-reflection
        Type.GetType(AllowedTypeNames.GetValueOrDefault(key, fallback));
        return Ok();
    }

    [NonAction]
    public Type? InternalResolve(string name)
    {
        // ok: csharp.unsafe-reflection
        return Type.GetType(name);
    }

    // Shared source-block limits.
    [HttpGet("tried")]
    public IActionResult Tried(string other)
    {
        // todoruleid: csharp.unsafe-reflection
        Type.GetType(TypeNameOf(Request));
        // todoruleid: csharp.unsafe-reflection
        Type.GetType(RequestedType);
        // todoruleid: csharp.unsafe-reflection
        Type.GetType(RequestedHeaderType);
        if (!AllowedTypeNames.ContainsKey(other)) return BadRequest();
        other = Request.Query["again"].ToString();
        // todoruleid: csharp.unsafe-reflection
        Type.GetType(other);
        return Ok();
    }

    [HttpGet("prio")]
    public IActionResult Prio(AdapterMode mode, string region, string other)
    {
        // todook: csharp.unsafe-reflection
        Type.GetType("MyApp." + mode);
        if (region != "MyApp.Eu" && region != "MyApp.Us")
        {
            return BadRequest();
        }
        // todook: csharp.unsafe-reflection
        Type.GetType(region);
        var chosen = Enumerable.Contains(AllowedTypeNames.Keys, other) ? other : "csv";
        // todook: csharp.unsafe-reflection
        Type.GetType(chosen);
        return Ok();
    }

    private static string TypeNameOf(HttpRequest request) => request.Query["t"].ToString();
    private string RequestedType => Request.Query["type"].ToString();
    private string RequestedHeaderType
    {
        get { return Request.Headers["X-Type"].ToString(); }
    }
}

public static class PluginEndpoints
{
    public static IEndpointRouteBuilder MapPlugins(this IEndpointRouteBuilder routes)
    {
        routes.MapPost("/plugins/resolve", (PluginRequest req) =>
        {
            // todoruleid: csharp.unsafe-reflection
            return Results.Ok(Type.GetType(req.TypeName)?.FullName);
        });
        routes.MapGet("/plugins/by-name", ResolveByName);
        routes.MapGet("/plugins/other", OtherPluginHandlers.ResolveByName);
        return routes;
    }

    public static IResult ResolveByName(string typeName)
    {
        // ruleid: csharp.unsafe-reflection
        return Results.Ok(Type.GetType(typeName)?.FullName);
    }
}

public static class OtherPluginHandlers
{
    public static IResult ResolveByName(string typeName)
    {
        // ruleid: csharp.unsafe-reflection
        return Results.Ok(Type.GetType(typeName)?.FullName);
    }

    public static IResult Unmapped(string typeName)
    {
        // ok: csharp.unsafe-reflection
        return Results.Ok(Type.GetType(typeName)?.FullName);
    }
}

public abstract class ReflectionAppBase : ControllerBase { }

public class LoaderController : ReflectionAppBase
{
    public IActionResult Load(string typeName)
    {
        // todoruleid: csharp.unsafe-reflection
        return Ok(Type.GetType(typeName)?.FullName);
    }
}

// Razor Pages: [BindProperty] and handler parameter.
public class PluginLoaderModel : PageModel
{
    [BindProperty]
    public string TypeName { get; set; } = "";

    public void OnPost()
    {
        // ruleid: csharp.unsafe-reflection
        Type.GetType(TypeName);
    }

    public void OnGetLoad(string asm)
    {
        // ruleid: csharp.unsafe-reflection
        Assembly.Load(asm);
    }
}

// A plain service: its parameters are not request data.
public class TypeLookupService
{
    public Type? Lookup(string typeName)
    {
        // ok: csharp.unsafe-reflection
        return Type.GetType(typeName);
    }
}

public interface ICustomTypeRegistry
{
    object GetType(string name);
    object CreateInstance(string name);
}

public static class ReflectionRetry
{
    public static void Run(string name, Delegate action) { }
}

public enum AdapterMode { Sync, Async }

// C8 (Activator.CreateInstance non-parameter/non-literal string args) and I4 (LoadWithPartialName,
// ReflectionOnlyLoad*, AppDomain.Load/CreateInstance*, loaded.GetType/CreateInstance, ?.,
// AssemblyName.Name setter and GetAssemblyName).
[ApiController]
[Route("api/[controller]")]
public class ExtendedReflectionController : ControllerBase
{
    private readonly AppDomain _domain;
    private readonly Type _knownType;
    private readonly TypeInfo _knownTypeInfo;

    public ExtendedReflectionController(AppDomain domain, Type knownType, TypeInfo knownTypeInfo)
    {
        _domain = domain;
        _knownType = knownType;
        _knownTypeInfo = knownTypeInfo;
    }

    private static string GetFixedAsm() => "MyApp";

    [HttpPost("activator-and-appdomain")]
    public IActionResult ActivatorAndAppDomain([FromBody] PluginRequest req, string asmName, string typeName, string reqArg)
    {
        // C8: non-parameter/non-literal string arguments to Activator.CreateInstance.
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance(req.AssemblyName, "MyApp.DefaultPlugin");
        var varAsm = Request.Query["asm"].ToString();
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance(varAsm, "MyApp.DefaultPlugin");
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance("MyApp." + asmName, "MyApp.DefaultPlugin");
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance(Request.Query["asm"], "MyApp.DefaultPlugin");
        var fixedVar = GetFixedAsm();
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance(fixedVar, typeName);

        // Safe Type-first overloads with var inferred from typeof/GetType or Type/TypeInfo fields remain quiet.
        var inferredType = typeof(DefaultPlugin);
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(inferredType, reqArg);
        var runtimeObjType = reqArg.GetType();
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(runtimeObjType, reqArg);
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(_knownType, reqArg);
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(_knownTypeInfo, reqArg);
        var fixedLookup = Type.GetType("MyApp.DefaultPlugin");
        if (fixedLookup != null)
        {
            // ok: csharp.unsafe-reflection
            Activator.CreateInstance(fixedLookup, reqArg);
        }

        // I4: loaded assembly GetType/CreateInstance and null-conditional ?..
        var loaded = Assembly.Load("MyApp.Plugins");
        // ruleid: csharp.unsafe-reflection
        loaded.GetType(typeName);
        // ruleid: csharp.unsafe-reflection
        loaded.CreateInstance(typeName);
        // ruleid: csharp.unsafe-reflection
        Assembly.GetEntryAssembly()?.GetType(typeName);
        var maybeAsm = Assembly.GetEntryAssembly();
        // ruleid: csharp.unsafe-reflection
        maybeAsm?.GetType(typeName);

        // I4: LoadWithPartialName, ReflectionOnlyLoad*, AppDomain, Activator(AppDomain, ...),
        // AssemblyName.Name setter and GetAssemblyName.
#pragma warning disable CS0618
        // ruleid: csharp.unsafe-reflection
        Assembly.LoadWithPartialName(asmName);
#pragma warning restore CS0618
        // ruleid: csharp.unsafe-reflection
        Assembly.ReflectionOnlyLoad(asmName);
        // ruleid: csharp.unsafe-reflection
        Assembly.ReflectionOnlyLoadFrom(req.AssemblyPath);
        // ruleid: csharp.unsafe-reflection
        AppDomain.CurrentDomain.Load(asmName);
        // ruleid: csharp.unsafe-reflection
        _domain.Load(asmName);
        // ruleid: csharp.unsafe-reflection
        AppDomain.CurrentDomain.CreateInstance(asmName, "MyApp.DefaultPlugin");
        // ruleid: csharp.unsafe-reflection
        AppDomain.CurrentDomain.CreateInstance("MyApp", typeName);
        // ruleid: csharp.unsafe-reflection
        AppDomain.CurrentDomain.CreateInstanceAndUnwrap("MyApp", typeName);
        // ruleid: csharp.unsafe-reflection
        AppDomain.CurrentDomain.CreateInstanceFrom(req.AssemblyPath, "MyApp.DefaultPlugin");
        // ruleid: csharp.unsafe-reflection
        AppDomain.CurrentDomain.CreateInstanceFromAndUnwrap("plugins/a.dll", typeName);
        // ruleid: csharp.unsafe-reflection
        _domain.CreateInstance(asmName, "MyApp.DefaultPlugin");
        // ruleid: csharp.unsafe-reflection
        _domain.CreateInstance("MyApp", typeName);
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance(AppDomain.CurrentDomain, asmName, "MyApp.DefaultPlugin");
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance(AppDomain.CurrentDomain, "MyApp", typeName);
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance(_domain, asmName, "MyApp.DefaultPlugin");
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance(_domain, "MyApp", typeName);

        var an = new AssemblyName();
        an.Name = asmName;
        // ruleid: csharp.unsafe-reflection
        Assembly.Load(an);
        var fromFile = AssemblyName.GetAssemblyName(req.AssemblyPath);
        // ruleid: csharp.unsafe-reflection
        Assembly.Load(fromFile);
        return Ok();
    }

    private static readonly Dictionary<string, string> AllowedAsms = new() { ["csv"] = "MyApp.Csv" };
    private static readonly Dictionary<string, Type> AllowedTypeMap = new() { ["csv"] = typeof(CsvPlugin) };
    private static readonly IReadOnlyDictionary<string, Type> ReadOnlyTypeMap = new Dictionary<string, Type> { ["csv"] = typeof(CsvPlugin) };
    private static readonly IDictionary<string, Type> InterfaceTypeMap = new Dictionary<string, Type> { ["csv"] = typeof(CsvPlugin) };
    private static readonly ConcurrentDictionary<string, Type> ConcurrentTypeMap = new();

    // R2-C3 (TryGetValue scoped to Type-valued dictionaries + negated early-return/throw),
    // R2-I2 (inline obj.GetType()), R2-I3 (Type.GetType(...)! without duplicate reports).
    [HttpPost("round2-activator")]
    public IActionResult Round2Activator(string key, string typeName, string reqArg)
    {
        // R2-C3: string-valued dictionary TryGetValue + tainted typeName MUST still report!
        if (AllowedAsms.TryGetValue(key, out var asm))
        {
            // ruleid: csharp.unsafe-reflection
            Activator.CreateInstance(asm, typeName);
        }

        // R2-C3: Type-valued dictionaries (if and negated early-return/throw) stay quiet.
        if (ReadOnlyTypeMap.TryGetValue(key, out var roType))
        {
            // ok: csharp.unsafe-reflection
            Activator.CreateInstance(roType, reqArg);
        }
        if (InterfaceTypeMap.TryGetValue(key, out var ifType))
        {
            // ok: csharp.unsafe-reflection
            Activator.CreateInstance(ifType, reqArg);
        }
        if (ConcurrentTypeMap.TryGetValue(key, out var ccType))
        {
            // ok: csharp.unsafe-reflection
            Activator.CreateInstance(ccType, reqArg);
        }
        if (!AllowedTypeMap.TryGetValue(key, out var guardType1)) return BadRequest();
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(guardType1, reqArg);

        if (!AllowedTypeMap.TryGetValue(key, out var guardType2))
        {
            Console.WriteLine(key);
            return BadRequest();
        }
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(guardType2, reqArg);

        if (!AllowedTypeMap.TryGetValue(key, out var guardType3)) throw new InvalidOperationException();
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(guardType3, reqArg);

        if (!AllowedTypeMap.TryGetValue(key, out var guardType4))
        {
            Console.WriteLine(key);
            throw new InvalidOperationException();
        }
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(guardType4, reqArg);

        if (!ReadOnlyTypeMap.TryGetValue(key, out var roGuard1)) return BadRequest();
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(roGuard1, reqArg);

        if (!ReadOnlyTypeMap.TryGetValue(key, out var roGuard2)) { Console.WriteLine(key); return BadRequest(); }
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(roGuard2, reqArg);

        if (!InterfaceTypeMap.TryGetValue(key, out var ifGuard1)) return BadRequest();
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(ifGuard1, reqArg);

        if (!InterfaceTypeMap.TryGetValue(key, out var ifGuard2)) { Console.WriteLine(key); return BadRequest(); }
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(ifGuard2, reqArg);

        if (!ConcurrentTypeMap.TryGetValue(key, out var ccGuard1)) return BadRequest();
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(ccGuard1, reqArg);

        if (!ConcurrentTypeMap.TryGetValue(key, out var ccGuard2)) { Console.WriteLine(key); return BadRequest(); }
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(ccGuard2, reqArg);

        // R2-I2: inline obj.GetType() and nullable Type? variables stay quiet.
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(reqArg.GetType(), reqArg);
        Type? maybeKnown = _knownType;
        if (maybeKnown != null)
        {
            // ok: csharp.unsafe-reflection
            Activator.CreateInstance(maybeKnown, reqArg);
        }
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(maybeKnown!, reqArg);

        // R2-I3: Type.GetType(...)! reports once at Type.GetType, not again at Activator.CreateInstance.
        // ruleid: csharp.unsafe-reflection
        Type t2 = Type.GetType(typeName)!;
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(t2, reqArg);
        // ruleid: csharp.unsafe-reflection
        var t3 = Type.GetType(typeName)!;
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(t3, reqArg);
        // ruleid: csharp.unsafe-reflection
        var t4 = Type.GetType(typeName);
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(t4!, reqArg);
        // ruleid: csharp.unsafe-reflection
        Type? t5 = Type.GetType(typeName);
        if (t5 != null)
        {
            // ok: csharp.unsafe-reflection
            Activator.CreateInstance(t5, reqArg);
        }
        // ok: csharp.unsafe-reflection
        Activator.CreateInstance(t5!, reqArg);
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance(Type.GetType(typeName)!, reqArg);
        // ruleid: csharp.unsafe-reflection
        Activator.CreateInstance(Type.GetType(typeName), reqArg);
        return Ok();
    }
}

[ApiController]
[Route("api/null-conditional")]
public class NullConditionalReflectionController : ControllerBase
{
    [HttpGet("read")]
    public async Task<IActionResult> Read([FromServices] IHttpContextAccessor accessor)
    {
        // ruleid: csharp.unsafe-reflection
        Type.GetType(HttpContext?.Request.Query["t"]!);
        // ruleid: csharp.unsafe-reflection
        Type.GetType(accessor.HttpContext?.Request.Headers["X-Type"]!);
        // ruleid: csharp.unsafe-reflection
        Type.GetType(accessor.HttpContext?.Request?.Form["t"]!);
        // ruleid: csharp.unsafe-reflection
        Type.GetType(HttpContext.Request?.Cookies["t"]!);
        // ruleid: csharp.unsafe-reflection
        Type.GetType(Request?.RouteValues["t"]?.ToString()!);
        using var reader = new StreamReader(HttpContext?.Request.Body!);
        // ruleid: csharp.unsafe-reflection
        Type.GetType(await reader.ReadToEndAsync());
        // ok: csharp.unsafe-reflection
        Type.GetType("MyApp." + HttpContext?.Request.Method + "Handler");
        return Ok();
    }

    // OpenGrep 1.30 stops later taint on the non-throwing path after `?? throw` (Known limit).
    [HttpGet("null-coalescing-throw")]
    public IActionResult NullCoalescingThrow(string q, string? required)
    {
        var checkedValue = required ?? throw new ArgumentNullException(nameof(required));
        // todoruleid: csharp.unsafe-reflection
        Type.GetType(q);
        return Ok(checkedValue);
    }
}

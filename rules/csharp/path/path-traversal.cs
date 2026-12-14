// No `using System.IO;`: the qualified and the short names (File, Path, Directory) are tested
// apart (with the using, either pattern matches both).
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Primitives;

var app = WebApplication.Create(args);
const string Root = "/srv/files";

// Minimal APIs: route values and query strings in a file path.
app.MapGet("/files/{name}", (string name) =>
{
    // ruleid: csharp.path-traversal
    return Results.Text(File.ReadAllText(Path.Combine(Root, name)));
});

// ruleid: csharp.path-traversal
app.MapGet("/download", (string path) => Results.File(path, "application/octet-stream"));

// ruleid: csharp.path-traversal
app.MapGet("/raw", (string path) => Results.PhysicalFile(Path.Join(Root, path)));

// ruleid: csharp.path-traversal
app.MapGet("/typed", (string path) => TypedResults.PhysicalFile(Root + "/" + path));

app.MapPost("/notes/{name}", async (string name, HttpRequest request) =>
{
    var body = await new StreamReader(request.Body).ReadToEndAsync();
    // ruleid: csharp.path-traversal
    await File.WriteAllTextAsync($"{Root}/notes/{name}.txt", body);
    // The text written is not a path.
    // ok: csharp.path-traversal
    await File.WriteAllTextAsync(Path.Combine(Root, "notes", "latest.txt"), body);
    return Results.Ok();
});

// Uploads: the client's file name, and the safe forms the documentation shows.
app.MapPost("/upload", async (IFormFile file) =>
{
    // ruleid: csharp.path-traversal
    using var stream = new FileStream(Path.Combine(Root, file.FileName), FileMode.Create);
    await file.CopyToAsync(stream);
    // ok: csharp.path-traversal
    using var safe = File.Create(Path.Combine(Root, Path.GetRandomFileName()));
    // ok: csharp.path-traversal
    using var named = new FileStream(Path.Combine(Root, Path.GetFileName(file.FileName)), FileMode.Create);
    var bare = Path.GetFileNameWithoutExtension(file.FileName);
    // ok: csharp.path-traversal
    File.Delete(Path.Combine(Root, bare + ".tmp"));
    // ok: csharp.path-traversal
    using var kept = File.Create(Path.Combine(Root, Guid.NewGuid() + Path.GetExtension(file.FileName)));
    // ok: csharp.path-traversal
    using var qualified = File.Create(Path.Combine(Root, System.IO.Path.GetFileName(file.FileName)));
    // ok: csharp.path-traversal
    using var stem = File.Create(Path.Combine(Root, System.IO.Path.GetFileNameWithoutExtension(file.FileName) + ".bin"));
    // ok: csharp.path-traversal
    using var ext = File.Create(Path.Combine(Root, "upload" + System.IO.Path.GetExtension(file.FileName)));
    return Results.Ok();
});

// The qualified names, calls written over several lines, and File and Directory methods that only
// test for existence.
app.MapPut("/qualified", (string dir, string name) =>
{
    // ruleid: csharp.path-traversal
    var files = System.IO.Directory.GetFiles(dir);
    // ruleid: csharp.path-traversal
    System.IO.Directory.Move("/srv/inbox", dir);
    // ruleid: csharp.path-traversal
    using var stream = new System.IO.FileStream(name, FileMode.Open);
    // ruleid: csharp.path-traversal
    var info = new System.IO.FileInfo(name);
    // ruleid: csharp.path-traversal
    var folder = new System.IO.DirectoryInfo(dir);
    File.Copy(
        "/srv/template.txt",
        // ruleid: csharp.path-traversal
        name);
    Directory.CreateDirectory(
        // ruleid: csharp.path-traversal
        dir);
    using var opened = new FileStream(
        // ruleid: csharp.path-traversal
        name,
        FileMode.Open);
    var sent = Results.PhysicalFile(
        // ruleid: csharp.path-traversal
        name,
        "text/plain");
    File.WriteAllText(
        // ruleid: csharp.path-traversal
        name,
        "text");
    // ok: csharp.path-traversal
    var exists = File.Exists(name);
    // ok: csharp.path-traversal
    var dirExists = Directory.Exists(dir);
    return Results.Ok();
});

app.MapDelete("/dirs", ([FromQuery] string dir, [FromHeader(Name = "X-Target")] string target) =>
{
    // ruleid: csharp.path-traversal
    Directory.Delete(Path.Combine(Root, dir), true);
    // ruleid: csharp.path-traversal
    Directory.Move(Path.Combine(Root, "inbox"), Path.Combine(Root, target));
    // ruleid: csharp.path-traversal
    File.Copy("/srv/template.txt", target);
    return Results.Ok();
});

// A lambda given to another API is not a request handler.
Retry.Run("cleanup", (string path) =>
{
    // ok: csharp.path-traversal
    File.Delete(path);
});

app.Run();

public record ExportRequest(string Folder, string Name);
public enum Kind { Text, Image }

[ApiController]
[Route("api/[controller]")]
public class FilesController : ControllerBase
{
    private const string Storage = "/var/app/storage";
    private const string StorageRoot = "/var/app/storage/";
    private static readonly Dictionary<string, string> Reports = new() { ["daily"] = "daily.csv", ["weekly"] = "weekly.csv" };

    private readonly IFileProvider _files;
    private readonly string _root = Environment.GetEnvironmentVariable("FILES_ROOT") ?? "/var/app/storage";

    public FilesController(IFileProvider files) => _files = files;

    // Path.Combine drops the base when a later argument is rooted ("/etc/passwd").
    [HttpGet("read")]
    public IActionResult Read(string name)
    {
        var path = Path.Combine(Storage, name);
        // ruleid: csharp.path-traversal
        var text = System.IO.File.ReadAllText(path);
        // ruleid: csharp.path-traversal
        var bytes = System.IO.File.ReadAllBytes(Storage + "/" + name);
        // ruleid: csharp.path-traversal
        return PhysicalFile(path, "text/plain");
    }

    [HttpGet("open")]
    public async Task<IActionResult> Open([FromQuery] string file)
    {
        // ruleid: csharp.path-traversal
        using var reader = System.IO.File.OpenText(file);
        // ruleid: csharp.path-traversal
        var lines = await System.IO.File.ReadAllLinesAsync(file);
        // ruleid: csharp.path-traversal
        var info = new FileInfo(Path.Combine(Storage, file));
        // ruleid: csharp.path-traversal
        var folder = new DirectoryInfo(file);
        // ruleid: csharp.path-traversal
        var entries = Directory.GetFiles(Path.Combine(Storage, file));
        // ruleid: csharp.path-traversal
        foreach (var e in Directory.EnumerateFiles(file, "*.txt")) { }
        // ruleid: csharp.path-traversal
        Directory.CreateDirectory(Storage + "/" + file);
        // ruleid: csharp.path-traversal
        return this.PhysicalFile(file, "application/octet-stream");
    }

    [HttpPost("export")]
    public IActionResult Export([FromBody] ExportRequest request)
    {
        var target = Path.Combine(Storage, request.Folder, request.Name);
        // ruleid: csharp.path-traversal
        System.IO.File.AppendAllText(target, "exported");
        // ruleid: csharp.path-traversal
        System.IO.File.Move(Path.Combine(Storage, "tmp.csv"), target);
        // ruleid: csharp.path-traversal
        return new PhysicalFileResult(target, "text/csv");
    }

    // The request object.
    [HttpGet("by-header")]
    public IActionResult ByHeader()
    {
        var name = Request.Headers["X-File"].ToString();
        // ruleid: csharp.path-traversal
        var stream = new FileStream(Path.Combine(Storage, name), FileMode.Open, FileAccess.Read);
        // ruleid: csharp.path-traversal
        System.IO.File.Delete(Path.Combine(Storage, Request.Query["old"]!));
        // ruleid: csharp.path-traversal
        var cookie = System.IO.File.OpenRead(Path.Combine(Storage, HttpContext.Request.Cookies["last"]!));
        if (Request.RouteValues.TryGetValue("slug", out var slug))
        {
            // ruleid: csharp.path-traversal
            var found = System.IO.File.Exists(Path.Combine(Storage, slug!.ToString()!)) ? System.IO.File.ReadAllText(Path.Combine(Storage, slug.ToString()!)) : "";
        }
        return File(stream, "application/octet-stream");
    }

    // Checks: the full path inside the storage folder, a file name, a number, an allow-list.
    [HttpGet("checked")]
    public IActionResult Checked(string name, string id, string report, Kind kind)
    {
        var full = Path.GetFullPath(Path.Combine(Storage, name));
        if (!full.StartsWith(Storage + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            return BadRequest();
        }
        // ok: csharp.path-traversal
        var text = System.IO.File.ReadAllText(full);
        // ok: csharp.path-traversal
        var byId = System.IO.File.ReadAllText(Path.Combine(Storage, int.Parse(id) + ".txt"));
        // ok: csharp.path-traversal
        var listed = System.IO.File.ReadAllText(Path.Combine(Storage, Reports[report]));
        // ok: csharp.path-traversal
        var typed = System.IO.File.ReadAllText(Path.Combine(Storage, kind + ".txt"));
        // ok: csharp.path-traversal
        return PhysicalFile(Path.Combine(Storage, Path.GetFileName(name)), "text/plain");
    }

    [HttpGet("checked3")]
    public IActionResult Checked3(string a, string b, string c, string d)
    {
        string first;
        first = Path.GetFullPath(Path.Combine(Storage, a));
        if (!first.StartsWith(_root + "/")) return NotFound();
        // ok: csharp.path-traversal
        var one = System.IO.File.ReadAllText(first);
        var second = Path.GetFullPath(Path.Combine(Storage, b));
        if (!second.StartsWith(Storage + '/'))
        {
            throw new UnauthorizedAccessException();
        }
        // ok: csharp.path-traversal
        var two = System.IO.File.ReadAllText(second);
        var third = Path.GetFullPath(Path.Combine(Storage, c));
        if (!third.StartsWith(Storage + Path.AltDirectorySeparatorChar))
        {
            _logger.LogWarning("Refused {Path}", third);
            return NotFound();
        }
        // ok: csharp.path-traversal
        var three = System.IO.File.ReadAllText(third);
        var fourth = Path.GetFullPath(Path.Combine(Storage, d));
        if (!fourth.StartsWith(StorageRoot, StringComparison.Ordinal))
        {
            _logger.LogWarning("Refused {Path}", fourth);
            throw new UnauthorizedAccessException();
        }
        // ok: csharp.path-traversal
        var four = System.IO.File.ReadAllText(fourth);
        var fifth = Path.GetFullPath(Path.Combine(Storage, d));
        if (!fifth.StartsWith(Storage + '\\')) return NotFound();
        // ok: csharp.path-traversal
        return PhysicalFile(fifth, "text/plain");
    }

    [HttpGet("checked2")]
    public IActionResult Checked2(string name)
    {
        string resolved = Path.GetFullPath(Path.Combine(Storage, name));
        if (!resolved.StartsWith("/var/app/storage/")) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var text = System.IO.File.ReadAllText(resolved);
        // A prefix without a separator also admits a sibling folder ("/var/app/storage-old").
        var sibling = Path.GetFullPath(Path.Combine(Storage, name));
        if (!sibling.StartsWith(Storage)) throw new UnauthorizedAccessException();
        // ruleid: csharp.path-traversal
        return PhysicalFile(sibling, "text/plain");
    }

    // Inside the guard the path is the one that failed the check.
    [HttpGet("rejected")]
    public IActionResult Rejected(string name)
    {
        var full = Path.GetFullPath(Path.Combine(Storage, name));
        if (!full.StartsWith(Storage))
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(full, "rejected");
            return BadRequest();
        }
        return Ok();
    }

    // A check that does not leave the method, and a check without GetFullPath ("/srv/x/../.."
    // starts with "/srv/x").
    [HttpGet("unchecked")]
    public IActionResult Unchecked(string name, string other)
    {
        var full = Path.GetFullPath(Path.Combine(Storage, name));
        if (!full.StartsWith(Storage))
        {
            _ = Ok();
        }
        // ruleid: csharp.path-traversal
        var text = System.IO.File.ReadAllText(full);
        var joined = Path.Combine(Storage, other);
        if (!joined.StartsWith(Storage)) return BadRequest();
        // ruleid: csharp.path-traversal
        return PhysicalFile(joined, "text/plain");
    }

    // Look-alikes: a file provider (it refuses paths outside its root), a virtual file, other
    // classes' File and Delete methods, and a path that is only logged or compared.
    [HttpGet("lookalikes")]
    public IActionResult LookAlikes(string name)
    {
        // ok: csharp.path-traversal
        var fileInfo = _files.GetFileInfo(name);
        // ok: csharp.path-traversal
        var archive = _archive.Delete(name);
        // ok: csharp.path-traversal
        _logger.LogInformation("Reading {Path}", Path.Combine(Storage, name));
        // ok: csharp.path-traversal
        var same = string.Equals(Path.GetExtension(name), ".txt", StringComparison.OrdinalIgnoreCase);
        // ok: csharp.path-traversal
        return File(name, "text/plain");
    }

    // Known limits.
    [HttpGet("limits")]
    public IActionResult Limits(string name, string other)
    {
        // A StreamReader or StreamWriter given a path is not checked (its Stream overloads take
        // request bodies).
        // todoruleid: csharp.path-traversal
        using var reader = new StreamReader(Path.Combine(Storage, name));
        // A check written in the condition itself, on another variable, is not recognised.
        if (Path.GetFullPath(Path.Combine(Storage, other)).StartsWith(Storage))
        {
            // todook: csharp.path-traversal
            return PhysicalFile(Path.Combine(Storage, other), "text/plain");
        }
        return Ok();
    }

    // The result of a service given request data is taken for request data (Known limit): a
    // stored file found by an id, a file a processor of another class made.
    [HttpGet("stored/{id}")]
    public IActionResult Stored(string id)
    {
        var document = _store.Find(id);
        // todook: csharp.path-traversal
        return PhysicalFile(document.StoragePath, "application/pdf");
    }

    // A separator added by interpolation is not recognised (Known limit).
    [HttpGet("interpolated")]
    public IActionResult Interpolated(string name)
    {
        var full = Path.GetFullPath(Path.Combine(_root, name));
        if (!full.StartsWith($"{_root}{Path.DirectorySeparatorChar}")) return NotFound();
        // todook: csharp.path-traversal
        return PhysicalFile(full, "text/plain");
    }

    // Results.File with request bytes or a request stream is not a path (Known limit).
    [HttpPost("echo")]
    public IResult Echo()
    {
        // todook: csharp.path-traversal
        return Results.File(Request.Body, "application/octet-stream");
    }

    // The shared source block's limits.
    [HttpGet("tried")]
    public IActionResult Tried(string dir)
    {
        // todoruleid: csharp.path-traversal
        var a = System.IO.File.ReadAllText(PathOf(Request));
        // todoruleid: csharp.path-traversal
        var b = System.IO.File.ReadAllText(Section);
        // todoruleid: csharp.path-traversal
        var c = System.IO.File.ReadAllText(Channel);
        return Ok();
    }

    [HttpGet("prio")]
    public IActionResult Prio(Level level)
    {
        // todook: csharp.path-traversal
        return PhysicalFile(Path.Combine(Storage, level + ".txt"), "text/plain");
    }

    [HttpGet("guards")]
    public IActionResult Guards(string report, string other)
    {
        if (report != "daily" && report != "weekly")
        {
            return BadRequest();
        }
        // todook: csharp.path-traversal
        var a = System.IO.File.ReadAllText(Path.Combine(Storage, report));
        var chosen = Enumerable.Contains(Reports.Keys, other) ? other : "daily";
        // todook: csharp.path-traversal
        var b = System.IO.File.ReadAllText(Path.Combine(Storage, chosen));
        if (!Reports.ContainsKey(other)) return BadRequest();
        other = Request.Query["again"].ToString();
        // todoruleid: csharp.path-traversal
        return PhysicalFile(Path.Combine(Storage, other), "text/plain");
    }

    [NonAction]
    public string Load(string name)
    {
        // ok: csharp.path-traversal
        return System.IO.File.ReadAllText(Path.Combine(Storage, name));
    }

    private static string PathOf(HttpRequest request) => request.Query["path"].ToString();

    private string Section => Request.Headers["X-Section"].ToString();

    private string Channel
    {
        get { return Request.Query["channel"].ToString(); }
    }
}

// A Minimal API DTO bound from the body without [FromBody].
public static class ExportEndpoints
{
    public static IEndpointRouteBuilder MapExportEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapPost("/exports", (ExportRequest request) =>
        {
            // todoruleid: csharp.path-traversal
            File.WriteAllText(Path.Combine("/srv", request.Name), "x");
            return Results.Ok();
        });
        routes.MapGet("/exports/{name}", ReadExport);
        routes.MapGet("/exports/other", OtherHandlers.Read);
        return routes;
    }

    public static IResult ReadExport(string name)
    {
        // ruleid: csharp.path-traversal
        return Results.File(Path.Combine("/srv/exports", name));
    }
}

public static class OtherHandlers
{
    public static IResult Read(string name)
    {
        // ruleid: csharp.path-traversal
        return Results.File(Path.Combine("/srv/exports", name));
    }

    public static IResult Unmapped(string name)
    {
        // ok: csharp.path-traversal
        return Results.File(Path.Combine("/srv/exports", name));
    }
}

public abstract class AppBase : ControllerBase
{
}

public class ArchiveController : AppBase
{
    public IActionResult Get(string name)
    {
        // todoruleid: csharp.path-traversal
        return PhysicalFile(Path.Combine("/srv/archive", name), "application/zip");
    }
}

// Razor Pages: [BindProperty] properties and handler parameters.
public class DocumentModel : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string Document { get; set; } = "";

    public string Content { get; private set; } = "";

    public void OnGet()
    {
        // ruleid: csharp.path-traversal
        Content = System.IO.File.ReadAllText(Path.Combine("/srv/docs", Document));
    }

    public IActionResult OnGetDownload(string name)
    {
        // ruleid: csharp.path-traversal
        return PhysicalFile(Path.Combine("/srv/docs", name), "application/pdf");
    }
}

// A plain service: its parameters are not request data.
public class ReportStore
{
    public string Load(string name)
    {
        // ok: csharp.path-traversal
        return File.ReadAllText(Path.Combine("/srv/reports", name));
    }
}

public enum Level { Low, High }

[ApiController]
[Route("api/null-conditional")]
public class NullConditionalPathController : ControllerBase
{
    [HttpGet("read")]
    public async Task<IActionResult> Read([FromServices] IHttpContextAccessor accessor)
    {
        // ruleid: csharp.path-traversal
        System.IO.File.ReadAllText(Path.Combine("/srv/docs", HttpContext?.Request.Query["q"]!));
        // ruleid: csharp.path-traversal
        System.IO.File.ReadAllText(Path.Combine("/srv/docs", accessor.HttpContext?.Request.Headers["X-File"]!));
        // ruleid: csharp.path-traversal
        System.IO.File.ReadAllText(Path.Combine("/srv/docs", accessor.HttpContext?.Request?.Form["f"]!));
        // ruleid: csharp.path-traversal
        System.IO.File.ReadAllText(Path.Combine("/srv/docs", HttpContext.Request?.Cookies["c"]!));
        // ruleid: csharp.path-traversal
        System.IO.File.ReadAllText(Path.Combine("/srv/docs", Request?.RouteValues["slug"]?.ToString()!));
        using var reader = new StreamReader(HttpContext?.Request.Body!);
        // ruleid: csharp.path-traversal
        System.IO.File.ReadAllText(Path.Combine("/srv/docs", await reader.ReadToEndAsync()));
        // ok: csharp.path-traversal
        System.IO.File.ReadAllText(Path.Combine("/srv/docs", HttpContext?.Request.Method + ".txt"));
        return Ok();
    }

    // OpenGrep 1.30 stops later taint on the non-throwing path after `?? throw` (Known limit).
    [HttpGet("null-coalescing-throw")]
    public IActionResult NullCoalescingThrow(string q, string? required)
    {
        var checkedValue = required ?? throw new ArgumentNullException(nameof(required));
        // todoruleid: csharp.path-traversal
        System.IO.File.ReadAllText(Path.Combine("/srv/docs", q));
        return Ok(checkedValue);
    }
}

public interface IPrefixOptions
{
    string Root { get; }
}

// Containment checks whose prefix is chosen by the current request never guard.
[ApiController]
[Route("api/prefix-guard")]
public class RequestPrefixController : ControllerBase
{
    private readonly string _root = "/var/app/storage";

    [HttpGet("param-slashes")]
    public IActionResult ParamSlashes(string chosenRoot, string name)
    {
        var f1 = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!f1.StartsWith(chosenRoot + "/")) return BadRequest();
        // ruleid: csharp.path-traversal
        var s1 = System.IO.File.ReadAllText(f1);

        var f2 = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!f2.StartsWith(chosenRoot + "/", StringComparison.Ordinal))
        {
            return BadRequest();
        }
        // ruleid: csharp.path-traversal
        var s2 = System.IO.File.ReadAllText(f2);

        var f3 = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!f3.StartsWith(chosenRoot + '/')) throw new UnauthorizedAccessException();
        // ruleid: csharp.path-traversal
        var s3 = System.IO.File.ReadAllText(f3);

        var f4 = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!f4.StartsWith(chosenRoot + '\\')) return BadRequest();
        // ruleid: csharp.path-traversal
        var s4 = System.IO.File.ReadAllText(f4);

        var f5 = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!f5.StartsWith(chosenRoot + "\\")) return BadRequest();
        // ruleid: csharp.path-traversal
        var s5 = System.IO.File.ReadAllText(f5);

        var f6 = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!f6.StartsWith(chosenRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            HttpContext.Response.StatusCode = 403;
            return BadRequest();
        }
        // ruleid: csharp.path-traversal
        var s6 = System.IO.File.ReadAllText(f6);

        var f7 = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!f7.StartsWith(chosenRoot + Path.AltDirectorySeparatorChar))
        {
            HttpContext.Response.StatusCode = 403;
            throw new UnauthorizedAccessException();
        }
        // ruleid: csharp.path-traversal
        var s7 = System.IO.File.ReadAllText(f7);

        var f8 = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!f8.StartsWith(Path.GetFullPath(chosenRoot) + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s8 = System.IO.File.ReadAllText(f8);

        var f9 = Path.GetFullPath(Path.Combine("/var/app", chosenRoot, name));
        if (!f9.StartsWith("/var/app/" + chosenRoot + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        return PhysicalFile(f9, "text/plain");
    }

    [HttpPost("body-and-locals")]
    public IActionResult BodyAndLocals(
        [FromBody] ExportRequest req,
        string chosenRoot,
        string name,
        int tenantId,
        [FromServices] IWebHostEnvironment env,
        [FromServices] IPrefixOptions options)
    {
        var dtoFull = Path.GetFullPath(Path.Combine(req.Folder, req.Name));
        if (!dtoFull.StartsWith(req.Folder + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var d1 = System.IO.File.ReadAllText(dtoFull);

        var chosen = chosenRoot;
        var l1Full = Path.GetFullPath(Path.Combine(chosen, name));
        if (!l1Full.StartsWith(chosen + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var l1 = System.IO.File.ReadAllText(l1Full);

        string typedChosen = chosenRoot;
        var l1bFull = Path.GetFullPath(Path.Combine(typedChosen, name));
        if (!l1bFull.StartsWith(typedChosen + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var l1b = System.IO.File.ReadAllText(l1bFull);

        string separated;
        separated = Path.GetFullPath(chosenRoot);
        var l2Full = Path.GetFullPath(Path.Combine(separated, name));
        if (!l2Full.StartsWith(separated + "/")) return BadRequest();
        // ruleid: csharp.path-traversal
        var l2 = System.IO.File.ReadAllText(l2Full);

        var reassigned = _root;
        reassigned = chosenRoot;
        var l3Full = Path.GetFullPath(Path.Combine(reassigned, name));
        if (!l3Full.StartsWith(reassigned + "/")) return BadRequest();
        // ruleid: csharp.path-traversal
        var l3 = System.IO.File.ReadAllText(l3Full);

        var rawRoot = chosenRoot;
        var hop2 = Path.GetFullPath(rawRoot);
        var hop2Full = Path.GetFullPath(Path.Combine(hop2, name));
        if (!hop2Full.StartsWith(hop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var l3b = System.IO.File.ReadAllText(hop2Full);

        var reqPrefix = chosenRoot + "/";
        var l4Full = Path.GetFullPath(Path.Combine(reqPrefix, name));
        if (!l4Full.StartsWith(reqPrefix, StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var l4 = System.IO.File.ReadAllText(l4Full);

        var qFull = Path.GetFullPath(Path.Combine(Request.Query["root"]!, name));
        if (!qFull.StartsWith(Request.Query["root"] + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var q1 = System.IO.File.ReadAllText(qFull);

        var ctxQFull = Path.GetFullPath(Path.Combine(HttpContext.Request.Query["root"]!, name));
        if (!ctxQFull.StartsWith(HttpContext.Request.Query["root"] + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var q2 = System.IO.File.ReadAllText(ctxQFull);

        var localQ = Request.Query["root"].ToString();
        var lqFull = Path.GetFullPath(Path.Combine(localQ, name));
        if (!lqFull.StartsWith(localQ + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var lq = System.IO.File.ReadAllText(lqFull);

        string rLocal;
        rLocal = Request.Query["root"].ToString();
        var rlFull = Path.GetFullPath(Path.Combine(rLocal, name));
        if (!rlFull.StartsWith(rLocal + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var rl = System.IO.File.ReadAllText(rlFull);

        if (Request.Query.TryGetValue("root", out var tvRoot))
        {
            var tvFull = Path.GetFullPath(Path.Combine(tvRoot!, name));
            if (!tvFull.StartsWith(tvRoot + "/", StringComparison.Ordinal)) return BadRequest();
            // ruleid: csharp.path-traversal
            var tv = System.IO.File.ReadAllText(tvFull);
        }

        var hdrRoot = HttpContext.Request.Headers["X-Root"].ToString();
        var hFull = Path.GetFullPath(Path.Combine(hdrRoot, name));
        if (!hFull.StartsWith(hdrRoot + Path.DirectorySeparatorChar)) return BadRequest();
        // ruleid: csharp.path-traversal
        var h1 = System.IO.File.ReadAllText(hFull);

        var reqCopy = HttpContext.Request;
        var copyFull = Path.GetFullPath(Path.Combine(reqCopy.Query["dir"]!, name));
        if (!copyFull.StartsWith(reqCopy.Query["dir"] + "/")) return BadRequest();
        // ruleid: csharp.path-traversal
        var c1 = System.IO.File.ReadAllText(copyFull);

        var selfReq = Request;
        var selfFull = Path.GetFullPath(Path.Combine(selfReq.Query["dir"]!, name));
        if (!selfFull.StartsWith(selfReq.Query["dir"] + "/")) return BadRequest();
        // ruleid: csharp.path-traversal
        var c2 = System.IO.File.ReadAllText(selfFull);

        var okSelfMethod = Path.GetFullPath(Path.Combine(_root, selfReq.Method, name));
        if (!okSelfMethod.StartsWith(_root + "/" + selfReq.Method + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var okSm = System.IO.File.ReadAllText(okSelfMethod);

        // Safe server-chosen roots inside an action that reads request data (`name`).
        var safeRoot = Path.GetFullPath(_root);
        var ok1Full = Path.GetFullPath(Path.Combine(safeRoot, name));
        if (!ok1Full.StartsWith(safeRoot + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var ok1 = System.IO.File.ReadAllText(ok1Full);

        var ok2Full = Path.GetFullPath(Path.Combine(env.ContentRootPath, name));
        if (!ok2Full.StartsWith(env.ContentRootPath + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var ok2 = System.IO.File.ReadAllText(ok2Full);

        var ok3Full = Path.GetFullPath(Path.Combine(options.Root, name));
        if (!ok3Full.StartsWith(options.Root + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var ok3 = System.IO.File.ReadAllText(ok3Full);

        var tenantDir = Path.Combine(_root, tenantId.ToString());
        var ok4Full = Path.GetFullPath(Path.Combine(tenantDir, name));
        if (!ok4Full.StartsWith(tenantDir + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var ok4 = System.IO.File.ReadAllText(ok4Full);

        var okIntDirect = Path.GetFullPath(Path.Combine(_root, tenantId.ToString(), name));
        if (!okIntDirect.StartsWith(_root + "/" + tenantId + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var okId = System.IO.File.ReadAllText(okIntDirect);

        var tid1 = tenantId.ToString();
        var tid2 = Path.Combine(_root, tid1);
        var okTid2Full = Path.GetFullPath(Path.Combine(tid2, name));
        if (!okTid2Full.StartsWith(tid2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var okTid2 = System.IO.File.ReadAllText(okTid2Full);

        var methodRoot = Path.Combine(_root, Request.Method);
        var okMethodFull = Path.GetFullPath(Path.Combine(methodRoot, name));
        if (!okMethodFull.StartsWith(methodRoot + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var okMethod = System.IO.File.ReadAllText(okMethodFull);

        var okDirectMethod = Path.GetFullPath(Path.Combine(_root, Request.Method, name));
        if (!okDirectMethod.StartsWith(_root + "/" + Request.Method + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var okDm = System.IO.File.ReadAllText(okDirectMethod);

        // StartsWith without Path.GetFullPath does not guard, nor does code inside the failing branch.
        var unguarded = Path.Combine(_root, name);
        if (!unguarded.StartsWith(_root + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var ug = System.IO.File.ReadAllText(unguarded);

        var rej = Path.GetFullPath(Path.Combine(_root, name));
        if (!rej.StartsWith(_root + "/", StringComparison.Ordinal))
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(rej, "x");
            return BadRequest();
        }

        var unused = chosenRoot;
        var isolatedSafe = Path.GetFullPath(_root);
        var ok5Full = Path.GetFullPath(Path.Combine(isolatedSafe, name));
        if (!ok5Full.StartsWith(isolatedSafe + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        return PhysicalFile(ok5Full, "text/plain");
    }

    [HttpGet("variants")]
    public IActionResult Variants([FromServices] IHttpContextAccessor accessor, string chosenRoot, string name)
    {
        // Null-conditional Request.* forms directly in StartsWith prefix.
        var n1 = Path.GetFullPath(Path.Combine(Request?.Query["root"]!, name));
        if (!n1.StartsWith(Request?.Query["root"] + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s1 = System.IO.File.ReadAllText(n1);

        var n2 = Path.GetFullPath(Path.Combine(HttpContext?.Request.Query["root"]!, name));
        if (!n2.StartsWith(HttpContext?.Request.Query["root"] + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s2 = System.IO.File.ReadAllText(n2);

        var n3 = Path.GetFullPath(Path.Combine(HttpContext.Request?.Query["root"]!, name));
        if (!n3.StartsWith(HttpContext.Request?.Query["root"] + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s3 = System.IO.File.ReadAllText(n3);

        var n4 = Path.GetFullPath(Path.Combine(accessor.HttpContext?.Request?.Query["root"]!, name));
        if (!n4.StartsWith(accessor.HttpContext?.Request?.Query["root"] + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s4 = System.IO.File.ReadAllText(n4);

        // Null-conditional var $REQ = $CTX?.Request copy and $REQ?.$REQPART / $REQ[$REQKEY].
        var optReq = accessor.HttpContext?.Request;
        if (optReq != null)
        {
            var nr1 = Path.GetFullPath(Path.Combine(optReq.Query["dir"]!, name));
            if (!nr1.StartsWith(optReq.Query["dir"] + "/", StringComparison.Ordinal)) return BadRequest();
            // ruleid: csharp.path-traversal
            System.IO.File.ReadAllText(nr1);
        }

        var nr2 = Path.GetFullPath(Path.Combine(optReq?.Query["dir"] ?? "", name));
        if (!nr2.StartsWith(optReq?.Query["dir"] + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s5 = System.IO.File.ReadAllText(nr2);

        // Null-conditional 1-hop locals and $L = <... $CTX.Request.$REQPART ...>; reassignments.
        var lNull1 = Request?.Query["root"].ToString() ?? "";
        var lf1 = Path.GetFullPath(Path.Combine(lNull1, name));
        if (!lf1.StartsWith(lNull1 + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s6 = System.IO.File.ReadAllText(lf1);

        var lNull2 = accessor.HttpContext?.Request?.Headers["X-Root"].ToString() ?? "";
        var lf2 = Path.GetFullPath(Path.Combine(lNull2, name));
        if (!lf2.StartsWith(lNull2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s7 = System.IO.File.ReadAllText(lf2);

        string ctxAssigned;
        ctxAssigned = HttpContext.Request.Query["root"].ToString();
        var lf3 = Path.GetFullPath(Path.Combine(ctxAssigned, name));
        if (!lf3.StartsWith(ctxAssigned + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s8 = System.IO.File.ReadAllText(lf3);

        string optAssigned;
        optAssigned = accessor.HttpContext?.Request?.Query["root"].ToString() ?? "";
        var lf4 = Path.GetFullPath(Path.Combine(optAssigned, name));
        if (!lf4.StartsWith(optAssigned + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s9 = System.IO.File.ReadAllText(lf4);

        // Safe scalar metadata on null-conditional HttpContext?.Request stays clean.
        var okMethod = Path.GetFullPath(Path.Combine(_root, accessor.HttpContext?.Request?.Method ?? "GET", name));
        if (!okMethod.StartsWith(_root + "/" + (accessor.HttpContext?.Request?.Method ?? "GET") + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var okM = System.IO.File.ReadAllText(okMethod);

        // Known limits on request-chosen prefixes not modeled in OpenGrep (all found by the Roslyn engine).
        if (!Request.Query.TryGetValue("root", out var tvEarly)) return BadRequest();
        var tvEarlyFull = Path.GetFullPath(Path.Combine(tvEarly!, name));
        if (!tvEarlyFull.StartsWith(tvEarly + "/", StringComparison.Ordinal)) return BadRequest();
        // todoruleid: csharp.path-traversal
        var t1 = System.IO.File.ReadAllText(tvEarlyFull);

        var reqHop1 = Request.Query["root"].ToString();
        var reqHop2 = Path.GetFullPath(reqHop1);
        var reqHopFull = Path.GetFullPath(Path.Combine(reqHop2, name));
        if (!reqHopFull.StartsWith(reqHop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // todoruleid: csharp.path-traversal
        var t2 = System.IO.File.ReadAllText(reqHopFull);

        var pHop1 = chosenRoot;
        var pHop2 = pHop1;
        var pHop3 = Path.GetFullPath(pHop2);
        var pHopFull = Path.GetFullPath(Path.Combine(pHop3, name));
        if (!pHopFull.StartsWith(pHop3 + "/", StringComparison.Ordinal)) return BadRequest();
        // todoruleid: csharp.path-traversal
        var t3 = System.IO.File.ReadAllText(pHopFull);

        var helperRoot = BuildRequestRoot();
        var helperFull = Path.GetFullPath(Path.Combine(helperRoot, name));
        if (!helperFull.StartsWith(helperRoot + "/", StringComparison.Ordinal)) return BadRequest();
        // todoruleid: csharp.path-traversal
        return PhysicalFile(helperFull, "text/plain");
    }

    private string BuildRequestRoot()
    {
        return Request.Query["root"].ToString();
    }

    [NonAction]
    public IActionResult HttpRequestPrefixHelper(HttpRequest req, string name)
    {
        var full = Path.GetFullPath(Path.Combine(req.Query["root"]!, name));
        if (!full.StartsWith(req.Query["root"] + "/", StringComparison.Ordinal)) return BadRequest();
        // todoruleid: csharp.path-traversal
        return PhysicalFile(full, "text/plain");
    }

    [HttpGet("di-concrete")]
    public IActionResult DiConcrete(
        [FromServices] PrefixConfig config,
        [FromKeyedServices("archive")] PrefixConfig keyedConfig,
        Level level,
        string name)
    {
        var f1 = Path.GetFullPath(Path.Combine(config.BasePath, name));
        if (!f1.StartsWith(config.BasePath + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var a = System.IO.File.ReadAllText(f1);

        var f2 = Path.GetFullPath(Path.Combine(keyedConfig.BasePath, name));
        if (!f2.StartsWith(keyedConfig.BasePath + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var b = System.IO.File.ReadAllText(f2);

        var cfgLocal = Path.GetFullPath(config.BasePath);
        var f2b = Path.GetFullPath(Path.Combine(cfgLocal, name));
        if (!f2b.StartsWith(cfgLocal + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var b2 = System.IO.File.ReadAllText(f2b);

        var cfgHop1 = config.BasePath;
        var cfgHop2 = Path.GetFullPath(cfgHop1);
        var f2c = Path.GetFullPath(Path.Combine(cfgHop2, name));
        if (!f2c.StartsWith(cfgHop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var b3 = System.IO.File.ReadAllText(f2c);

        var keyedLocal = Path.GetFullPath(keyedConfig.BasePath);
        var fKeyed1 = Path.GetFullPath(Path.Combine(keyedLocal, name));
        if (!fKeyed1.StartsWith(keyedLocal + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var bk1 = System.IO.File.ReadAllText(fKeyed1);

        var keyedHop1 = keyedConfig.BasePath;
        var keyedHop2 = Path.GetFullPath(keyedHop1);
        var fKeyed2 = Path.GetFullPath(Path.Combine(keyedHop2, name));
        if (!fKeyed2.StartsWith(keyedHop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var bk2 = System.IO.File.ReadAllText(fKeyed2);

        var levelDir = Path.GetFullPath(Path.Combine(_root, level.ToString()));
        var f3 = Path.GetFullPath(Path.Combine(levelDir, name));
        if (!f3.StartsWith(levelDir + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var b4 = System.IO.File.ReadAllText(f3);

        var levelHop1 = level.ToString();
        var levelHop2 = Path.GetFullPath(Path.Combine(_root, levelHop1));
        var f3c = Path.GetFullPath(Path.Combine(levelHop2, name));
        if (!f3c.StartsWith(levelHop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var b4c = System.IO.File.ReadAllText(f3c);

        var f3b = Path.GetFullPath(Path.Combine(_root, level.ToString(), name));
        if (!f3b.StartsWith(_root + "/" + level + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var b5 = System.IO.File.ReadAllText(f3b);

        Retry.Run("prefix-bg", (string safeRoot) =>
        {
            var reqName = Request.Query["name"].ToString();
            var f4 = Path.GetFullPath(Path.Combine(safeRoot, reqName));
            if (!f4.StartsWith(safeRoot + "/", StringComparison.Ordinal)) return;
            // ok: csharp.path-traversal
            System.IO.File.ReadAllText(f4);

            var localSafe = Path.GetFullPath(safeRoot);
            var f5 = Path.GetFullPath(Path.Combine(localSafe, reqName));
            if (!f5.StartsWith(localSafe + "/", StringComparison.Ordinal)) return;
            // ok: csharp.path-traversal
            System.IO.File.ReadAllText(f5);
        });

        return PhysicalFile(f3b, "text/plain");
    }

    [NonAction]
    public IActionResult HelperSafeRoot(string safeRoot)
    {
        var name = Request.Query["name"].ToString();
        var full = Path.GetFullPath(Path.Combine(safeRoot, name));
        if (!full.StartsWith(safeRoot + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var s1 = System.IO.File.ReadAllText(full);

        var localSafe = Path.GetFullPath(safeRoot);
        var full2 = Path.GetFullPath(Path.Combine(localSafe, name));
        if (!full2.StartsWith(localSafe + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var s2 = System.IO.File.ReadAllText(full2);

        var hop1 = safeRoot;
        var hop2 = Path.GetFullPath(hop1);
        var full3 = Path.GetFullPath(Path.Combine(hop2, name));
        if (!full3.StartsWith(hop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        return PhysicalFile(full3, "text/plain");
    }
}

public class PrefixConfig
{
    public string BasePath { get; init; } = "/var/app/storage";
}

public class CustomBaseHelper
{
}

public class WidgetController : CustomBaseHelper
{
    public string Read(IHttpContextAccessor accessor, string safeRoot)
    {
        var name = accessor.HttpContext?.Request.Query["name"].ToString() ?? "";
        var full = Path.GetFullPath(Path.Combine(safeRoot, name));
        if (!full.StartsWith(safeRoot + "/", StringComparison.Ordinal)) return "";
        // ok: csharp.path-traversal
        var s1 = System.IO.File.ReadAllText(full);

        var localSafe = Path.GetFullPath(safeRoot);
        var full2 = Path.GetFullPath(Path.Combine(localSafe, name));
        if (!full2.StartsWith(localSafe + "/", StringComparison.Ordinal)) return "";
        // ok: csharp.path-traversal
        var s2 = System.IO.File.ReadAllText(full2);

        var h1 = safeRoot;
        var h2 = Path.GetFullPath(h1);
        var full3 = Path.GetFullPath(Path.Combine(h2, name));
        if (!full3.StartsWith(h2 + "/", StringComparison.Ordinal)) return "";
        // ok: csharp.path-traversal
        return System.IO.File.ReadAllText(full3);
    }
}

[Serializable]
public class AttributedHelper
{
    public string Read(IHttpContextAccessor accessor, string safeRoot)
    {
        var name = accessor.HttpContext?.Request.Query["name"].ToString() ?? "";
        var full = Path.GetFullPath(Path.Combine(safeRoot, name));
        if (!full.StartsWith(safeRoot + "/", StringComparison.Ordinal)) return "";
        // ok: csharp.path-traversal
        return System.IO.File.ReadAllText(full);
    }
}

[ApiController]
[Route("api/poco-prefix")]
public class AttributedPrefixHost
{
    [HttpGet("read")]
    public string Read(string chosenRoot, string name)
    {
        var full = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!full.StartsWith(chosenRoot + "/", StringComparison.Ordinal)) return "";
        // ruleid: csharp.path-traversal
        return System.IO.File.ReadAllText(full);
    }
}

public class StandalonePrefixController
{
    public string Read(string chosenRoot, string name)
    {
        var full = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!full.StartsWith(chosenRoot + "/", StringComparison.Ordinal)) return "";
        // ruleid: csharp.path-traversal
        return System.IO.File.ReadAllText(full);
    }
}

[NonController]
public class IgnoredPrefixController : ControllerBase
{
    public IActionResult Read(string safeRoot)
    {
        var name = Request.Query["name"].ToString();
        var full = Path.GetFullPath(Path.Combine(safeRoot, name));
        if (!full.StartsWith(safeRoot + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var s0 = System.IO.File.ReadAllText(full);

        var localSafe = Path.GetFullPath(safeRoot);
        var full1 = Path.GetFullPath(Path.Combine(localSafe, name));
        if (!full1.StartsWith(localSafe + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var s1 = System.IO.File.ReadAllText(full1);

        var hop1 = safeRoot;
        var hop2 = Path.GetFullPath(hop1);
        var full2 = Path.GetFullPath(Path.Combine(hop2, name));
        if (!full2.StartsWith(hop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        return PhysicalFile(full2, "text/plain");
    }
}

public static class PrefixEndpoints
{
    public static IEndpointRouteBuilder MapPrefixEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapGet("/prefix-inline", (string chosenRoot, string name) =>
        {
            var full = Path.GetFullPath(Path.Combine(chosenRoot, name));
            if (!full.StartsWith(chosenRoot + "/", StringComparison.Ordinal)) return Results.BadRequest();
            // ruleid: csharp.path-traversal
            return Results.File(full, "text/plain");
        });
        routes.MapGet("/prefix-inline-local", (string chosenRoot, string name) =>
        {
            var safeFull = Path.GetFullPath(Path.Combine("/srv/exports", name));
            if (!safeFull.StartsWith("/srv/exports/", StringComparison.Ordinal)) return Results.BadRequest();
            // ok: csharp.path-traversal
            var ok = System.IO.File.ReadAllText(safeFull);

            var localRoot = Path.GetFullPath(chosenRoot);
            var full = Path.GetFullPath(Path.Combine(localRoot, name));
            if (!full.StartsWith(localRoot + "/", StringComparison.Ordinal)) return Results.BadRequest();
            // ruleid: csharp.path-traversal
            var bad1 = System.IO.File.ReadAllText(full);

            string reassignedMinRoot;
            reassignedMinRoot = Path.GetFullPath(chosenRoot);
            var fullReassigned = Path.GetFullPath(Path.Combine(reassignedMinRoot, name));
            if (!fullReassigned.StartsWith(reassignedMinRoot + "/", StringComparison.Ordinal)) return Results.BadRequest();
            // ruleid: csharp.path-traversal
            var bad2 = System.IO.File.ReadAllText(fullReassigned);

            var mHop1 = chosenRoot;
            var mHop2 = Path.GetFullPath(mHop1);
            var fullHop = Path.GetFullPath(Path.Combine(mHop2, name));
            if (!fullHop.StartsWith(mHop2 + "/", StringComparison.Ordinal)) return Results.BadRequest();
            // todoruleid: csharp.path-traversal
            return Results.Text(ok + bad1 + bad2 + System.IO.File.ReadAllText(fullHop));
        });
        routes.MapGet("/prefix-group", ReadFromChosenRoot);
        routes.MapGet("/prefix-other", OtherPrefixHandlers.ReadFromChosenRoot);
        routes.MapGet("/prefix-di", (string name, [FromServices] PrefixConfig cfg) =>
        {
            var full = Path.GetFullPath(Path.Combine(cfg.BasePath, name));
            if (!full.StartsWith(cfg.BasePath + "/", StringComparison.Ordinal)) return Results.BadRequest();
            // ok: csharp.path-traversal
            return Results.Text(System.IO.File.ReadAllText(full));
        });
        routes.MapGet("/prefix-int/{tenantId}", (int tenantId, string name) =>
        {
            var f1 = Path.GetFullPath(Path.Combine("/srv/exports", tenantId.ToString(), name));
            if (!f1.StartsWith("/srv/exports/" + tenantId + "/", StringComparison.Ordinal)) return Results.BadRequest();
            // ok: csharp.path-traversal
            var ok1 = System.IO.File.ReadAllText(f1);

            var dir = Path.Combine("/srv/exports", tenantId.ToString());
            var f2 = Path.GetFullPath(Path.Combine(dir, name));
            if (!f2.StartsWith(dir + "/", StringComparison.Ordinal)) return Results.BadRequest();
            // ok: csharp.path-traversal
            return Results.Text(ok1 + System.IO.File.ReadAllText(f2));
        });
        return routes;
    }

    public static IResult ReadFromChosenRoot(string chosenRoot, string name)
    {
        var full = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!full.StartsWith(chosenRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return Results.BadRequest();
        // ruleid: csharp.path-traversal
        var s1 = System.IO.File.ReadAllText(full);

        var mgLocal = Path.GetFullPath(chosenRoot);
        var full2 = Path.GetFullPath(Path.Combine(mgLocal, name));
        if (!full2.StartsWith(mgLocal + "/", StringComparison.Ordinal)) return Results.BadRequest();
        // ruleid: csharp.path-traversal
        return Results.Text(s1 + System.IO.File.ReadAllText(full2));
    }

    public static IResult BoundHelper([FromQuery] string chosenRoot, [FromQuery] string name)
    {
        var full = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!full.StartsWith(chosenRoot + "/", StringComparison.Ordinal)) return Results.BadRequest();
        // ruleid: csharp.path-traversal
        var a = System.IO.File.ReadAllText(full);

        var bhLocal = Path.GetFullPath(chosenRoot);
        var full2 = Path.GetFullPath(Path.Combine(bhLocal, name));
        if (!full2.StartsWith(bhLocal + "/", StringComparison.Ordinal)) return Results.BadRequest();
        // ruleid: csharp.path-traversal
        return Results.Text(a + System.IO.File.ReadAllText(full2));
    }
}

public static class OtherPrefixHandlers
{
    public static IResult ReadFromChosenRoot(string chosenRoot, string name)
    {
        var full = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!full.StartsWith(chosenRoot + "/", StringComparison.Ordinal)) return Results.BadRequest();
        // todoruleid: csharp.path-traversal
        return Results.File(full, "text/plain");
    }
}

public class PlainHandlerHost : CustomBaseHelper
{
    public IActionResult OnGet(string safeRoot, IHttpContextAccessor accessor)
    {
        var name = accessor.HttpContext?.Request.Query["name"].ToString() ?? "";
        var full = Path.GetFullPath(Path.Combine(safeRoot, name));
        if (!full.StartsWith(safeRoot + "/", StringComparison.Ordinal)) return new BadRequestResult();
        // ok: csharp.path-traversal
        return new ContentResult { Content = System.IO.File.ReadAllText(full) };
    }
}

public class PrefixPageModel : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string ChosenRoot { get; set; } = "";

    [BindProperty(SupportsGet = true)]
    public string UninitRoot { get; set; }

    [BindProperty(SupportsGet = true)]
    public Level SafeEnumRoot { get; set; }

    [BindProperty(SupportsGet = true)]
    public int SafeFolderId { get; set; } = 1;

    public string Text { get; private set; } = "";

    public IActionResult OnGet(string name)
    {
        var full = Path.GetFullPath(Path.Combine(ChosenRoot, name));
        if (!full.StartsWith(ChosenRoot + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        Text = System.IO.File.ReadAllText(full);

        var thisFull = Path.GetFullPath(Path.Combine(this.ChosenRoot, name));
        if (!thisFull.StartsWith(this.ChosenRoot + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var sThis = System.IO.File.ReadAllText(thisFull);

        var uninitFull = Path.GetFullPath(Path.Combine(UninitRoot, name));
        if (!uninitFull.StartsWith(UninitRoot + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var sUninit = System.IO.File.ReadAllText(uninitFull);

        var thisUninitFull = Path.GetFullPath(Path.Combine(this.UninitRoot, name));
        if (!thisUninitFull.StartsWith(this.UninitRoot + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var sThisUninit = System.IO.File.ReadAllText(thisUninitFull);

        var localUninit = Path.GetFullPath(this.UninitRoot);
        var localUninitFull = Path.GetFullPath(Path.Combine(localUninit, name));
        if (!localUninitFull.StartsWith(localUninit + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var sLocalUninit = System.IO.File.ReadAllText(localUninitFull);

        string reassignedProp;
        reassignedProp = UninitRoot;
        var reFull = Path.GetFullPath(Path.Combine(reassignedProp, name));
        if (!reFull.StartsWith(reassignedProp + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var sRe = System.IO.File.ReadAllText(reFull);

        string reassignedThisProp;
        reassignedThisProp = this.UninitRoot;
        var reThisFull = Path.GetFullPath(Path.Combine(reassignedThisProp, name));
        if (!reThisFull.StartsWith(reassignedThisProp + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var sReThis = System.IO.File.ReadAllText(reThisFull);

        var bpHop1 = ChosenRoot;
        var bpHop2 = Path.GetFullPath(bpHop1);
        var bpHopFull = Path.GetFullPath(Path.Combine(bpHop2, name));
        if (!bpHopFull.StartsWith(bpHop2 + "/", StringComparison.Ordinal)) return Page();
        // todoruleid: csharp.path-traversal
        var sBpHop = System.IO.File.ReadAllText(bpHopFull);

        var localRoot = Path.GetFullPath(ChosenRoot);
        var full2 = Path.GetFullPath(Path.Combine(localRoot, name));
        if (!full2.StartsWith(localRoot + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var s2 = System.IO.File.ReadAllText(full2);

        var docOk = Path.GetFullPath(Path.Combine("/srv/docs", name));
        if (!docOk.StartsWith("/srv/docs/", StringComparison.Ordinal)) return Page();
        // ok: csharp.path-traversal
        var okText = System.IO.File.ReadAllText(docOk);

        var idFull = Path.GetFullPath(Path.Combine("/srv/docs", SafeFolderId.ToString(), name));
        if (!idFull.StartsWith("/srv/docs/" + SafeFolderId + "/", StringComparison.Ordinal)) return Page();
        // ok: csharp.path-traversal
        var okId1 = System.IO.File.ReadAllText(idFull);

        var idDir = Path.Combine("/srv/docs", SafeFolderId.ToString());
        var idFull2 = Path.GetFullPath(Path.Combine(idDir, name));
        if (!idFull2.StartsWith(idDir + "/", StringComparison.Ordinal)) return Page();
        // ok: csharp.path-traversal
        var okId2 = System.IO.File.ReadAllText(idFull2);

        var enumFull = Path.GetFullPath(Path.Combine("/srv/docs", SafeEnumRoot.ToString(), name));
        if (!enumFull.StartsWith("/srv/docs/" + SafeEnumRoot + "/", StringComparison.Ordinal)) return Page();
        // ok: csharp.path-traversal
        var okEnum1 = System.IO.File.ReadAllText(enumFull);

        var enumDir = Path.Combine("/srv/docs", SafeEnumRoot.ToString());
        var enumFull2 = Path.GetFullPath(Path.Combine(enumDir, name));
        if (!enumFull2.StartsWith(enumDir + "/", StringComparison.Ordinal)) return Page();
        // ok: csharp.path-traversal
        return Content(sThis + sUninit + sThisUninit + sLocalUninit + sRe + sReThis + sBpHop + s2 + okText + okId1 + okId2 + okEnum1 + System.IO.File.ReadAllText(enumFull2));
    }

    public IActionResult OnGetDownload(string chosenRoot, string name)
    {
        var full = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!full.StartsWith(chosenRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s1 = System.IO.File.ReadAllText(full);

        var pageLocal = Path.GetFullPath(chosenRoot);
        var fullLocal = Path.GetFullPath(Path.Combine(pageLocal, name));
        if (!fullLocal.StartsWith(pageLocal + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s2 = System.IO.File.ReadAllText(fullLocal);

        string pageReassigned;
        pageReassigned = Path.GetFullPath(chosenRoot);
        var fullRe = Path.GetFullPath(Path.Combine(pageReassigned, name));
        if (!fullRe.StartsWith(pageReassigned + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s3 = System.IO.File.ReadAllText(fullRe);

        var pageHop1 = chosenRoot;
        var pageHop2 = Path.GetFullPath(pageHop1);
        var fullHop2 = Path.GetFullPath(Path.Combine(pageHop2, name));
        if (!fullHop2.StartsWith(pageHop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        return PhysicalFile(fullHop2, "application/pdf");
    }

    public IActionResult OnGetDi(
        string name,
        [FromServices] PrefixConfig config,
        [FromKeyedServices("archive")] PrefixConfig keyedConfig,
        Level level)
    {
        var f1 = Path.GetFullPath(Path.Combine(config.BasePath, name));
        if (!f1.StartsWith(config.BasePath + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var a = System.IO.File.ReadAllText(f1);

        var l1 = Path.GetFullPath(config.BasePath);
        var f1b = Path.GetFullPath(Path.Combine(l1, name));
        if (!f1b.StartsWith(l1 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var ab = System.IO.File.ReadAllText(f1b);

        var cHop1 = config.BasePath;
        var cHop2 = Path.GetFullPath(cHop1);
        var f1c = Path.GetFullPath(Path.Combine(cHop2, name));
        if (!f1c.StartsWith(cHop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var ac = System.IO.File.ReadAllText(f1c);

        var f2 = Path.GetFullPath(Path.Combine(keyedConfig.BasePath, name));
        if (!f2.StartsWith(keyedConfig.BasePath + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var b = System.IO.File.ReadAllText(f2);

        var l2 = Path.GetFullPath(keyedConfig.BasePath);
        var f2b = Path.GetFullPath(Path.Combine(l2, name));
        if (!f2b.StartsWith(l2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var bb = System.IO.File.ReadAllText(f2b);

        var kHop1 = keyedConfig.BasePath;
        var kHop2 = Path.GetFullPath(kHop1);
        var f2c = Path.GetFullPath(Path.Combine(kHop2, name));
        if (!f2c.StartsWith(kHop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var bc = System.IO.File.ReadAllText(f2c);

        var f3 = Path.GetFullPath(Path.Combine("/srv/docs", level.ToString(), name));
        if (!f3.StartsWith("/srv/docs/" + level + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var c1 = System.IO.File.ReadAllText(f3);

        var lHop1 = level.ToString();
        var lHop2 = Path.GetFullPath(Path.Combine("/srv/docs", lHop1));
        var f3b = Path.GetFullPath(Path.Combine(lHop2, name));
        if (!f3b.StartsWith(lHop2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        return Content(a + ab + ac + b + bb + bc + c1 + System.IO.File.ReadAllText(f3b));
    }

    public IActionResult SafeHelper(string safeRoot)
    {
        var name = Request.Query["name"].ToString();
        var full = Path.GetFullPath(Path.Combine(safeRoot, name));
        if (!full.StartsWith(safeRoot + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        return PhysicalFile(full, "text/plain");
    }
}

[BindProperties]
public class BoundPrefixPageModel : PageModel
{
    public string BoundRoot { get; set; } = "";
    public string UninitBoundRoot { get; set; }
    public Level SafeBoundEnum { get; set; }

    public IActionResult OnGet(string name)
    {
        var full = Path.GetFullPath(Path.Combine(BoundRoot, name));
        if (!full.StartsWith(BoundRoot + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var s = System.IO.File.ReadAllText(full);

        var boundLocal = Path.GetFullPath(BoundRoot);
        var full2 = Path.GetFullPath(Path.Combine(boundLocal, name));
        if (!full2.StartsWith(boundLocal + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var s2 = System.IO.File.ReadAllText(full2);

        var uFull = Path.GetFullPath(Path.Combine(UninitBoundRoot, name));
        if (!uFull.StartsWith(UninitBoundRoot + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var s3 = System.IO.File.ReadAllText(uFull);

        var uThisFull = Path.GetFullPath(Path.Combine(this.UninitBoundRoot, name));
        if (!uThisFull.StartsWith(this.UninitBoundRoot + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var s4 = System.IO.File.ReadAllText(uThisFull);

        var uLocal = Path.GetFullPath(this.UninitBoundRoot);
        var uLocalFull = Path.GetFullPath(Path.Combine(uLocal, name));
        if (!uLocalFull.StartsWith(uLocal + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var s5 = System.IO.File.ReadAllText(uLocalFull);

        string uReassigned;
        uReassigned = UninitBoundRoot;
        var uReFull = Path.GetFullPath(Path.Combine(uReassigned, name));
        if (!uReFull.StartsWith(uReassigned + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        var s6 = System.IO.File.ReadAllText(uReFull);

        var eFull = Path.GetFullPath(Path.Combine("/srv/docs", SafeBoundEnum.ToString(), name));
        if (!eFull.StartsWith("/srv/docs/" + SafeBoundEnum + "/", StringComparison.Ordinal)) return Page();
        // ok: csharp.path-traversal
        var okE1 = System.IO.File.ReadAllText(eFull);

        var eDir = Path.Combine("/srv/docs", SafeBoundEnum.ToString());
        var eLocalFull = Path.GetFullPath(Path.Combine(eDir, name));
        if (!eLocalFull.StartsWith(eDir + "/", StringComparison.Ordinal)) return Page();
        // ok: csharp.path-traversal
        return Content(s + s2 + s3 + s4 + s5 + s6 + okE1 + System.IO.File.ReadAllText(eLocalFull));
    }
}

public class PrefixStore
{
    public string Read(string safeRoot, string name)
    {
        var full = Path.GetFullPath(Path.Combine(safeRoot, name));
        if (!full.StartsWith(safeRoot + "/", StringComparison.Ordinal)) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        return System.IO.File.ReadAllText(full);
    }
}

[ApiController]
[Route("api/prefix-extra")]
public class ExtraPrefixVariantsController : ControllerBase
{
    [HttpGet("local-null-forms")]
    public IActionResult LocalNullForms([FromServices] IHttpContextAccessor accessor, string name)
    {
        var v1 = accessor.HttpContext?.Request.Query["root"].ToString() ?? "";
        var f1 = Path.GetFullPath(Path.Combine(v1, name));
        if (!f1.StartsWith(v1 + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s1 = System.IO.File.ReadAllText(f1);

        var v2 = HttpContext.Request?.Query["root"].ToString() ?? "";
        var f2 = Path.GetFullPath(Path.Combine(v2, name));
        if (!f2.StartsWith(v2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s2 = System.IO.File.ReadAllText(f2);

        string a1;
        a1 = Request?.Query["root"].ToString() ?? "";
        var fa1 = Path.GetFullPath(Path.Combine(a1, name));
        if (!fa1.StartsWith(a1 + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s3 = System.IO.File.ReadAllText(fa1);

        string a2;
        a2 = accessor.HttpContext?.Request.Query["root"].ToString() ?? "";
        var fa2 = Path.GetFullPath(Path.Combine(a2, name));
        if (!fa2.StartsWith(a2 + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s4 = System.IO.File.ReadAllText(fa2);

        string a3;
        a3 = HttpContext.Request?.Query["root"].ToString() ?? "";
        var fa3 = Path.GetFullPath(Path.Combine(a3, name));
        if (!fa3.StartsWith(a3 + "/", StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        var s5 = System.IO.File.ReadAllText(fa3);

        if (HttpContext.Request.Query.TryGetValue("root", out var ctxTv))
        {
            var ftv = Path.GetFullPath(Path.Combine(ctxTv!, name));
            if (!ftv.StartsWith(ctxTv + "/", StringComparison.Ordinal)) return BadRequest();
            // ruleid: csharp.path-traversal
            return PhysicalFile(ftv, "text/plain");
        }

        return Content(s1 + s2 + s3 + s4 + s5);
    }
}

[ApiController]
[Route("api/guard-is-false-or")]
public class GuardIsFalseOrController : ControllerBase
{
    private const string Storage = "/var/app/storage";

    [HttpGet("ok")]
    public IActionResult SafeVariants(string name, bool flag, string tag)
    {
        var f1 = Path.GetFullPath(Path.Combine(Storage, name));
        if (f1.StartsWith(Storage + "/", StringComparison.Ordinal) is false) return BadRequest();
        // ok: csharp.path-traversal
        var s1 = System.IO.File.ReadAllText(f1);

        var f2 = Path.GetFullPath(Path.Combine(Storage, name));
        if (f2.StartsWith(Storage + "/", StringComparison.Ordinal) is false || flag) return BadRequest();
        // ok: csharp.path-traversal
        var s2 = System.IO.File.ReadAllText(f2);

        var f3 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || f3.StartsWith(Storage + "/", StringComparison.Ordinal) is false) return BadRequest();
        // ok: csharp.path-traversal
        var s3 = System.IO.File.ReadAllText(f3);

        var f4 = Path.GetFullPath(Path.Combine(Storage, name));
        if (!f4.StartsWith(Storage + "/", StringComparison.Ordinal) || flag) return BadRequest();
        // ok: csharp.path-traversal
        var s4 = System.IO.File.ReadAllText(f4);

        var f5 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || !f5.StartsWith(Storage + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var s5 = System.IO.File.ReadAllText(f5);

        var f6 = Path.GetFullPath(Path.Combine(Storage, name));
        if (f6.StartsWith(Storage + "/", StringComparison.Ordinal) is not true || !string.IsNullOrEmpty(tag))
            throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s6 = System.IO.File.ReadAllText(f6);

        var f7 = Path.GetFullPath(Path.Combine(Storage, name));
        if (f7.StartsWith(Storage + Path.DirectorySeparatorChar, StringComparison.Ordinal) is false || tag == null)
        {
            _ = Ok();
            return BadRequest();
        }
        // ok: csharp.path-traversal
        var s7 = System.IO.File.ReadAllText(f7);

        var f8 = Path.GetFullPath(Path.Combine(Storage, name));
        if (f8.StartsWith(Storage + "/", StringComparison.Ordinal) is not true)
        {
            _ = Ok();
            throw new UnauthorizedAccessException();
        }
        // ok: csharp.path-traversal
        var s8 = System.IO.File.ReadAllText(f8);

        var f9 = Path.GetFullPath(Path.Combine(Storage, name));
        if (f9.StartsWith(Storage + "/") == false || flag) return BadRequest();
        // ok: csharp.path-traversal
        var s9 = System.IO.File.ReadAllText(f9);

        var f10 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || f10.StartsWith(Storage + "/", StringComparison.Ordinal) != true) return BadRequest();
        // ok: csharp.path-traversal
        var s10 = System.IO.File.ReadAllText(f10);

        var f11 = Path.GetFullPath(Path.Combine(Storage, name));
        if ((f11.StartsWith(Storage + "/", StringComparison.Ordinal) is false) || flag) return BadRequest();
        // ok: csharp.path-traversal
        var s11 = System.IO.File.ReadAllText(f11);

        var f12 = Path.GetFullPath(Path.Combine(Storage, name));
        if ((f12.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) || flag) return BadRequest();
        // ok: csharp.path-traversal
        var s12 = System.IO.File.ReadAllText(f12);

        var f13 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || f13.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) return BadRequest();
        // ok: csharp.path-traversal
        var s13 = System.IO.File.ReadAllText(f13);

        var f14 = Path.GetFullPath(Path.Combine(Storage, name));
        if (f14.StartsWith(Storage + "/", StringComparison.Ordinal) == false) return BadRequest();
        // ok: csharp.path-traversal
        var s14 = System.IO.File.ReadAllText(f14);

        var f15 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || f15.StartsWith(Storage + "/", StringComparison.Ordinal) == false) return BadRequest();
        // ok: csharp.path-traversal
        var s15 = System.IO.File.ReadAllText(f15);

        var f16 = Path.GetFullPath(Path.Combine(Storage, name));
        if (f16.StartsWith(Storage + "/", StringComparison.Ordinal) != true) return BadRequest();
        // ok: csharp.path-traversal
        var s16 = System.IO.File.ReadAllText(f16);

        var f17 = Path.GetFullPath(Path.Combine(Storage, name));
        if (f17.StartsWith(Storage + "/", StringComparison.Ordinal) != true || flag) return BadRequest();
        // ok: csharp.path-traversal
        return Content(s1 + s2 + s3 + s4 + s5 + s6 + s7 + s8 + s9 + s10 + s11 + s12 + s13 + s14 + s15 + s16 + System.IO.File.ReadAllText(f17));
    }

    [HttpGet("unsafe")]
    public IActionResult UnsafeVariants(string name, string chosenRoot, bool flag)
    {
        var andLeft = Path.GetFullPath(Path.Combine(Storage, name));
        if (andLeft.StartsWith(Storage + "/", StringComparison.Ordinal) is false && flag) return BadRequest();
        // ruleid: csharp.path-traversal
        var u1 = System.IO.File.ReadAllText(andLeft);

        var andRight = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag && andRight.StartsWith(Storage + "/", StringComparison.Ordinal) is false) return BadRequest();
        // ruleid: csharp.path-traversal
        var u2 = System.IO.File.ReadAllText(andRight);

        var bangAnd = Path.GetFullPath(Path.Combine(Storage, name));
        if (!bangAnd.StartsWith(Storage + "/", StringComparison.Ordinal) && flag) return BadRequest();
        // ruleid: csharp.path-traversal
        var u3 = System.IO.File.ReadAllText(bangAnd);

        var inBranch = Path.GetFullPath(Path.Combine(Storage, name));
        if (inBranch.StartsWith(Storage + "/", StringComparison.Ordinal) is false || flag)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(inBranch, "denied");
            return BadRequest();
        }

        var inOrBranch = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || inOrBranch.StartsWith(Storage + "/", StringComparison.Ordinal) is false)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(inOrBranch, "denied");
            return BadRequest();
        }

        var noSep = Path.GetFullPath(Path.Combine(Storage, name));
        if (noSep.StartsWith(Storage, StringComparison.Ordinal) is false || flag) return BadRequest();
        // ruleid: csharp.path-traversal
        var u4 = System.IO.File.ReadAllText(noSep);

        var noFull = Path.Combine(Storage, name);
        if (noFull.StartsWith(Storage + "/", StringComparison.Ordinal) is false || flag) return BadRequest();
        // ruleid: csharp.path-traversal
        var u5 = System.IO.File.ReadAllText(noFull);

        var noLeave = Path.GetFullPath(Path.Combine(Storage, name));
        if (noLeave.StartsWith(Storage + "/", StringComparison.Ordinal) is false || flag)
        {
            _ = Ok();
        }
        // ruleid: csharp.path-traversal
        var u6 = System.IO.File.ReadAllText(noLeave);

        var reqPrefix = Path.GetFullPath(Path.Combine(Request.Query["root"]!, name));
        if (reqPrefix.StartsWith(Request.Query["root"] + "/", StringComparison.Ordinal) is false || flag) return BadRequest();
        // ruleid: csharp.path-traversal
        var u7 = System.IO.File.ReadAllText(reqPrefix);

        var localReq = Request.Query["root"].ToString();
        var localReqFull = Path.GetFullPath(Path.Combine(localReq, name));
        if (flag || localReqFull.StartsWith(localReq + "/", StringComparison.Ordinal) is false) return BadRequest();
        // ruleid: csharp.path-traversal
        var u8 = System.IO.File.ReadAllText(localReqFull);

        var paramPrefix = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (paramPrefix.StartsWith(chosenRoot + "/", StringComparison.Ordinal) is false || flag) return BadRequest();
        // ruleid: csharp.path-traversal
        var u9 = System.IO.File.ReadAllText(paramPrefix);

        var localParam = Path.GetFullPath(chosenRoot);
        var localParamFull = Path.GetFullPath(Path.Combine(localParam, name));
        if (!localParamFull.StartsWith(localParam + "/", StringComparison.Ordinal) || flag) return BadRequest();
        // ruleid: csharp.path-traversal
        var u10 = System.IO.File.ReadAllText(localParamFull);

        var andNotTrue = Path.GetFullPath(Path.Combine(Storage, name));
        if (andNotTrue.StartsWith(Storage + "/", StringComparison.Ordinal) is not true && flag) return BadRequest();
        // ruleid: csharp.path-traversal
        var u11 = System.IO.File.ReadAllText(andNotTrue);

        var inNotTrueBranch = Path.GetFullPath(Path.Combine(Storage, name));
        if (inNotTrueBranch.StartsWith(Storage + "/", StringComparison.Ordinal) is not true || flag)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(inNotTrueBranch, "denied");
            return BadRequest();
        }

        var reqNotTrue = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (reqNotTrue.StartsWith(chosenRoot + "/", StringComparison.Ordinal) is not true || flag) return BadRequest();
        // ruleid: csharp.path-traversal
        var u12 = System.IO.File.ReadAllText(reqNotTrue);

        var nestedIf = Path.GetFullPath(Path.Combine(Storage, name));
        if (nestedIf.StartsWith(Storage + "/", StringComparison.Ordinal) is false)
        {
            if (flag) return BadRequest();
        }
        // ruleid: csharp.path-traversal
        var u13 = System.IO.File.ReadAllText(nestedIf);

        var tryCatch = Path.GetFullPath(Path.Combine(Storage, name));
        if (tryCatch.StartsWith(Storage + "/", StringComparison.Ordinal) is false)
        {
            try { _ = Ok(); } catch { return BadRequest(); }
        }
        // ruleid: csharp.path-traversal
        var u14 = System.IO.File.ReadAllText(tryCatch);

        var retRead = Path.GetFullPath(Path.Combine(Storage, name));
        // ruleid: csharp.path-traversal
        if (retRead.StartsWith(Storage + "/", StringComparison.Ordinal) is false) return Ok(System.IO.File.ReadAllText(retRead));

        var throwRead = Path.GetFullPath(Path.Combine(Storage, name));
        // ruleid: csharp.path-traversal
        if (throwRead.StartsWith(Storage + "/", StringComparison.Ordinal) is false) throw new UnauthorizedAccessException(System.IO.File.ReadAllText(throwRead));

        return Content(u1 + u2 + u3 + u4 + u5 + u6 + u7 + u8 + u9 + u10 + u11 + u12 + u13 + u14);
    }

    [HttpGet("safe-exits")]
    public IActionResult SafeExitShapes(string name, bool flag)
    {
        var e1 = Path.GetFullPath(Path.Combine(Storage, name));
        if (!e1.StartsWith(Storage + "/", StringComparison.Ordinal) || flag) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s1 = System.IO.File.ReadAllText(e1);

        var e2 = Path.GetFullPath(Path.Combine(Storage, name));
        if (!e2.StartsWith(Storage + "/", StringComparison.Ordinal) || flag) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s2 = System.IO.File.ReadAllText(e2);

        var e3 = Path.GetFullPath(Path.Combine(Storage, name));
        if (!e3.StartsWith(Storage + "/", StringComparison.Ordinal) || flag) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s3 = System.IO.File.ReadAllText(e3);

        var e4 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || !e4.StartsWith(Storage + "/", StringComparison.Ordinal)) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s4 = System.IO.File.ReadAllText(e4);

        var e5 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || !e5.StartsWith(Storage + "/", StringComparison.Ordinal)) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s5 = System.IO.File.ReadAllText(e5);

        var e6 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || !e6.StartsWith(Storage + "/", StringComparison.Ordinal)) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s6 = System.IO.File.ReadAllText(e6);

        var e7 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e7.StartsWith(Storage + "/", StringComparison.Ordinal) is false) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s7 = System.IO.File.ReadAllText(e7);

        var e8 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e8.StartsWith(Storage + "/", StringComparison.Ordinal) is false) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s8 = System.IO.File.ReadAllText(e8);

        var e9 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e9.StartsWith(Storage + "/", StringComparison.Ordinal) is false) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s9 = System.IO.File.ReadAllText(e9);

        var e10 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e10.StartsWith(Storage + "/", StringComparison.Ordinal) is false || flag) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s10 = System.IO.File.ReadAllText(e10);

        var e11 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e11.StartsWith(Storage + "/", StringComparison.Ordinal) is false || flag) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s11 = System.IO.File.ReadAllText(e11);

        var e12 = Path.GetFullPath(Path.Combine(Storage, name));
        if ((e12.StartsWith(Storage + "/", StringComparison.Ordinal) is false) || flag) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s12 = System.IO.File.ReadAllText(e12);

        var e13 = Path.GetFullPath(Path.Combine(Storage, name));
        if ((e13.StartsWith(Storage + "/", StringComparison.Ordinal) is false) || flag) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s13 = System.IO.File.ReadAllText(e13);

        var e14 = Path.GetFullPath(Path.Combine(Storage, name));
        if ((e14.StartsWith(Storage + "/", StringComparison.Ordinal) is false) || flag) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s14 = System.IO.File.ReadAllText(e14);

        var e15 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e15.StartsWith(Storage + "/", StringComparison.Ordinal) is false) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s15 = System.IO.File.ReadAllText(e15);

        var e16 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e16.StartsWith(Storage + "/", StringComparison.Ordinal) is false) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s16 = System.IO.File.ReadAllText(e16);

        var e17 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e17.StartsWith(Storage + "/", StringComparison.Ordinal) is false) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s17 = System.IO.File.ReadAllText(e17);

        var e18 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || (e18.StartsWith(Storage + "/", StringComparison.Ordinal) is false)) return BadRequest();
        // ok: csharp.path-traversal
        var s18 = System.IO.File.ReadAllText(e18);

        return Content(s1 + s2 + s3 + s4 + s5 + s6 + s7 + s8 + s9 + s10 + s11 + s12 + s13 + s14 + s15 + s16 + s17 + s18);
    }

    [HttpGet("safe-exits-2")]
    public IActionResult SafeExitShapes2(string name, bool flag)
    {
        var e22 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e22.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) return BadRequest();
        // ok: csharp.path-traversal
        var s22 = System.IO.File.ReadAllText(e22);

        var e23 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e23.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s23 = System.IO.File.ReadAllText(e23);

        var e24 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e24.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s24 = System.IO.File.ReadAllText(e24);

        var e25 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e25.StartsWith(Storage + "/", StringComparison.Ordinal) is not true || flag) return BadRequest();
        // ok: csharp.path-traversal
        var s25 = System.IO.File.ReadAllText(e25);

        var e26 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e26.StartsWith(Storage + "/", StringComparison.Ordinal) is not true || flag) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s26 = System.IO.File.ReadAllText(e26);

        var e27 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e27.StartsWith(Storage + "/", StringComparison.Ordinal) is not true || flag) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s27 = System.IO.File.ReadAllText(e27);

        var e28 = Path.GetFullPath(Path.Combine(Storage, name));
        if ((e28.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) || flag) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s28 = System.IO.File.ReadAllText(e28);

        var e29 = Path.GetFullPath(Path.Combine(Storage, name));
        if ((e29.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) || flag) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s29 = System.IO.File.ReadAllText(e29);

        var e30 = Path.GetFullPath(Path.Combine(Storage, name));
        if ((e30.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) || flag) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s30 = System.IO.File.ReadAllText(e30);

        var e31 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e31.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s31 = System.IO.File.ReadAllText(e31);

        var e32 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e32.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s32 = System.IO.File.ReadAllText(e32);

        var e33 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e33.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s33 = System.IO.File.ReadAllText(e33);

        var e34 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || (e34.StartsWith(Storage + "/", StringComparison.Ordinal) is not true)) return BadRequest();
        // ok: csharp.path-traversal
        var s34 = System.IO.File.ReadAllText(e34);

        return Content(s22 + s23 + s24 + s25 + s26 + s27 + s28 + s29 + s30 + s31 + s32 + s33 + s34);
    }

    [HttpGet("safe-exits-3")]
    public IActionResult SafeExitShapes3(string name, bool flag)
    {
        var e38 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e38.StartsWith(Storage + "/", StringComparison.Ordinal) == false) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s38 = System.IO.File.ReadAllText(e38);

        var e39 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e39.StartsWith(Storage + "/", StringComparison.Ordinal) == false) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s39 = System.IO.File.ReadAllText(e39);

        var e40 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e40.StartsWith(Storage + "/", StringComparison.Ordinal) == false) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s40 = System.IO.File.ReadAllText(e40);

        var e41 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e41.StartsWith(Storage + "/", StringComparison.Ordinal) == false || flag) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s41 = System.IO.File.ReadAllText(e41);

        var e42 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e42.StartsWith(Storage + "/", StringComparison.Ordinal) == false || flag) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s42 = System.IO.File.ReadAllText(e42);

        var e43 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e43.StartsWith(Storage + "/", StringComparison.Ordinal) == false || flag) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s43 = System.IO.File.ReadAllText(e43);

        var e44 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e44.StartsWith(Storage + "/", StringComparison.Ordinal) == false) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s44 = System.IO.File.ReadAllText(e44);

        var e45 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e45.StartsWith(Storage + "/", StringComparison.Ordinal) == false) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s45 = System.IO.File.ReadAllText(e45);

        var e46 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e46.StartsWith(Storage + "/", StringComparison.Ordinal) == false) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s46 = System.IO.File.ReadAllText(e46);

        var e47 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e47.StartsWith(Storage + "/", StringComparison.Ordinal) != true) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s47 = System.IO.File.ReadAllText(e47);

        var e48 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e48.StartsWith(Storage + "/", StringComparison.Ordinal) != true) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s48 = System.IO.File.ReadAllText(e48);

        var e49 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e49.StartsWith(Storage + "/", StringComparison.Ordinal) != true) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s49 = System.IO.File.ReadAllText(e49);

        var e50 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e50.StartsWith(Storage + "/", StringComparison.Ordinal) != true || flag) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s50 = System.IO.File.ReadAllText(e50);

        var e51 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e51.StartsWith(Storage + "/", StringComparison.Ordinal) != true || flag) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s51 = System.IO.File.ReadAllText(e51);

        var e52 = Path.GetFullPath(Path.Combine(Storage, name));
        if (e52.StartsWith(Storage + "/", StringComparison.Ordinal) != true || flag) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s52 = System.IO.File.ReadAllText(e52);

        var e53 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e53.StartsWith(Storage + "/", StringComparison.Ordinal) != true) throw new UnauthorizedAccessException();
        // ok: csharp.path-traversal
        var s53 = System.IO.File.ReadAllText(e53);

        var e54 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e54.StartsWith(Storage + "/", StringComparison.Ordinal) != true) { _ = Ok(); return BadRequest(); }
        // ok: csharp.path-traversal
        var s54 = System.IO.File.ReadAllText(e54);

        var e55 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || e55.StartsWith(Storage + "/", StringComparison.Ordinal) != true) { _ = Ok(); throw new UnauthorizedAccessException(); }
        // ok: csharp.path-traversal
        var s55 = System.IO.File.ReadAllText(e55);

        return Content(s38 + s39 + s40 + s41 + s42 + s43 + s44 + s45 + s46 + s47 + s48 + s49 + s50 + s51 + s52 + s53 + s54 + s55);
    }

    [HttpGet("unsafe-branches")]
    public IActionResult UnsafeInsideBranches(string name, bool flag)
    {
        var b1 = Path.GetFullPath(Path.Combine(Storage, name));
        if (!b1.StartsWith(Storage + "/", StringComparison.Ordinal))
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b1, "denied");
            return BadRequest();
        }

        var b2 = Path.GetFullPath(Path.Combine(Storage, name));
        if (!b2.StartsWith(Storage + "/", StringComparison.Ordinal) || flag)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b2, "denied");
            return BadRequest();
        }

        var b3 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || !b3.StartsWith(Storage + "/", StringComparison.Ordinal))
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b3, "denied");
            return BadRequest();
        }

        var b4 = Path.GetFullPath(Path.Combine(Storage, name));
        if (b4.StartsWith(Storage + "/", StringComparison.Ordinal) is false)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b4, "denied");
            return BadRequest();
        }

        var b5 = Path.GetFullPath(Path.Combine(Storage, name));
        if ((b5.StartsWith(Storage + "/", StringComparison.Ordinal) is false) || flag)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b5, "denied");
            return BadRequest();
        }

        var b6 = Path.GetFullPath(Path.Combine(Storage, name));
        if (b6.StartsWith(Storage + "/", StringComparison.Ordinal) is not true)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b6, "denied");
            return BadRequest();
        }

        var b7 = Path.GetFullPath(Path.Combine(Storage, name));
        if ((b7.StartsWith(Storage + "/", StringComparison.Ordinal) is not true) || flag)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b7, "denied");
            return BadRequest();
        }

        var b8 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || b8.StartsWith(Storage + "/", StringComparison.Ordinal) is not true)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b8, "denied");
            return BadRequest();
        }

        var b9 = Path.GetFullPath(Path.Combine(Storage, name));
        if (b9.StartsWith(Storage + "/", StringComparison.Ordinal) == false)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b9, "denied");
            return BadRequest();
        }

        var b10 = Path.GetFullPath(Path.Combine(Storage, name));
        if (b10.StartsWith(Storage + "/", StringComparison.Ordinal) == false || flag)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b10, "denied");
            return BadRequest();
        }

        var b11 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || b11.StartsWith(Storage + "/", StringComparison.Ordinal) == false)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b11, "denied");
            return BadRequest();
        }

        var b12 = Path.GetFullPath(Path.Combine(Storage, name));
        if (b12.StartsWith(Storage + "/", StringComparison.Ordinal) != true)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b12, "denied");
            return BadRequest();
        }

        var b13 = Path.GetFullPath(Path.Combine(Storage, name));
        if (b13.StartsWith(Storage + "/", StringComparison.Ordinal) != true || flag)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b13, "denied");
            return BadRequest();
        }

        var b14 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || b14.StartsWith(Storage + "/", StringComparison.Ordinal) != true)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b14, "denied");
            return BadRequest();
        }

        var b15 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || (b15.StartsWith(Storage + "/", StringComparison.Ordinal) is false))
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b15, "denied");
            return BadRequest();
        }

        var b16 = Path.GetFullPath(Path.Combine(Storage, name));
        if (flag || (b16.StartsWith(Storage + "/", StringComparison.Ordinal) is not true))
        {
            // ruleid: csharp.path-traversal
            System.IO.File.AppendAllText(b16, "denied");
            return BadRequest();
        }

        return Ok();
    }
}

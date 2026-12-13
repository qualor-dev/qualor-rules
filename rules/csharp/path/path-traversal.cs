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

        var levelDir = Path.Combine(_root, level.ToString());
        var f3 = Path.GetFullPath(Path.Combine(levelDir, name));
        if (!f3.StartsWith(levelDir + "/", StringComparison.Ordinal)) return BadRequest();
        // ok: csharp.path-traversal
        var b4 = System.IO.File.ReadAllText(f3);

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
        return PhysicalFile(full, "text/plain");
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
            return Results.Text(ok + System.IO.File.ReadAllText(full));
        });
        routes.MapGet("/prefix-group", ReadFromChosenRoot);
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
    public int SafeFolderId { get; set; } = 1;

    public string Text { get; private set; } = "";

    public IActionResult OnGet(string name)
    {
        var full = Path.GetFullPath(Path.Combine(ChosenRoot, name));
        if (!full.StartsWith(ChosenRoot + "/", StringComparison.Ordinal)) return Page();
        // ruleid: csharp.path-traversal
        Text = System.IO.File.ReadAllText(full);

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
        return Content(s2 + okText + okId1 + System.IO.File.ReadAllText(idFull2));
    }

    public IActionResult OnGetDownload(string chosenRoot, string name)
    {
        var full = Path.GetFullPath(Path.Combine(chosenRoot, name));
        if (!full.StartsWith(chosenRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return BadRequest();
        // ruleid: csharp.path-traversal
        return PhysicalFile(full, "application/pdf");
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
        return Content(s + System.IO.File.ReadAllText(full2));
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

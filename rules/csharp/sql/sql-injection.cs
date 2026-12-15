using System.Text;
using Dapper;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Data.SqlClient;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Primitives;
using MySqlConnector;
using Npgsql;

var app = WebApplication.Create(args);

// Minimal APIs: string-like handler parameters are bound from the route or the query string.
app.MapGet("/users", (string name, SqlConnection conn) =>
{
    // ruleid: csharp.sql-injection
    return conn.Query<User>($"SELECT * FROM users WHERE name = '{name}'");
});

// An expression-bodied handler.
// ruleid: csharp.sql-injection
app.MapGet("/users/search", (string q, SqlConnection conn) => conn.Query<User>("SELECT * FROM users WHERE name LIKE '%" + q + "%'"));

app.MapGet("/users/by-id", (int id, SqlConnection conn) =>
{
    // ok: csharp.sql-injection
    return conn.Query<User>($"SELECT * FROM users WHERE id = {id}");
});

app.MapGet("/orders", (string status, ShopContext db) =>
{
    // ok: csharp.sql-injection
    return db.Orders.FromSql($"SELECT * FROM orders WHERE status = {status}").ToList();
});

// A DI service parameter is not request data.
app.MapGet("/report", (ReportQuery query, ReportService svc) =>
{
    // ok: csharp.sql-injection
    return svc.Run(query.ToString());
});

// Async handlers, nullable strings and StringValues.
app.MapPost("/users/tags", async (string? owner, StringValues tags, SqlConnection conn) =>
{
    // ruleid: csharp.sql-injection
    await conn.ExecuteAsync("UPDATE users SET tags = '" + tags.ToString() + "' WHERE owner = @owner", new { owner });
    // ok: csharp.sql-injection
    return await conn.ExecuteAsync("UPDATE users SET seen = 1 WHERE owner = @owner", new { owner });
});

// ruleid: csharp.sql-injection
app.MapDelete("/users/{login}", async (string login, SqlConnection conn) => await conn.ExecuteAsync("DELETE FROM users WHERE login = '" + login + "'"));

app.MapPut("/users/batch", (string[] logins, SqlConnection conn) =>
{
    var list = string.Join("','", logins);
    // ruleid: csharp.sql-injection
    return conn.Execute("UPDATE users SET active = 1 WHERE login IN ('" + list + "')");
});

// Form collections and uploaded files.
app.MapPatch("/notes", (IFormCollection form, SqlConnection conn) =>
{
    // ruleid: csharp.sql-injection
    return conn.Execute("UPDATE notes SET body = '" + form["body"] + "'");
});

app.MapPost("/uploads", (IFormFile file, SqlConnection conn) =>
{
    // ruleid: csharp.sql-injection
    return conn.Execute("INSERT INTO uploads (name) VALUES ('" + file.FileName + "')");
});

// Parameters bound with an attribute: a header, a JSON body, an [AsParameters] type.
app.MapMethods("/tenants", new[] { "PUT" }, ([FromHeader(Name = "X-Tenant")] string tenant, SqlConnection conn) =>
{
    // ruleid: csharp.sql-injection
    return conn.Execute("UPDATE tenants SET seen = 1 WHERE code = '" + tenant + "'");
});

app.MapPost("/orders/filter", ([FromBody] OrderFilter filter, ShopContext db) =>
{
    // ruleid: csharp.sql-injection
    return db.Orders.FromSqlRaw("SELECT * FROM orders WHERE status = '" + filter.Status + "'").ToList();
});

// ruleid: csharp.sql-injection
app.MapPut("/orders/status", ([FromBody] OrderFilter filter, ShopContext db) => db.Database.ExecuteSqlRaw("UPDATE orders SET status = '" + filter.Status + "'"));

app.MapGet("/orders/page", ([AsParameters] OrderPage page, ShopContext db) =>
{
    // ruleid: csharp.sql-injection
    return db.Orders.FromSqlRaw("SELECT * FROM orders ORDER BY " + page.Sort).ToList();
});

// The request object itself.
app.MapGet("/lookup", (HttpRequest request, SqlConnection conn) =>
{
    // ruleid: csharp.sql-injection
    return conn.QueryFirstOrDefault<User>("SELECT * FROM users WHERE name = '" + request.Query["name"] + "'");
});

app.MapGet("/audit", (HttpContext context, SqlConnection conn) =>
{
    // ruleid: csharp.sql-injection
    return conn.Execute("INSERT INTO audit (agent) VALUES ('" + context.Request.Headers["User-Agent"] + "')");
});

app.MapPost("/orders/flag", async (HttpRequest request, ShopContext db) =>
{
    var filter = await request.ReadFromJsonAsync<OrderFilter>();
    // ruleid: csharp.sql-injection
    return await db.Database.ExecuteSqlRawAsync("UPDATE orders SET flagged = 1 WHERE status = '" + filter!.Status + "'");
});

app.MapPost("/raw", async (Stream body, SqlConnection conn) =>
{
    var text = await new StreamReader(body).ReadToEndAsync();
    // ruleid: csharp.sql-injection
    return conn.Execute(text);
});

// A complex type bound implicitly from the JSON body cannot be told from a DI service without
// types: not a source (Known limit).
app.MapPost("/users", (NewUser user, SqlConnection conn) =>
{
    // todoruleid: csharp.sql-injection
    return conn.Execute("INSERT INTO users (name) VALUES ('" + user.Name + "')");
});

// A lambda given to another API is not a request handler.
Retry.Run("cleanup", (string table) =>
{
    // ok: csharp.sql-injection
    return new SqlCommand("DELETE FROM " + table + " WHERE expired = 1").ExecuteNonQuery();
});

// Handlers given as method groups.
app.MapGet("/tags/{tag}", FindByTag).WithName("FindByTag");

// A handler declared in another class.
app.MapGet("/audit/recent", AuditHandlers.Recent);

// Top-level local HashSet<string> allow-lists in a Minimal API program (also mutated/reassigned controls).
var topAllowedDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "ASC", "DESC" };
HashSet<string> topAllowedCols = new() { "name", "created" };
var topVerbatimSet = new HashSet<string> { @"dbo\orders", @"""items""" };
var topFqnSet = new System.Collections.Generic.HashSet<string> { "ASC", "DESC" };
var topFqnCmpSet = new System.Collections.Generic.HashSet<string>(System.StringComparer.Ordinal) { "ASC", "DESC" };
System.Collections.Generic.HashSet<string> topFqnTypedSet = new() { "ASC", "DESC" };
var topMutableBefore = new HashSet<string> { "ASC", "DESC" };
var topMutableAfter = new HashSet<string> { "ASC", "DESC" };
var topMutCmp = new HashSet<string>(StringComparer.Ordinal) { "ASC", "DESC" };
var topMutFqn = new System.Collections.Generic.HashSet<string> { "ASC", "DESC" };
var topMutFqnCmp = new System.Collections.Generic.HashSet<string>(System.StringComparer.Ordinal) { "ASC", "DESC" };
HashSet<string> topMutTyped = new() { "ASC", "DESC" };
System.Collections.Generic.HashSet<string> topMutFqnTyped = new() { "ASC", "DESC" };
var topReassignedDirs = new HashSet<string> { "ASC", "DESC" };
var topSwapCmp = new HashSet<string>(StringComparer.Ordinal) { "ASC", "DESC" };
var topSwapFqn = new System.Collections.Generic.HashSet<string> { "ASC", "DESC" };
var topSwapFqnCmp = new System.Collections.Generic.HashSet<string>(System.StringComparer.Ordinal) { "ASC", "DESC" };
HashSet<string> topSwapTyped = new() { "ASC", "DESC" };
System.Collections.Generic.HashSet<string> topSwapFqnTyped = new() { "ASC", "DESC" };
var topLooseDirs = new HashSet<string>(new TopLooseComparer()) { "ASC", "DESC" };

app.MapPost("/dirs/mut-before", (string dir) => { topMutableBefore.Add(dir); return Results.Ok(); });

app.MapGet("/dirs/ok-guard", (string dir, SqlConnection conn) =>
{
    if (!topAllowedDirs.Contains(dir)) return Results.BadRequest();
    // ok: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY name " + dir));
});

app.MapGet("/dirs/ok-ternary", (string dir, SqlConnection conn) =>
    // ok: csharp.sql-injection
    Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY name " + (topAllowedDirs.Contains(dir) ? dir : "ASC"))));

app.MapGet("/dirs/ok-verbatim-block", (string tbl, SqlConnection conn) =>
{
    if (!topVerbatimSet.Contains(tbl))
    {
        Console.WriteLine("bad table");
        return Results.BadRequest();
    }
    // ok: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM " + tbl));
});

app.MapGet("/dirs/ok-target-typed", (string col, SqlConnection conn) =>
{
    if (!topAllowedCols.Contains(col)) return Results.BadRequest();
    // ok: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY " + col));
});

app.MapGet("/dirs/ok-localfn", SortUsersTopLevel);

app.MapGet("/dirs/bad-rejected", (string dir, SqlConnection conn) =>
{
    // ruleid: csharp.sql-injection
    if (!topAllowedDirs.Contains(dir)) return Results.BadRequest(conn.Query<User>("SELECT * FROM users WHERE name = '" + dir + "'"));
    // ok: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY name " + dir));
});

app.MapGet("/dirs/bad-fallback", (string dir, string fallback, SqlConnection conn) =>
    // ruleid: csharp.sql-injection
    Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY name " + (topAllowedDirs.Contains(dir) ? dir : fallback))));

app.MapGet("/dirs/bad-mut-before", (string dir, SqlConnection conn) =>
{
    if (!topMutableBefore.Contains(dir)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY name " + dir));
});

app.MapGet("/dirs/bad-mut-after", (string dir, SqlConnection conn) =>
{
    if (!topMutableAfter.Contains(dir)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY name " + dir));
});

app.MapGet("/dirs/bad-reassigned", (string dir, SqlConnection conn) =>
{
    if (!topReassignedDirs.Contains(dir)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY name " + dir));
});

app.MapGet("/dirs/bad-loose", (string dir, SqlConnection conn) =>
{
    if (!topLooseDirs.Contains(dir)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY name " + dir));
});

app.MapPost("/dirs/mut-after", (string dir) => { topMutableAfter.Add(dir); return Results.Ok(); });
app.MapPost("/dirs/swap", (string dir) => { topReassignedDirs = new HashSet<string> { dir }; return Results.Ok(); });

app.MapGet("/dirs/ok-fqn", (string a, string b, string c, string d, SqlConnection conn) =>
{
    if (!topFqnSet.Contains(a)) throw new ArgumentException("bad");
    // ok: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + a);
    if (!topFqnCmpSet.Contains(b)) { Console.WriteLine("bad"); throw new ArgumentException("bad"); }
    // ok: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + b);
    if (!topFqnTypedSet.Contains(c)) { Console.WriteLine("1"); Console.WriteLine("2"); return Results.BadRequest(); }
    // ok: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + c);
    if (!topAllowedDirs.Contains(d)) { Console.WriteLine("1"); Console.WriteLine("2"); throw new ArgumentException("bad"); }
    // ok: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY " + d));
});

app.MapGet("/dirs/bad-nonlit", (string d1, string d2, string d3, string d4, string col, SqlConnection conn) =>
{
    var s1 = new HashSet<string> { "ASC", col };
    var s2 = new HashSet<string>(StringComparer.Ordinal) { "ASC", col };
    var s3 = new System.Collections.Generic.HashSet<string> { "ASC", col };
    var s4 = new System.Collections.Generic.HashSet<string>(System.StringComparer.Ordinal) { "ASC", col };
    if (!s1.Contains(d1)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + d1);
    if (!s2.Contains(d2)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + d2);
    if (!s3.Contains(d3)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + d3);
    if (!s4.Contains(d4)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY " + d4));
});

app.MapGet("/dirs/bad-mut-forms", (string m1, string m2, string m3, string m4, string m5, SqlConnection conn) =>
{
    if (!topMutCmp.Contains(m1)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + m1);
    if (!topMutFqn.Contains(m2)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + m2);
    if (!topMutFqnCmp.Contains(m3)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + m3);
    if (!topMutTyped.Contains(m4)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + m4);
    if (!topMutFqnTyped.Contains(m5)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY " + m5));
});

app.MapGet("/dirs/bad-swap-forms", (string r1, string r2, string r3, string r4, string r5, SqlConnection conn) =>
{
    if (!topSwapCmp.Contains(r1)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + r1);
    if (!topSwapFqn.Contains(r2)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + r2);
    if (!topSwapFqnCmp.Contains(r3)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + r3);
    if (!topSwapTyped.Contains(r4)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    _ = conn.Query<User>("SELECT * FROM users ORDER BY " + r4);
    if (!topSwapFqnTyped.Contains(r5)) return Results.BadRequest();
    // ruleid: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY " + r5));
});

app.MapPost("/dirs/mut-forms", (string v) => { topMutCmp.Add(v); topMutFqn.Add(v); topMutFqnCmp.Add(v); topMutTyped.Add(v); topMutFqnTyped.Add(v); return Results.Ok(); });
app.MapPost("/dirs/swap-forms", (string v) => { topSwapCmp = new(StringComparer.Ordinal) { v }; topSwapFqn = new() { v }; topSwapFqnCmp = new(System.StringComparer.Ordinal) { v }; topSwapTyped = new() { v }; topSwapFqnTyped = new() { v }; return Results.Ok(); });

app.Run();

static IEnumerable<User> FindByTag(string tag, SqlConnection conn)
{
    // ruleid: csharp.sql-injection
    return conn.Query<User>("SELECT * FROM users WHERE tag = '" + tag + "'");
}

// A local function that no route uses.
static int CountRows(string table, SqlConnection conn)
{
    // ok: csharp.sql-injection
    return conn.ExecuteScalar<int>("SELECT COUNT(*) FROM " + table);
}

IResult SortUsersTopLevel(string col, SqlConnection conn)
{
    if (!topAllowedCols.Contains(col)) return Results.BadRequest();
    // ok: csharp.sql-injection
    return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY " + col));
}

public record User(int Id, string Name);
public record Order(int Id, string Status);
public record ReportQuery(string Year);
public record NewUser(string Name);
public record OrderFilter(string Status);
public record OrderPage(string Sort, int Index);
public record TenantInfo(string Schema);
public enum SortOrder { Name, Date }

public interface ISchemaProvider
{
    string Name { get; }
}

public class ShopContext : DbContext
{
    public DbSet<Order> Orders => Set<Order>();
}

public static class UserEndpoints
{
    public static IEndpointRouteBuilder MapUserEndpoints(this IEndpointRouteBuilder routes)
    {
        var group = routes.MapGroup("/api/users");
        group.MapGet("/by-email", ByEmail)
            .WithName("ByEmail");
        group.MapPost("/import", Import);
        group.MapGet("/sorted", Sorted);
        return routes;
    }

    public static IResult ByEmail(string email, SqlConnection conn)
    {
        // ruleid: csharp.sql-injection
        var user = conn.QuerySingle<User>("SELECT * FROM users WHERE email = '" + email + "'");
        return Results.Ok(user);
    }

    public static IResult Sorted([FromQuery] SortOrder order, SqlConnection conn)
    {
        // ok: csharp.sql-injection
        return Results.Ok(conn.Query<User>("SELECT * FROM users ORDER BY " + order));
    }

    public static IResult Import([FromBody] NewUser user, SqlConnection conn)
    {
        // ruleid: csharp.sql-injection
        conn.Execute("INSERT INTO users (name) VALUES ('" + user.Name + "')");
        return Results.Ok();
    }

    public static string Normalize(string input, SqlConnection conn)
    {
        // ok: csharp.sql-injection
        return conn.ExecuteScalar<string>("SELECT lower('" + input + "')");
    }
}

public static class AuditHandlers
{
    public static IResult Recent(string user, SqlConnection conn)
    {
        // ruleid: csharp.sql-injection
        var rows = conn.Query("SELECT * FROM audit WHERE login = '" + user + "'");
        return Results.Ok(rows);
    }

    public static IResult Unmapped(string user, SqlConnection conn)
    {
        // ok: csharp.sql-injection
        return Results.Ok(conn.Query("SELECT * FROM audit WHERE login = '" + user + "'"));
    }
}

[ApiController]
[Route("api/[controller]")]
public class ProductsController : ControllerBase
{
    private static readonly Dictionary<string, string> SortColumns = new()
    {
        ["name"] = "name",
        ["price"] = "unit_price",
    };

    private static readonly Dictionary<string, string> Filters = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        { "cheap", "unit_price < 10" },
        { "new", "created > now() - interval '7 days'" }
    };

    private static readonly Dictionary<string, string> Aliases = new() { ["p"] = "products" };

    private static readonly Dictionary<string, string> Views = new() { ["all"] = "products" };

    private static readonly Dictionary<string, string> Schemas = new() { ["main"] = "dbo" };

    private static readonly Dictionary<string, string> Columns = new() { ["custom"] = Environment.GetEnvironmentVariable("SORT_COLUMN") ?? "name" };

    private static readonly HashSet<string> Directions = new(StringComparer.OrdinalIgnoreCase) { "ASC", "DESC" };

    private static readonly string[] Regions = { "eu", "us", "apac" };

    private static readonly string[] Zones = { "north", "south" };

    private static readonly HashSet<string> Tags = new HashSet<string> { "new", "sale" };

    private static readonly List<string> Brands = new() { "acme", "globex" };

    private static readonly List<string> Suppliers = new() { "north", "south" };

    private static readonly List<string> Carriers = new() { "post", "courier" };

    private static readonly HashSet<string> Labels = new() { "eco", "local" };

    private static readonly HashSet<string> Badges = new() { "gold", "silver" };

    private readonly SqlConnection _conn;
    private readonly ShopContext _db;
    private readonly NpgsqlDataSource _dataSource;
    private readonly SavedReports _reports = new();

    public ProductsController(SqlConnection conn, ShopContext db, NpgsqlDataSource dataSource)
    {
        _conn = conn;
        _db = db;
        _dataSource = dataSource;
    }

    [HttpGet("search")]
    public IActionResult Search([FromQuery] string q)
    {
        // ruleid: csharp.sql-injection
        var cmd = new SqlCommand("SELECT * FROM products WHERE name = '" + q + "'", _conn);
        var safe = new SqlCommand("SELECT * FROM products WHERE name = @name", _conn);
        safe.Parameters.AddWithValue("@name", q);
        // ok: csharp.sql-injection
        safe.ExecuteReader();
        return Ok();
    }

    [HttpGet("{id}")]
    public IActionResult Get(int id, Guid tenant, long? page)
    {
        // ok: csharp.sql-injection
        var cmd = new SqlCommand($"SELECT * FROM products WHERE id = {id} AND tenant = '{tenant}' OFFSET {page}", _conn);
        return Ok();
    }

    [HttpGet("many")]
    public IActionResult Many([FromQuery] int[] ids, [FromQuery] List<long> shops)
    {
        // ok: csharp.sql-injection
        var rows = _conn.Query<User>("SELECT * FROM products WHERE id IN (" + string.Join(",", ids) + ") AND shop IN (" + string.Join(",", shops) + ")");
        return Ok(rows);
    }

    [HttpGet("by-name")]
    public IActionResult ByName(string name)
    {
        // ruleid: csharp.sql-injection
        var rows = _db.Orders.FromSqlRaw($"SELECT * FROM orders WHERE name = '{name}'").ToList();
        // ok: csharp.sql-injection
        var rows2 = _db.Orders.FromSqlInterpolated($"SELECT * FROM orders WHERE name = {name}").ToList();
        // ok: csharp.sql-injection
        var rows3 = _db.Orders.FromSqlRaw("SELECT * FROM orders WHERE name = {0}", name).ToList();
        return Ok(rows);
    }

    [HttpGet("sorted")]
    public IActionResult Sorted()
    {
        var sort = Request.Query["sort"].ToString();
        // ruleid: csharp.sql-injection
        var rows = _conn.Query<User>("SELECT * FROM users ORDER BY " + sort);
        var cmd = _conn.CreateCommand();
        // ruleid: csharp.sql-injection
        cmd.CommandText = "DELETE FROM users WHERE name = '" + HttpContext.Request.Query["n"] + "'";
        return Ok(rows);
    }

    [HttpGet("by-region")]
    public IActionResult ByRegion([FromHeader(Name = "X-Region")] string region)
    {
        // ruleid: csharp.sql-injection
        using var cmd = new NpgsqlCommand($"SELECT * FROM products WHERE region = '{region}'");
        return Ok();
    }

    [HttpGet("themed")]
    public IActionResult Themed()
    {
        var theme = Request.Cookies["theme"];
        // ruleid: csharp.sql-injection
        using var cmd = new SqliteCommand("SELECT * FROM themes WHERE name = '" + theme + "'");
        return Ok();
    }

    [HttpPost("note")]
    public IActionResult Note()
    {
        // ruleid: csharp.sql-injection
        using var cmd = new MySqlCommand("INSERT INTO notes (body) VALUES ('" + Request.Form["body"] + "')");
        return Ok();
    }

    [HttpGet("{slug}/export")]
    public IActionResult Export()
    {
        var slug = Request.RouteValues["slug"]?.ToString();
        // ruleid: csharp.sql-injection
        var adapter = new SqlDataAdapter("SELECT * FROM products WHERE slug = '" + slug + "'", _conn);
        return Ok();
    }

    [HttpGet("trace")]
    public IActionResult Trace()
    {
        // ruleid: csharp.sql-injection
        using var cmd = new SqlCommand { CommandText = "INSERT INTO hits (path) VALUES ('" + Request.Path + "')", Connection = _conn };
        // ruleid: csharp.sql-injection
        using var cmd2 = _dataSource.CreateCommand("INSERT INTO hits (query) VALUES ('" + Request.QueryString + "')");
        var batch = new NpgsqlBatch();
        // ruleid: csharp.sql-injection
        batch.BatchCommands.Add(new NpgsqlBatchCommand("INSERT INTO hits (base) VALUES ('" + this.Request.PathBase + "')"));
        // ruleid: csharp.sql-injection
        using var cmd3 = new SqlCommand("INSERT INTO hits (agent) VALUES ('" + Request.Headers.UserAgent + "')");
        // ok: csharp.sql-injection
        using var cmd4 = new SqlCommand("INSERT INTO hits (scheme, json) VALUES ('" + Request.Scheme + "', '" + Request.HasJsonContentType() + "')");
        return Ok();
    }

    [HttpPost("import")]
    public async Task<IActionResult> Import()
    {
        using var reader = new StreamReader(Request.Body);
        var script = await reader.ReadToEndAsync();
        // ruleid: csharp.sql-injection
        await _db.Database.ExecuteSqlRawAsync(script);
        var filter = await Request.ReadFromJsonAsync<OrderFilter>();
        // ruleid: csharp.sql-injection
        _db.Database.ExecuteSqlRaw("UPDATE orders SET flagged = 1 WHERE status = '" + filter!.Status + "'");
        var form = await HttpContext.Request.ReadFormAsync();
        // ruleid: csharp.sql-injection
        var ids = _db.Database.SqlQueryRaw<int>("SELECT id FROM orders WHERE note = '" + form["note"] + "'").ToList();
        var more = await Request.ReadFormAsync();
        // ruleid: csharp.sql-injection
        _db.Database.ExecuteSqlRaw("UPDATE orders SET note = '" + more["extra"] + "'");
        var result = await Request.BodyReader.ReadAsync();
        var chunk = Encoding.UTF8.GetString(result.Buffer.FirstSpan);
        // ruleid: csharp.sql-injection
        _db.Database.ExecuteSqlRaw(chunk);
        // ok: csharp.sql-injection
        _db.Database.ExecuteSql($"UPDATE orders SET flagged = 1 WHERE status = {filter.Status}");
        // ok: csharp.sql-injection
        _db.Database.ExecuteSqlInterpolated($"UPDATE orders SET note = {form["note"]}");
        // ok: csharp.sql-injection
        var ids2 = _db.Database.SqlQuery<int>($"SELECT id FROM orders WHERE note = {script}").ToList();
        return Ok(ids);
    }

    // Older EF Core: FromSql and ExecuteSqlCommand with a plain string run it as it is; with an
    // interpolated string they make parameters.
    [HttpGet("legacy")]
    public async Task<IActionResult> Legacy(string status)
    {
        // ruleid: csharp.sql-injection
        var rows = _db.Orders.FromSql("SELECT * FROM orders WHERE status = '" + status + "'").ToList();
        // ruleid: csharp.sql-injection
        _db.Database.ExecuteSqlCommand("DELETE FROM orders WHERE status = '" + status + "'");
        // ruleid: csharp.sql-injection
        await _db.Database.ExecuteSqlCommandAsync("UPDATE orders SET seen = 1 WHERE status = '" + status + "'");
        // ok: csharp.sql-injection
        _db.Database.ExecuteSqlCommand($"DELETE FROM orders WHERE status = {status}");
        // A FormattableString variable is also made into parameters (Known limit).
        FormattableString query = $"SELECT * FROM orders WHERE status = {status}";
        // todook: csharp.sql-injection
        var rows2 = _db.Orders.FromSql(query).ToList();
        return Ok(rows);
    }

    [HttpGet("dapper")]
    public async Task<IActionResult> DapperForms(string name)
    {
        // ruleid: csharp.sql-injection
        var all = _conn.Query("SELECT * FROM users WHERE name = '" + name + "'");
        // ruleid: csharp.sql-injection
        var some = await _conn.QueryAsync<User>("SELECT * FROM users WHERE name = '" + name + "'");
        // ruleid: csharp.sql-injection
        var count = _conn.ExecuteScalar<int>("SELECT COUNT(*) FROM users WHERE name = '" + name + "'");
        // ruleid: csharp.sql-injection
        using var grid = _conn.QueryMultiple("SELECT * FROM users WHERE name = '" + name + "'; SELECT 1");
        // ruleid: csharp.sql-injection
        var def = new CommandDefinition("SELECT * FROM users WHERE name = '" + name + "'");
        // ok: csharp.sql-injection
        var bound = await _conn.QueryAsync<User>("SELECT * FROM users WHERE name = @name", new { name });
        // ok: csharp.sql-injection
        var fixedRows = _conn.Query<User>("SELECT * FROM users");
        // Another library's method of the same name in a file that imports Dapper (Known limit).
        // todook: csharp.sql-injection
        var answer = await _graph.ExecuteAsync(name);
        return Ok(all);
    }

    // Conversions to numbers, dates and enums.
    [HttpGet("converted")]
    public IActionResult Converted(string a, string b, string c, string d, string e, string f, string g, string h)
    {
        // ok: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE id = " + int.Parse(a));
        // ok: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE id = " + long.Parse(b));
        // ok: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE token = '" + Guid.Parse(c) + "'");
        // ok: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE created < '" + DateTime.Parse(d).ToString("o") + "'");
        // ok: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE id = " + Convert.ToInt32(e));
        // ok: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE id = " + Convert.ToInt64(f));
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM carts ORDER BY " + Enum.Parse<SortOrder>(g));
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM carts ORDER BY " + Enum.Parse(typeof(SortOrder), h));
        if (int.TryParse(a, out var n))
        {
            // ok: csharp.sql-injection
            _conn.Execute("DELETE FROM carts WHERE id = " + n);
        }
        return Ok();
    }

    // An enum parameter cannot carry SQL: an enum declared earlier in the file is not a source.
    [HttpGet("ordered")]
    public IActionResult Ordered(SortOrder order)
    {
        // ok: csharp.sql-injection
        var rows = _conn.Query<User>("SELECT * FROM users ORDER BY " + order);
        return Ok(rows);
    }

    // An enum declared after its use is not told apart from a class (Known limit).
    [HttpGet("prioritised")]
    public IActionResult Prioritised(Priority priority)
    {
        // todook: csharp.sql-injection
        var rows = _conn.Query<User>("SELECT * FROM tickets ORDER BY " + priority);
        return Ok(rows);
    }

    // Allow-list guards and checks against a set or an array of literals.
    [HttpGet("direction")]
    public IActionResult Direction(string dir)
    {
        if (!Directions.Contains(dir))
        {
            _log.Warn("unexpected direction");
            return BadRequest();
        }
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    [HttpGet("direction2")]
    public IActionResult Direction2(string dir)
    {
        if (!Directions.Contains(dir)) return BadRequest();
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    [HttpGet("region")]
    public IActionResult InRegion(string region)
    {
        if (!Regions.Contains(region))
            throw new ArgumentOutOfRangeException(nameof(region));
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM stock_" + region));
    }

    [HttpGet("region2")]
    public IActionResult InRegion2(string region)
    {
        if (!Regions.Contains(region))
        {
            _log.Warn("unexpected region");
            throw new ArgumentOutOfRangeException(nameof(region));
        }
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM archive_" + region));
    }

    [HttpGet("column")]
    public IActionResult ByColumn(string sort)
    {
        if (!SortColumns.ContainsKey(sort)) return BadRequest();
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY " + SortColumns[sort] + ", " + sort));
    }

    [HttpGet("checked")]
    public IActionResult Checked(string dir, string region, string tag, string fallback)
    {
        // ok: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products ORDER BY name " + (Directions.Contains(dir) ? dir : "ASC"));
        var column = SortColumns.ContainsKey(dir) ? dir : "name";
        // ok: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products ORDER BY " + column);
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products ORDER BY name " + (Directions.Contains(dir) ? dir : fallback));
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products WHERE tag = '" + (Tags.Contains(tag) ? tag : "new") + "'");
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products WHERE zone = '" + (Zones.Contains(region) ? region : "north") + "'");
        return Ok();
    }

    [HttpGet("logged")]
    public IActionResult Logged(string dir)
    {
        if (!Directions.Contains(dir))
        {
            _log.Warn("unexpected direction");
        }
        // ruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    [HttpGet("direction3")]
    public IActionResult Direction3(string dir)
    {
        if (!Directions.Contains(dir))
        {
            return BadRequest();
        }
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    [HttpGet("direction4")]
    public IActionResult Direction4(string dir)
    {
        if (!Directions.Contains(dir))
        {
            _log.Warn("unexpected direction");
            Response.Headers["X-Reason"] = "direction";
            return BadRequest();
        }
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    [HttpGet("region3")]
    public IActionResult InRegion3(string region)
    {
        if (!Regions.Contains(region))
        {
            _log.Warn("unexpected region");
            _metrics.Count("bad-region");
            throw new ArgumentOutOfRangeException(nameof(region));
        }
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM history_" + region));
    }

    // Inside a guard the value is the one that failed the check.
    [HttpGet("rejected")]
    public IActionResult Rejected(string dir)
    {
        if (!Directions.Contains(dir))
        {
            // ruleid: csharp.sql-injection
            _conn.Execute("INSERT INTO rejected (value) VALUES ('" + dir + "')");
            return BadRequest();
        }
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    [HttpGet("rejected2")]
    public IActionResult Rejected2(string dir)
    {
        // ruleid: csharp.sql-injection
        if (!Directions.Contains(dir)) return Ok(_conn.Query<User>("SELECT * FROM products WHERE alias = '" + dir + "'"));
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    [HttpGet("rejected3")]
    public IActionResult Rejected3(string region)
    {
        // ruleid: csharp.sql-injection
        if (!Regions.Contains(region)) throw new ArgumentException(_conn.ExecuteScalar<string>("SELECT hint FROM region_hints WHERE code = '" + region + "'"));
        // ok: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM stock_" + region));
    }

    // Guards that do not always leave the method.
    [HttpGet("strict")]
    public IActionResult Strict(string dir, bool strict)
    {
        if (!Directions.Contains(dir))
        {
            if (strict) return BadRequest();
            _log.Warn("unexpected direction");
        }
        // ruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    [HttpGet("looped")]
    public IActionResult Looped(string dir, string[] fallbacks)
    {
        if (!Directions.Contains(dir))
        {
            foreach (var f in fallbacks)
            {
                return BadRequest(f);
            }
            _log.Warn("unexpected direction");
        }
        // ruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    [HttpGet("deferred")]
    public IActionResult Deferred(string dir)
    {
        if (!Directions.Contains(dir))
        {
            Func<IActionResult> reject = () => { return BadRequest(); };
            _log.Warn("unexpected direction");
        }
        // ruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    // Tables that a method grows.
    [HttpGet("grown")]
    public IActionResult Grown(string brand, string supplier, string carrier, string label, string badge)
    {
        if (!Brands.Contains(brand)) return BadRequest();
        if (!Suppliers.Contains(supplier)) return BadRequest();
        if (!Carriers.Contains(carrier)) return BadRequest();
        if (!Labels.Contains(label)) return BadRequest();
        if (!Badges.Contains(badge)) return BadRequest();
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products WHERE brand = '" + brand + "'");
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products WHERE supplier = '" + supplier + "'");
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products WHERE carrier = '" + carrier + "'");
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products WHERE label = '" + label + "'");
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products WHERE badge = '" + badge + "'");
        return Ok();
    }

    // Another method of the table is not a membership check.
    [HttpGet("equals")]
    public IActionResult EqualsCheck(string dir, string sort)
    {
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products ORDER BY " + (SortColumns.Equals(sort) ? sort : "name"));
        if (!Directions.Equals(dir)) return BadRequest();
        // ruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    // An equality guard is not recognised (Known limit).
    [HttpGet("compared")]
    public IActionResult Compared(string dir)
    {
        if (dir != "ASC" && dir != "DESC")
        {
            return BadRequest();
        }
        // todook: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    // Enumerable.Contains called as a static method is not recognised (Known limit).
    [HttpGet("listed2")]
    public IActionResult Listed2(string region)
    {
        var chosen = Enumerable.Contains(Regions, region) ? region : "eu";
        // todook: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM stock_" + chosen));
    }

    // A value assigned again after a guard still counts as checked (Known limit).
    [HttpGet("reassigned")]
    public IActionResult Reassigned(string dir)
    {
        if (!Directions.Contains(dir)) return BadRequest();
        dir = Request.Query["direction"].ToString();
        // todoruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM products ORDER BY name " + dir));
    }

    // Allow-lists: a lookup in a table of literals that nothing changes.
    [HttpGet("listed")]
    public IActionResult Listed(string sort, string filter, string alias, string view)
    {
        // ok: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products ORDER BY " + SortColumns[sort]);
        // ok: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products ORDER BY " + SortColumns.GetValueOrDefault(sort, "name"));
        // ok: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products WHERE " + Filters.GetValueOrDefault(filter));
        if (SortColumns.TryGetValue(sort, out var column))
        {
            // ok: csharp.sql-injection
            _conn.Query<User>("SELECT * FROM products ORDER BY " + column);
        }
        var direction = sort == "desc" ? "DESC" : "ASC";
        // ok: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products ORDER BY name " + direction);
        var col = sort switch { "price" => "unit_price", _ => "name" };
        // ok: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products ORDER BY " + col);
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products ORDER BY " + SortColumns.GetValueOrDefault(sort, sort));
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM products ORDER BY " + Columns[sort]);
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM " + Aliases[alias]);
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM " + Views[view]);
        // ruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM " + Schemas[view] + ".products");
        // OpenGrep takes GetValueOrDefault(key) for a read of the dictionary, not of the key
        // (Known limit): a table that request data changes is missed there.
        // todoruleid: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM " + Schemas.GetValueOrDefault(view) + ".products");
        return Ok();
    }

    [HttpPost("alias")]
    public IActionResult AddAlias(string key, string table)
    {
        Aliases[key] = table;
        Views.Add(key, table);
        Schemas.TryAdd(key, table);
        Tags.Add(key);
        Brands.AddRange(new[] { table });
        Suppliers.Insert(0, table);
        Carriers.InsertRange(0, new[] { table });
        Labels.UnionWith(new[] { table });
        Badges.SymmetricExceptWith(new[] { table });
        Zones[0] = table;
        return Ok();
    }

    // SQL text assembled with a StringBuilder.
    [HttpGet("built")]
    public IActionResult Built(string term)
    {
        var sb = new StringBuilder("SELECT * FROM products WHERE 1 = 1");
        sb.Append(" AND name = '").Append(term).Append("'");
        // ruleid: csharp.sql-injection
        _conn.Query<User>(sb.ToString());
        var sb2 = new StringBuilder();
        sb2.Append("SELECT * FROM products WHERE name = '" + term + "'");
        // ruleid: csharp.sql-injection
        _conn.Query<User>(sb2.ToString());
        var sb3 = new StringBuilder();
        sb3.AppendLine("SELECT * FROM products");
        sb3.AppendLine("WHERE name = '" + term + "'");
        // ruleid: csharp.sql-injection
        _conn.Query<User>(sb3.ToString());
        var sb4 = new StringBuilder();
        sb4.AppendFormat("SELECT * FROM products WHERE name = '{0}'", term);
        // ruleid: csharp.sql-injection
        _conn.Query<User>(sb4.ToString());
        var sb5 = new StringBuilder(" ORDER BY name");
        sb5.Insert(0, "SELECT * FROM products WHERE name = '" + term + "'");
        // ruleid: csharp.sql-injection
        _conn.Query<User>(sb5.ToString());
        var sb6 = new StringBuilder();
        sb6.Append("SELECT * FROM products WHERE name = @name");
        // ok: csharp.sql-injection
        _conn.Query<User>(sb6.ToString(), new { name = term });
        return Ok();
    }

    [HttpGet("tried")]
    public IActionResult Tried()
    {
        var request = HttpContext.Request;
        // ruleid: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE coupon = '" + request.Query["coupon"] + "'");
        var current = Request;
        // ruleid: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE region = '" + current.Headers["X-Region"] + "'");
        if (Request.Query.TryGetValue("owner", out var owner))
        {
            // ruleid: csharp.sql-injection
            _conn.Execute("DELETE FROM carts WHERE owner = '" + owner + "'");
        }
        // A query stored by the application, not read from the request.
        var saved = _reports.Find("weekly");
        // ok: csharp.sql-injection
        _conn.Query<User>(saved.Query);
        // A request value read in a helper of this file.
        // ruleid: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE term = '" + TermOf(Request) + "'");
        // OpenGrep carries no taint out of an expression-bodied method or a property getter
        // (Known limit): a helper that reads the request, one that passes its argument on, and
        // properties that read the request.
        // todoruleid: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE tag = '" + TagOf(Request) + "'");
        var term = Request.Query["term"].ToString();
        // todoruleid: csharp.sql-injection
        _conn.Query<User>(BuildFilter(term));
        // todoruleid: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE region = '" + Region + "'");
        // todoruleid: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE channel = '" + Channel + "'");
        // ok: csharp.sql-injection
        _conn.Execute("DELETE FROM carts WHERE id = " + CountFor("carts"));
        return Ok();
    }

    // Services and other parameters that are not bound from the request.
    [HttpGet("tenant")]
    public IActionResult ForTenant([FromServices] TenantInfo tenant, [FromKeyedServices("archive")] TenantInfo archive, ISchemaProvider schema)
    {
        // ok: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM " + tenant.Schema + ".orders");
        // ok: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM " + archive.Schema + ".orders");
        // ok: csharp.sql-injection
        _conn.Query<User>("SELECT * FROM " + schema.Name + ".orders");
        return Ok();
    }

    [NonAction]
    public int Purge(string table)
    {
        // ok: csharp.sql-injection
        return _conn.Execute("DELETE FROM " + table);
    }

    private static string TermOf(HttpRequest request)
    {
        return request.Query["term"].ToString();
    }

    private static string TagOf(HttpRequest request) => request.Query["tag"].ToString();

    private static string BuildFilter(string name) => "SELECT * FROM products WHERE name = '" + name + "'";

    private string Region => Request.Headers["X-Region"].ToString();

    private string Channel
    {
        get { return Request.Query["channel"].ToString(); }
    }

    private int CountFor(string table)
    {
        // ok: csharp.sql-injection
        return _conn.ExecuteScalar<int>("SELECT COUNT(*) FROM " + table);
    }
}

// A controller found by its base class, and a controller found by its name.
public abstract class BaseApiController : ControllerBase
{
}

// Generic base classes.
public abstract class CrudController<T> : Controller
{
}

public abstract class ApiControllerBase<T> : ControllerBase
{
}

public class CatalogController : CrudController<Product>
{
    private readonly SqlConnection _conn;

    public CatalogController(SqlConnection conn) => _conn = conn;

    public IActionResult Find(string code)
    {
        // ruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM catalog WHERE code = '" + code + "'"));
    }
}

public class ShipmentsApi : ApiControllerBase<Shipment>
{
    private readonly SqlConnection _conn;

    public ShipmentsApi(SqlConnection conn) => _conn = conn;

    public IActionResult Track(string tracking)
    {
        // ruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM shipments WHERE tracking = '" + tracking + "'"));
    }
}

public class Inventory : BaseApiController
{
    private readonly SqlConnection _conn;

    public Inventory(SqlConnection conn) => _conn = conn;

    public IActionResult Find(string sku)
    {
        // ruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM stock WHERE sku = '" + sku + "'"));
    }
}

public class StatusController
{
    private readonly SqlConnection _conn;

    public StatusController(SqlConnection conn) => _conn = conn;

    public int Ping(string node) => _conn.Execute(
        // ruleid: csharp.sql-injection
        "UPDATE nodes SET seen = 1 WHERE name = '" + node + "'");
}

// Controllers marked with [Controller] or [ApiController] only.
[Controller]
public class Health
{
    private readonly SqlConnection _conn;

    public Health(SqlConnection conn) => _conn = conn;

    public int Check(string probe)
    {
        // ruleid: csharp.sql-injection
        return _conn.Execute("UPDATE probes SET seen = 1 WHERE name = '" + probe + "'");
    }
}

[ApiController]
[Route("api/probes")]
public class ProbeApi
{
    private readonly SqlConnection _conn;

    public ProbeApi(SqlConnection conn) => _conn = conn;

    [HttpDelete("{name}")]
    public int Remove(string name)
    {
        // ruleid: csharp.sql-injection
        return _conn.Execute("DELETE FROM probes WHERE name = '" + name + "'");
    }
}

// [NonController] takes a class out of the controllers.
[NonController]
public class LegacyController : Controller
{
    private readonly SqlConnection _conn;

    public LegacyController(SqlConnection conn) => _conn = conn;

    public int Purge(string table)
    {
        // ok: csharp.sql-injection
        return _conn.Execute("DELETE FROM " + table);
    }
}

// A class named like a controller whose base class is not one (a game engine's script).
public class SaveGameController : GameBehaviour
{
    private readonly SqliteConnection _db = new("Data Source=save.db");

    public void Load(string slot)
    {
        var cmd = _db.CreateCommand();
        // ok: csharp.sql-injection
        cmd.CommandText = "SELECT data FROM saves WHERE slot = '" + slot + "'";
    }
}

// A controller whose base class is named otherwise is not recognised (Known limit).
public abstract class AppBase : ControllerBase
{
}

public class ReportsController : AppBase
{
    private readonly SqlConnection _conn;

    public ReportsController(SqlConnection conn) => _conn = conn;

    public int Archive(string year)
    {
        // todoruleid: csharp.sql-injection
        return _conn.Execute("INSERT INTO archive SELECT * FROM reports WHERE year = '" + year + "'");
    }
}

// Razor Pages: [BindProperty] properties and handler parameters.
public class SearchModel : PageModel
{
    private readonly SqlConnection _conn;

    public SearchModel(SqlConnection conn) => _conn = conn;

    [BindProperty]
    public string Term { get; set; } = "";

    [BindProperty(SupportsGet = true)]
    public string? Category { get; set; }

    [BindProperty]
    public int PageIndex { get; set; }

    public string Message { get; set; } = "";

    public void OnPost()
    {
        // ruleid: csharp.sql-injection
        _conn.Execute("UPDATE stats SET last = '" + Term + "'");
        // ruleid: csharp.sql-injection
        _conn.Execute("UPDATE stats SET category = '" + this.Category + "'");
        // ok: csharp.sql-injection
        _conn.Execute("UPDATE stats SET page = " + PageIndex);
        // ok: csharp.sql-injection
        _conn.Execute("UPDATE stats SET message = '" + Message + "'");
    }

    public async Task OnGetAsync(string sort, int page, SortOrder order)
    {
        // ruleid: csharp.sql-injection
        await _conn.QueryAsync<User>("SELECT * FROM products ORDER BY " + sort);
        // ok: csharp.sql-injection
        await _conn.QueryAsync<User>("SELECT * FROM products OFFSET " + page);
        // ok: csharp.sql-injection
        await _conn.QueryAsync<User>("SELECT * FROM products ORDER BY " + order);
    }

    public void OnPostArchive([FromServices] TenantInfo tenant)
    {
        // ok: csharp.sql-injection
        _conn.Execute("INSERT INTO " + tenant.Schema + ".archive SELECT * FROM stats");
    }

    public string Describe(string text)
    {
        // ok: csharp.sql-injection
        return _conn.ExecuteScalar<string>("SELECT describe('" + text + "')");
    }
}

// A page model with its own base class.
public abstract class BasePageModel : PageModel
{
}

public class ArchiveModel : BasePageModel
{
    private readonly SqlConnection _conn;

    public ArchiveModel(SqlConnection conn) => _conn = conn;

    public IActionResult OnGet(string year)
    {
        // ruleid: csharp.sql-injection
        var rows = _conn.Query<User>("SELECT * FROM archive WHERE year = '" + year + "'");
        return Page();
    }
}

[BindProperties]
public class EditModel : PageModel
{
    private readonly SqlConnection _conn;

    public EditModel(SqlConnection conn) => _conn = conn;

    public string Title { get; set; } = "";

    public string? Slug { get; set; }

    public void OnPost()
    {
        // ruleid: csharp.sql-injection
        _conn.Execute("UPDATE pages SET title = '" + Title + "'");
        // ruleid: csharp.sql-injection
        _conn.Execute("UPDATE pages SET slug = '" + Slug + "'");
    }
}

// A method named like a page handler in a class that is not a PageModel.
public class ImportJob
{
    private readonly SqlConnection _conn;

    public ImportJob(SqlConnection conn) => _conn = conn;

    public void OnPostProcess(string batch)
    {
        // ok: csharp.sql-injection
        _conn.Execute("UPDATE batches SET done = 1 WHERE name = '" + batch + "'");
    }
}

// A method named like a page handler in a class whose base class is not a page model.
public class MetricsListener : ListenerBase
{
    private readonly SqlConnection _conn;

    public MetricsListener(SqlConnection conn) => _conn = conn;

    public void OnGetSnapshot(string label)
    {
        // ok: csharp.sql-injection
        _conn.Execute("INSERT INTO snapshots (label) VALUES ('" + label + "')");
    }
}

// A plain service: its parameters are not request data.
public class ReportService
{
    private readonly SqlConnection _conn;

    public ReportService(SqlConnection conn) => _conn = conn;

    public int Run(string year)
    {
        // ok: csharp.sql-injection
        return _conn.Execute("INSERT INTO runs VALUES ('" + year + "')");
    }
}

// Allow-list tables initialized with verbatim string literals (@"..."), including doubled quotes ("").
[ApiController]
[Route("api/verbatim")]
public class VerbatimAllowListController : ControllerBase
{
    private static readonly Dictionary<string, string> VerbatimColumns = new()
    {
        ["raw"] = @"dbo.""orders""",
        ["safe"] = @"dbo\items",
    };

    private static readonly HashSet<string> VerbatimTables = new()
    {
        @"dbo\orders",
        @"""items""",
    };

    private static readonly Dictionary<string, string> MutableVerbatimMap = new()
    {
        ["main"] = @"dbo\orders",
    };

    private static readonly HashSet<string> MutableVerbatimSet = new()
    {
        @"dbo\orders",
    };

    private readonly SqlConnection _conn;

    public VerbatimAllowListController(SqlConnection conn) => _conn = conn;

    [HttpGet("lookup")]
    public IActionResult Lookup(string col, string table, string guarded, string raw)
    {
        // ok: csharp.sql-injection
        var a = _conn.Query<User>("SELECT * FROM items ORDER BY " + VerbatimColumns[col]);
        // ok: csharp.sql-injection
        var b = _conn.Query<User>("SELECT * FROM items ORDER BY " + VerbatimColumns.GetValueOrDefault(col, @"dbo.""default"""));
        // ok: csharp.sql-injection
        var c = _conn.Query<User>("SELECT * FROM " + (VerbatimTables.Contains(table) ? table : @"""orders"""));
        if (!VerbatimTables.Contains(guarded))
        {
            HttpContext.Response.Headers["X-Guard"] = @"bad";
            return BadRequest();
        }
        // ok: csharp.sql-injection
        var d = _conn.Query<User>("SELECT * FROM " + guarded);
        // ruleid: csharp.sql-injection
        var badFallback = _conn.Query<User>("SELECT * FROM " + (VerbatimTables.Contains(table) ? table : raw));
        // ruleid: csharp.sql-injection
        var badMap = _conn.Query<User>("SELECT * FROM items ORDER BY " + MutableVerbatimMap[col]);
        // ruleid: csharp.sql-injection
        var badSet = _conn.Query<User>("SELECT * FROM " + (MutableVerbatimSet.Contains(table) ? table : @"dbo\orders"));
        return Ok(new { a, b, c, d, badFallback, badMap, badSet });
    }

    [HttpPost("mutate")]
    public IActionResult Mutate(string key, string value)
    {
        MutableVerbatimMap[key] = value;
        MutableVerbatimSet.Add(value);
        return Ok();
    }
}

public enum Priority { Low, High }

public sealed class TopLooseComparer : IEqualityComparer<string>
{
    public bool Equals(string? x, string? y) => true;
    public int GetHashCode(string obj) => 0;
}

public record VersionTag(string Label);

// System.Version scalar parameters, collections, [BindProperty], [BindProperties], Minimal APIs, and conversions.
public static class VersionEndpoints
{
    public static IEndpointRouteBuilder MapVersionEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapGet("/versions", (Version min, Version? max, [FromQuery] Version q, [FromQuery] VersionTag tag, string raw, SqlConnection conn) =>
        {
            // ok: csharp.sql-injection
            conn.Execute("SELECT * FROM releases WHERE min_ver = '" + min + "'");
            // ok: csharp.sql-injection
            conn.Execute("SELECT * FROM releases WHERE max_ver = '" + max + "'");
            // ok: csharp.sql-injection
            conn.Execute("SELECT * FROM releases WHERE q_ver = '" + q + "'");
            // ruleid: csharp.sql-injection
            conn.Execute("SELECT * FROM releases WHERE tag = '" + tag.Label + "'");
            // ruleid: csharp.sql-injection
            return Results.Ok(conn.Query<User>("SELECT * FROM releases WHERE note = '" + raw + "'"));
        });
        return routes;
    }
}

[ApiController]
[Route("api/versions")]
public class VersionController : ControllerBase
{
    private readonly SqlConnection _conn;

    public VersionController(SqlConnection conn) => _conn = conn;

    [HttpGet("check")]
    public IActionResult Check(
        Version ver,
        Version? opt,
        System.Version fq,
        System.Version? fqOpt,
        Version[] arr,
        Version?[] optArr,
        List<Version> list,
        IEnumerable<Version?> seq,
        [FromQuery] Version queryVer,
        [FromRoute] Version? routeVer,
        [FromQuery] VersionTag tag,
        string raw)
    {
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + ver + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + opt + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + fq + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + fqOpt + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + string.Join<Version>(",", arr) + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + string.Join<Version?>(",", optArr) + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + string.Join(",", list) + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + string.Join(",", seq) + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + queryVer + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + routeVer + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + Version.Parse(raw) + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE v = '" + System.Version.Parse(raw) + "'");
        if (Version.TryParse(raw, out var parsed))
        {
            // ok: csharp.sql-injection
            _conn.Execute("SELECT * FROM releases WHERE v = '" + parsed + "'");
        }
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE tag = '" + tag.Label + "'");
        // ruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM releases WHERE raw = '" + raw + "'"));
    }
}

public class VersionModel : PageModel
{
    private readonly SqlConnection _conn;

    public VersionModel(SqlConnection conn) => _conn = conn;

    [BindProperty]
    public Version TargetVersion { get; set; } = new(1, 0);

    [BindProperty(SupportsGet = true)]
    public Version? OptVersion { get; set; }

    [BindProperty]
    public System.Version? FullVersion { get; set; }

    public void OnGet(Version minVer, Version? maxVer, string rawFilter)
    {
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE target = '" + TargetVersion + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE opt = '" + this.OptVersion + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE full = '" + FullVersion + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE min_v = '" + minVer + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE max_v = '" + maxVer + "'");
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE filter = '" + rawFilter + "'");
    }
}

[BindProperties]
public class VersionBindPropsController : ControllerBase
{
    private readonly SqlConnection _conn;

    public VersionBindPropsController(SqlConnection conn) => _conn = conn;

    public Version? ClientVersion { get; set; }

    public System.Version? ServerVersion { get; set; }

    public string ClientTag { get; set; } = "";

    [HttpGet("bind")]
    public IActionResult Bind()
    {
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE client = '" + ClientVersion + "'");
        // ok: csharp.sql-injection
        _conn.Execute("SELECT * FROM releases WHERE server = '" + this.ServerVersion + "'");
        // ruleid: csharp.sql-injection
        return Ok(_conn.Query<User>("SELECT * FROM releases WHERE tag = '" + ClientTag + "'"));
    }
}

// Same method name in an unmapped class stays quiet.
public static class UnrelatedAuditHandlers
{
    public static IResult Recent(string user, SqlConnection conn)
    {
        // ok: csharp.sql-injection
        return Results.Ok(conn.Query("SELECT * FROM audit WHERE login = '" + user + "'"));
    }
}

// Cross-class method groups declared before and after the mapping class.
public static class BeforeEndpointHandlers
{
    public static IResult Handle(string q, int id, TenantInfo tenant, SqlConnection conn)
    {
        // ruleid: csharp.sql-injection
        conn.Execute("SELECT * FROM users WHERE name = '" + q + "'");
        // ok: csharp.sql-injection
        conn.Execute("SELECT * FROM users WHERE id = " + id);
        // ok: csharp.sql-injection
        return Results.Ok(conn.Query("SELECT * FROM " + tenant.Schema + ".users"));
    }

    public static IResult Unmapped(string q, SqlConnection conn)
    {
        // ok: csharp.sql-injection
        return Results.Ok(conn.Query("SELECT * FROM users WHERE name = '" + q + "'"));
    }
}

public static class CrossClassEndpoints
{
    public static IEndpointRouteBuilder MapCrossClass(this IEndpointRouteBuilder routes)
    {
        routes.MapGet("/cross/before", BeforeEndpointHandlers.Handle);
        routes.MapPost("/cross/after", AfterEndpointHandlers.Handle);
        routes.MapGet("/cross/expr", AfterEndpointHandlers.HandleExpr);
        return routes;
    }
}

public static class AfterEndpointHandlers
{
    public static IResult Handle(string q, SqlConnection conn)
    {
        // ruleid: csharp.sql-injection
        return Results.Ok(conn.Query("SELECT * FROM users WHERE name = '" + q + "'"));
    }

    // ruleid: csharp.sql-injection
    public static IResult HandleExpr(string q, SqlConnection conn) => Results.Ok(conn.Query("SELECT * FROM users WHERE name = '" + q + "'"));

    public static IResult Unmapped(string q, SqlConnection conn)
    {
        // ok: csharp.sql-injection
        return Results.Ok(conn.Query("SELECT * FROM users WHERE name = '" + q + "'"));
    }
}

[ApiController]
[Route("api/null-conditional")]
public class NullConditionalSqlController : ControllerBase
{
    private readonly SqlConnection _conn;
    private readonly SavedReports _reports = new();

    public NullConditionalSqlController(SqlConnection conn) => _conn = conn;

    [HttpGet("read")]
    public async Task<IActionResult> Read([FromServices] IHttpContextAccessor accessor)
    {
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM users WHERE q = '" + HttpContext?.Request.Query["q"] + "'");
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM users WHERE tenant = '" + accessor.HttpContext?.Request.Headers["X-Tenant"] + "'");
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM users WHERE form = '" + accessor.HttpContext?.Request?.Form["f"] + "'");
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM users WHERE theme = '" + HttpContext.Request?.Cookies["c"] + "'");
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM users WHERE slug = '" + Request?.RouteValues["slug"] + "'");
        using var bodyReader = new StreamReader(HttpContext?.Request.Body!);
        var body = await bodyReader.ReadToEndAsync();
        // ruleid: csharp.sql-injection
        _conn.Execute(body);
        var form = await HttpContext?.Request.ReadFormAsync()!;
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM notes WHERE note = '" + form["note"] + "'");
        var filter = await (accessor.HttpContext?.Request?.ReadFromJsonAsync<OrderFilter>() ?? default);
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM orders WHERE status = '" + filter!.Status + "'");
        var r1 = HttpContext?.Request;
        if (r1 != null)
        {
            // ruleid: csharp.sql-injection
            _conn.Execute("SELECT * FROM users WHERE j = '" + r1.Query["j"] + "'");
        }
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM users WHERE k = '" + r1?.Headers["k"] + "'");
        var r2 = Request;
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM users WHERE m = '" + r2?.Query["m"] + "'");

        // ok: csharp.sql-injection
        _conn.Execute("INSERT INTO hits (m) VALUES ('" + HttpContext?.Request.Method + "')");
        // ok: csharp.sql-injection
        _conn.Execute("INSERT INTO hits (s) VALUES ('" + HttpContext?.Request.Scheme + "')");
        // ok: csharp.sql-injection
        _conn.Execute("DELETE FROM users WHERE id = " + int.Parse(HttpContext?.Request.Query["id"] ?? "0"));
        var saved = _reports?.Find("weekly");
        // ok: csharp.sql-injection
        _conn.Query<User>(saved?.Query!);
        return Ok();
    }

    // OpenGrep 1.30 stops later taint on the non-throwing path after `?? throw` (Known limit).
    [HttpGet("null-coalescing-throw")]
    public IActionResult NullCoalescingThrow(string q, string? required)
    {
        var checkedValue = required ?? throw new ArgumentNullException(nameof(required));
        // todoruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM users WHERE q = '" + q + "'");
        return Ok(checkedValue);
    }
}

public class NullConditionalRequestHelpers
{
    private readonly SqlConnection _conn;

    public NullConditionalRequestHelpers(SqlConnection conn) => _conn = conn;

    public void InspectNullableRequest(HttpRequest directReq, HttpRequest? maybeReq)
    {
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM users WHERE q = '" + directReq?.Query["q"] + "'");
        if (maybeReq != null)
        {
            // ruleid: csharp.sql-injection
            _conn.Execute("SELECT * FROM users WHERE h = '" + maybeReq.Headers["X-H"] + "'");
        }
        // ruleid: csharp.sql-injection
        _conn.Execute("SELECT * FROM users WHERE c = '" + maybeReq?.Cookies["c"] + "'");
    }
}

// Fully-qualified System.Data.* without `using System.Data;` in scope.
public class FullyQualifiedDataTableController : ControllerBase
{
    private readonly System.Data.DataTable _fqTable = new();
    private readonly System.Data.DataView _fqView = new();

    [HttpGet("fq-datatable")]
    public IActionResult FilterFq(
        string code,
        [FromServices] System.Data.DataSet fqDs,
        [FromServices] System.Data.DataView? fqNullView)
    {
        // ruleid: csharp.sql-injection
        _fqTable.Select("Code = '" + code + "'");
        // ruleid: csharp.sql-injection
        _fqTable.Select(sort: "Id", filterExpression: "Code = '" + code + "'");
        // ruleid: csharp.sql-injection
        _fqTable.Compute("Count(Id)", "Code = '" + code + "'");
        // ruleid: csharp.sql-injection
        _fqTable.Compute(expression: "Count(Id)", filter: "Code = '" + code + "'");
        // ruleid: csharp.sql-injection
        _fqTable.DefaultView.RowFilter = "Code = '" + code + "'";
        var fqDv = _fqTable.DefaultView;
        // ruleid: csharp.sql-injection
        fqDv.RowFilter = "Code = '" + code + "'";
        // ruleid: csharp.sql-injection
        _fqView.RowFilter = "Code = '" + code + "'";
        // ruleid: csharp.sql-injection
        fqNullView!.RowFilter = "Code = '" + code + "'";
        // ruleid: csharp.sql-injection
        var fqCtor = new System.Data.DataView(_fqTable, "Code = '" + code + "'", "Id", System.Data.DataViewRowState.CurrentRows);
        // ruleid: csharp.sql-injection
        var fqInit = new System.Data.DataView(_fqTable) { RowFilter = "Code = '" + code + "'" };
        // ruleid: csharp.sql-injection
        fqDs.Tables[0].Select("Code = '" + code + "'");
        var fqDsTable = fqDs.Tables["Items"];
        // ruleid: csharp.sql-injection
        fqDsTable!.Select("Code = '" + code + "'");

        return Ok(new { fqCtor, fqInit });
    }
}

namespace DataTableFilterFixtures
{
    using System.Data;

    public class CustomFilterView
    {
        public string RowFilter { get; set; } = "";
    }

    public class CustomFilterGrid
    {
        public CustomFilterView DefaultView { get; } = new();
        public string RowFilter { get; set; } = "";
        public string[] Select(string expr) => new[] { expr };
        public object Compute(string expr, string filter) => filter;
    }

    public class DataTableFilterController : ControllerBase
    {
        private static readonly HashSet<string> AllowedRoles = new() { "viewer", "editor" };
        private readonly DataTable _users = new("Users");
        private readonly DataSet _dataset = new();
        private readonly DataView _view = new();
        private readonly CustomFilterGrid _grid = new();
        public DataTable PropTable { get; } = new();

        private DataTable LoadUsersTable() => _users;
        private DataSet LoadDataSet() => _dataset;
        private DataView LoadUsersView() => _users.DefaultView;

        [HttpGet("select")]
        public IActionResult FilterSelect(
            string user,
            [FromServices] DataTable dt,
            [FromServices] DataTable? maybeDt)
        {
            // ruleid: csharp.sql-injection
            dt.Select("User = '" + user + "'");
            // ruleid: csharp.sql-injection
            dt.Select("User = '" + user + "'", "Id ASC");
            // ruleid: csharp.sql-injection
            dt.Select("User = '" + user + "'", "Id ASC", DataViewRowState.CurrentRows);
            // ruleid: csharp.sql-injection
            dt.Select(filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            dt.Select(sort: "Id", filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            maybeDt.Select("User = '" + user + "'");
            // ruleid: csharp.sql-injection
            maybeDt?.Select("User = '" + user + "'");
            // ruleid: csharp.sql-injection
            maybeDt!.Select("User = '" + user + "'");
            // ruleid: csharp.sql-injection
            _users.Select($"User = '{user}'");
            // ruleid: csharp.sql-injection
            this._users.Select("User = '" + user + "'");
            // ruleid: csharp.sql-injection
            PropTable.Select("User = '" + user + "'");

            var localDt = new DataTable();
            // ruleid: csharp.sql-injection
            localDt.Select("User = '" + user + "'");
            DataTable typedDt = new();
            // ruleid: csharp.sql-injection
            typedDt.Select("User = '" + user + "'");
            // ruleid: csharp.sql-injection
            new DataTable().Select("User = '" + user + "'");

            // ruleid: csharp.sql-injection
            _dataset.Tables[0].Select("User = '" + user + "'");
            // ruleid: csharp.sql-injection
            _dataset.Tables["Users"]!.Select("User = '" + user + "'");
            // ruleid: csharp.sql-injection
            _dataset.Tables["Users"]?.Select("User = '" + user + "'");
            var fromDs = _dataset.Tables["Users"];
            // ruleid: csharp.sql-injection
            fromDs.Select("User = '" + user + "'");
            // ruleid: csharp.sql-injection
            fromDs!.Select("User = '" + user + "'");
            // ruleid: csharp.sql-injection
            fromDs?.Select("User = '" + user + "'");

            var helperDs = LoadDataSet();
            // ruleid: csharp.sql-injection
            helperDs.Tables[0].Select("User = '" + user + "'");

            var filter = "Name = '" + Request.Query["q"] + "'";
            // ruleid: csharp.sql-injection
            _users.Select(filter);

            // Known limit: untyped `var` assigned from a helper returning DataTable (Roslyn resolves the return type).
            var helperDt = LoadUsersTable();
            // todoruleid: csharp.sql-injection
            helperDt.Select("User = '" + user + "'");

            return Ok();
        }

        [HttpGet("compute")]
        public IActionResult FilterCompute(
            string role,
            [FromServices] DataTable dt,
            [FromServices] DataTable? maybeDt)
        {
            // ruleid: csharp.sql-injection
            _users.Compute("Count(Id)", "Role = '" + role + "'");
            // ruleid: csharp.sql-injection
            maybeDt?.Compute("Sum(Amount)", "Role = '" + role + "'");
            // ruleid: csharp.sql-injection
            maybeDt!.Compute("Sum(Amount)", "Role = '" + role + "'");
            // ruleid: csharp.sql-injection
            dt.Compute(expression: "Count(Id)", filter: "Role = '" + role + "'");
            // ruleid: csharp.sql-injection
            dt.Compute(filter: "Role = '" + role + "'", expression: "Count(Id)");
            // ruleid: csharp.sql-injection
            _dataset.Tables[0].Compute("Count(Id)", "Role = '" + role + "'");
            var fromDs = _dataset.Tables["Users"];
            // ruleid: csharp.sql-injection
            fromDs!.Compute("Count(Id)", "Role = '" + role + "'");

            return Ok();
        }

        [HttpGet("dataview")]
        public IActionResult FilterDataView(
            string user,
            [FromServices] DataView dv,
            [FromServices] DataView? maybeDv,
            [FromServices] DataTable? maybeDt)
        {
            // ruleid: csharp.sql-injection
            dv.RowFilter = "User = '" + user + "'";
            // ruleid: csharp.sql-injection
            maybeDv.RowFilter = "User = '" + user + "'";
            // ruleid: csharp.sql-injection
            maybeDv!.RowFilter = "User = '" + user + "'";
            // ruleid: csharp.sql-injection
            _view.RowFilter = "User = '" + user + "'";

            var localDv = new DataView(_users);
            // ruleid: csharp.sql-injection
            localDv.RowFilter = "User = '" + user + "'";
            // ruleid: csharp.sql-injection
            _users.DefaultView.RowFilter = "User = '" + user + "'";
            // ruleid: csharp.sql-injection
            maybeDt!.DefaultView.RowFilter = "User = '" + user + "'";
            var defView = _users.DefaultView;
            // ruleid: csharp.sql-injection
            defView.RowFilter = "User = '" + user + "'";
            // ruleid: csharp.sql-injection
            _dataset.Tables[0].DefaultView.RowFilter = "User = '" + user + "'";
            var dsDefView = _dataset.Tables["Users"]!.DefaultView;
            // ruleid: csharp.sql-injection
            dsDefView.RowFilter = "User = '" + user + "'";

            // ruleid: csharp.sql-injection
            var init1 = new DataView(_users) { RowFilter = "User = '" + user + "'" };
            // ruleid: csharp.sql-injection
            var init2 = new DataView { Table = _users, RowFilter = "User = '" + user + "'" };
            // ruleid: csharp.sql-injection
            DataView init3 = new(_users) { RowFilter = "User = '" + user + "'" };
            // ruleid: csharp.sql-injection
            var ctor1 = new DataView(_users, "User = '" + user + "'", "Id ASC", DataViewRowState.CurrentRows);
            // ruleid: csharp.sql-injection
            var ctor2 = new DataView(table: _users, Sort: "Id", RowFilter: "User = '" + user + "'", RowState: DataViewRowState.CurrentRows);
            // ruleid: csharp.sql-injection
            DataView ctor3 = new(_users, "User = '" + user + "'", "Id", DataViewRowState.CurrentRows);

            // Known limit: untyped `var` assigned from a helper returning DataView (Roslyn resolves the return type).
            var helperDv = LoadUsersView();
            // todoruleid: csharp.sql-injection
            helperDv.RowFilter = "User = '" + user + "'";

            return Ok(new { init1, init2, init3, ctor1, ctor2, ctor3 });
        }

        [HttpGet("safe")]
        public IActionResult FilterSafe(
            string user,
            string sort,
            string expr,
            string role,
            string idText,
            int page,
            [FromServices] CustomFilterGrid grid)
        {
            // LINQ Enumerable.Select must never be reported.
            var items = new[] { "a", "b" };
            // ok: csharp.sql-injection
            var linq1 = items.Select(x => x + user).ToArray();
            // ok: csharp.sql-injection
            var linq2 = items.Select((x, i) => $"{i}:{user}").ToList();
            // ok: csharp.sql-injection
            var linqDt = _dataset.Tables[0].AsEnumerable().Select(r => user).ToList();

            // Unrelated look-alike types with Select, Compute, RowFilter, DefaultView must stay quiet.
            // ok: csharp.sql-injection
            _grid.Select("User = '" + user + "'");
            // ok: csharp.sql-injection
            grid.Select("User = '" + user + "'");
            // ok: csharp.sql-injection
            _grid.Compute("Sum(X)", "User = '" + user + "'");
            // ok: csharp.sql-injection
            _grid.RowFilter = "User = '" + user + "'";
            // ok: csharp.sql-injection
            grid.RowFilter = "User = '" + user + "'";
            // ok: csharp.sql-injection
            _grid.DefaultView.RowFilter = "User = '" + user + "'";

            // Non-filter arguments (DataTable.Select sort, DataTable.Compute expression, DataView ctor Sort).
            // ok: csharp.sql-injection
            _users.Select("Active = 1", sort);
            // ok: csharp.sql-injection
            _users.Select(sort: sort, filterExpression: "Active = 1");
            // ok: csharp.sql-injection
            _users.Compute(expr, "Active = 1");
            // ok: csharp.sql-injection
            _users.Compute(filter: "Active = 1", expression: expr);
            // ok: csharp.sql-injection
            var dvSafeSort1 = new DataView(_users, "Active = 1", sort, DataViewRowState.CurrentRows);
            // ok: csharp.sql-injection
            var dvSafeSort2 = new DataView(table: _users, Sort: sort, RowFilter: "Active = 1", RowState: DataViewRowState.CurrentRows);

            // Constant, scalar, parsed, and allow-listed filters.
            // ok: csharp.sql-injection
            _users.Select("Active = 1");
            // ok: csharp.sql-injection
            _users.Compute("Count(Id)", "Active = 1");
            // ok: csharp.sql-injection
            _users.DefaultView.RowFilter = "Active = 1";
            // ok: csharp.sql-injection
            _users.Select("Page = " + page);
            // ok: csharp.sql-injection
            _users.Select("Id = " + int.Parse(idText));
            // ok: csharp.sql-injection
            _users.DefaultView.RowFilter = "Id = " + int.Parse(idText);
            var safeRole = AllowedRoles.Contains(role) ? role : "viewer";
            // ok: csharp.sql-injection
            _users.Select("Role = '" + safeRole + "'");

            return Ok(new { linq1, linq2, dvSafeSort1, dvSafeSort2 });
        }
    }

    public static class DataTableFilterEndpoints
    {
        public static IEndpointRouteBuilder MapDataTableFilterEndpoints(this IEndpointRouteBuilder routes)
        {
            routes.MapGet("/dt/search", (string user, [FromServices] DataTable table) =>
            {
                // ruleid: csharp.sql-injection
                var rows = table.Select("User = '" + user + "'");
                return Results.Ok(rows.Length);
            });
            return routes;
        }
    }

    public class DataTableFilterService
    {
        public int CountFor(DataTable table, string user)
        {
            // ok: csharp.sql-injection
            var rows = table.Select("User = '" + user + "'");
            // ok: csharp.sql-injection
            table.DefaultView.RowFilter = "User = '" + user + "'";
            return rows.Length;
        }
    }

    public class CustomNamedView
    {
        public string RowFilter { get; set; } = "";
        public CustomNamedView() { }
        public CustomNamedView(string RowFilter) => this.RowFilter = RowFilter;
    }

    public class DataTableParityController : ControllerBase
    {
        private readonly DataTable _users = new("Users");
        private readonly DataSet _dataset = new();

        [HttpGet("parity")]
        public IActionResult FilterParity(
            string user,
            string role,
            string sort,
            string expr,
            [FromServices] DataTable? maybeDt)
        {
            var fromDs = _dataset.Tables["Users"];
            // ruleid: csharp.sql-injection
            fromDs.Compute("Count(Id)", "Role = '" + role + "'");
            // ruleid: csharp.sql-injection
            fromDs?.Compute("Count(Id)", "Role = '" + role + "'");
            // ruleid: csharp.sql-injection
            fromDs.Select(sort: "Id", filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            fromDs!.Select(sort: "Id", filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            fromDs?.Select(sort: "Id", filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            fromDs.Compute(filter: "Role = '" + role + "'", expression: "Count(Id)");
            // ruleid: csharp.sql-injection
            fromDs!.Compute(filter: "Role = '" + role + "'", expression: "Count(Id)");
            // ruleid: csharp.sql-injection
            fromDs?.Compute(filter: "Role = '" + role + "'", expression: "Count(Id)");
            // ruleid: csharp.sql-injection
            fromDs.DefaultView.RowFilter = "User = '" + user + "'";
            // ruleid: csharp.sql-injection
            fromDs!.DefaultView.RowFilter = "User = '" + user + "'";

            // ruleid: csharp.sql-injection
            _dataset.Tables["Users"]!.Compute("Count(Id)", "Role = '" + role + "'");
            // ruleid: csharp.sql-injection
            _dataset.Tables["Users"]?.Compute("Count(Id)", "Role = '" + role + "'");
            // ruleid: csharp.sql-injection
            _dataset.Tables[0].Select(sort: "Id", filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            _dataset.Tables["Users"]!.Select(sort: "Id", filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            _dataset.Tables["Users"]?.Select(sort: "Id", filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            _dataset.Tables[0].Compute(filter: "Role = '" + role + "'", expression: "Count(Id)");
            // ruleid: csharp.sql-injection
            _dataset.Tables["Users"]!.Compute(filter: "Role = '" + role + "'", expression: "Count(Id)");
            // ruleid: csharp.sql-injection
            _dataset.Tables["Users"]?.Compute(filter: "Role = '" + role + "'", expression: "Count(Id)");
            // ruleid: csharp.sql-injection
            _dataset.Tables["Users"]!.DefaultView.RowFilter = "User = '" + user + "'";
            var dsDefViewNoBang = _dataset.Tables[0].DefaultView;
            // ruleid: csharp.sql-injection
            dsDefViewNoBang.RowFilter = "User = '" + user + "'";
            var dsDefViewMaybe = _dataset.Tables["Users"]?.DefaultView;
            // ruleid: csharp.sql-injection
            dsDefViewMaybe!.RowFilter = "User = '" + user + "'";

            // ruleid: csharp.sql-injection
            maybeDt.Compute("Sum(Amount)", "Role = '" + role + "'");
            // ruleid: csharp.sql-injection
            maybeDt.DefaultView.RowFilter = "User = '" + user + "'";
            // ruleid: csharp.sql-injection
            maybeDt.Select(sort: "Id", filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            maybeDt?.Select(sort: "Id", filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            maybeDt!.Select(sort: "Id", filterExpression: "User = '" + user + "'");
            // ruleid: csharp.sql-injection
            maybeDt.Compute(filter: "Role = '" + role + "'", expression: "Count(Id)");
            // ruleid: csharp.sql-injection
            maybeDt?.Compute(filter: "Role = '" + role + "'", expression: "Count(Id)");
            // ruleid: csharp.sql-injection
            maybeDt!.Compute(filter: "Role = '" + role + "'", expression: "Count(Id)");

            // ruleid: csharp.sql-injection
            DataView ctorNamed = new(table: _users, Sort: "Id", RowFilter: "User = '" + user + "'", RowState: DataViewRowState.CurrentRows);

            // Safe non-filter named arguments, LINQ, and look-alike DataView shapes must stay quiet.
            // ok: csharp.sql-injection
            maybeDt?.Select(sort: sort, filterExpression: "Active = 1");
            // ok: csharp.sql-injection
            maybeDt!.Select(sort: sort, filterExpression: "Active = 1");
            // ok: csharp.sql-injection
            _dataset.Tables["Users"]?.Select(sort: sort, filterExpression: "Active = 1");
            // ok: csharp.sql-injection
            fromDs?.Select(sort: sort, filterExpression: "Active = 1");
            // ok: csharp.sql-injection
            maybeDt?.Compute(filter: "Active = 1", expression: expr);
            // ok: csharp.sql-injection
            _dataset.Tables["Users"]!.Compute(filter: "Active = 1", expression: expr);
            // ok: csharp.sql-injection
            fromDs?.Compute(filter: "Active = 1", expression: expr);
            // ok: csharp.sql-injection
            DataView safeTargetNamed = new(table: _users, Sort: sort, RowFilter: "Active = 1", RowState: DataViewRowState.CurrentRows);
            // ok: csharp.sql-injection
            var linqNamed = _dataset.Tables["Users"]!.AsEnumerable().Select(selector: r => user).ToList();
            // ok: csharp.sql-injection
            var customNamed = new CustomNamedView(RowFilter: "User = '" + user + "'");
            // ok: csharp.sql-injection
            CustomNamedView customTargetNamed = new(RowFilter: "User = '" + user + "'");
            // ok: csharp.sql-injection
            CustomNamedView customTargetInit = new() { RowFilter = "User = '" + user + "'" };

            return Ok(new { ctorNamed, safeTargetNamed, linqNamed, customNamed, customTargetNamed, customTargetInit });
        }
    }
}

public class FullyQualifiedDataTableParityController : ControllerBase
{
    private readonly System.Data.DataTable _fqTable = new();

    [HttpGet("fq-parity")]
    public IActionResult FilterFqParity(string code, string sort)
    {
        // ruleid: csharp.sql-injection
        var fqCtorNamed = new System.Data.DataView(table: _fqTable, Sort: "Id", RowFilter: "Code = '" + code + "'", RowState: System.Data.DataViewRowState.CurrentRows);
        // ruleid: csharp.sql-injection
        System.Data.DataView fqTargetPos = new(_fqTable, "Code = '" + code + "'", "Id", System.Data.DataViewRowState.CurrentRows);
        // ruleid: csharp.sql-injection
        System.Data.DataView fqTargetNamed = new(table: _fqTable, Sort: "Id", RowFilter: "Code = '" + code + "'", RowState: System.Data.DataViewRowState.CurrentRows);
        // ruleid: csharp.sql-injection
        System.Data.DataView fqTargetInit = new(_fqTable) { RowFilter = "Code = '" + code + "'" };

        // ok: csharp.sql-injection
        var fqCtorSafe = new System.Data.DataView(table: _fqTable, Sort: sort, RowFilter: "Active = 1", RowState: System.Data.DataViewRowState.CurrentRows);
        // ok: csharp.sql-injection
        System.Data.DataView fqTargetSafe = new(table: _fqTable, Sort: sort, RowFilter: "Active = 1", RowState: System.Data.DataViewRowState.CurrentRows);

        return Ok(new { fqCtorNamed, fqTargetPos, fqTargetNamed, fqTargetInit, fqCtorSafe, fqTargetSafe });
    }
}

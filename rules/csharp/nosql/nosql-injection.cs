using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using MongoDB.Bson;
using MongoDB.Bson.Serialization;
using MongoDB.Driver;

var app = WebApplication.Create(args);

// Minimal APIs: route, query and form inputs into MongoDB JSON filters and BSON parsing.
app.MapGet("/users", (string name, IMongoCollection<UserRecord> users) =>
{
    // ruleid: csharp.nosql-injection
    var doc = BsonDocument.Parse("{ \"name\": \"" + name + "\" }");
    // Already reported at BsonDocument.Parse; passing the parsed document is not reported again.
    // ok: csharp.nosql-injection
    return Results.Ok(users.Find(doc));
});

app.MapGet("/users/{slug}", (string slug, int age, IMongoCollection<UserRecord> users) =>
{
    // ruleid: csharp.nosql-injection
    var found = users.Find($"{{\"slug\": \"{slug}\"}}");
    // Numbers cannot inject JSON operators or JavaScript.
    // ok: csharp.nosql-injection
    var byAge = users.Find("{ \"age\": " + age + " }");
    return Results.Ok(found);
});

app.MapPost("/users/search", async (HttpContext context, IMongoCollection<UserRecord> users) =>
{
    var form = await context.Request.ReadFormAsync();
    var expr = form["filter"].ToString();
    // ruleid: csharp.nosql-injection
    var js = new BsonJavaScript(expr);
    // ruleid: csharp.nosql-injection
    var jf = new JsonFilterDefinition<UserRecord>(expr);
    // Already reported at JsonFilterDefinition; passing it to Find is not reported again.
    // ok: csharp.nosql-injection
    return Results.Ok(users.Find(jf));
});

// A lambda given to another API is not a request handler.
Retry.Run("warmup", (string raw) =>
{
    // ok: csharp.nosql-injection
    BsonDocument.Parse(raw);
});

app.Run();

public record UserQuery(string Name, string FilterJson);
public record UserRecord(string Id, string Name, int Age, string Role);
public enum UserStatus { Active, Archived }

[ApiController]
[Route("api/[controller]")]
public class AccountsController : ControllerBase
{
    private static readonly Dictionary<string, string> PresetFilters = new()
    {
        ["active"] = "{ \"status\": \"active\" }",
        ["recent"] = "{ \"recent\": true }",
    };
    private static readonly HashSet<string> AllowedPresets = new() { "active", "recent" };
    private static readonly Dictionary<string, string> MutableFilters = new() { ["active"] = "{ \"status\": \"active\" }" };

    private readonly IMongoCollection<UserRecord> _users;
    private readonly IMongoDatabase _db;
    private readonly IClientSessionHandle _session;
    private readonly IUserStore _store;
    private readonly FilterDefinitionBuilder<UserRecord> _filterBuilder;

    public AccountsController(IMongoCollection<UserRecord> users, IMongoDatabase db, IClientSessionHandle session, IUserStore store, FilterDefinitionBuilder<UserRecord> filterBuilder)
    {
        _users = users;
        _db = db;
        _session = session;
        _store = store;
        _filterBuilder = filterBuilder;
    }

    // Raw JSON / BSON parsing and deserialization sinks.
    [HttpGet("parse")]
    public IActionResult ParseFilter(string name, string rawJson)
    {
        // ruleid: csharp.nosql-injection
        var doc = BsonDocument.Parse("{ \"name\": \"" + name + "\" }");
        // ruleid: csharp.nosql-injection
        BsonDocument.TryParse(rawJson, out var parsed);
        // ruleid: csharp.nosql-injection
        var deserialized = BsonSerializer.Deserialize<BsonDocument>(rawJson);
        // ruleid: csharp.nosql-injection
        var byType = BsonSerializer.Deserialize(rawJson, typeof(BsonDocument));
        // ruleid: csharp.nosql-injection
        var jsonDef = new JsonFilterDefinition<UserRecord>("{ \"name\": \"" + name + "\" }");
        // Not double-reported when passed to Find.
        // ok: csharp.nosql-injection
        _users.Find(parsed);
        // ok: csharp.nosql-injection
        _users.Find(deserialized);
        // ok: csharp.nosql-injection
        _users.Find(jsonDef);
        return Ok(doc);
    }

    // JavaScript execution and $where sinks.
    [HttpGet("script")]
    public IActionResult ScriptFilter(string expr, string scopeExpr)
    {
        // ruleid: csharp.nosql-injection
        var js = new BsonJavaScript("this.name == '" + expr + "'");
        // ruleid: csharp.nosql-injection
        var scoped = new BsonJavaScriptWithScope(scopeExpr, new BsonDocument());
        // ruleid: csharp.nosql-injection
        var whereDoc = new BsonDocument("$where", "this.name == '" + expr + "'");
        // Not double-reported when passed to Find.
        // ok: csharp.nosql-injection
        _users.Find(whereDoc);
        // ruleid: csharp.nosql-injection
        var whereElem = new BsonElement("$where", expr);
        var mutable = new BsonDocument();
        // ruleid: csharp.nosql-injection
        mutable.Add("$where", expr);
        var indexed = new BsonDocument();
        // ruleid: csharp.nosql-injection
        indexed["$where"] = expr;
        return Ok();
    }

    // Implicit string FilterDefinition<T> across IMongoCollection operations.
    [HttpPost("ops")]
    public async Task<IActionResult> CollectionOps([FromBody] UserQuery body, string extra)
    {
        var filterJson = string.Format("{{ \"name\": \"{0}\" }}", body.Name);
        var update = Builders<UserRecord>.Update.Set(x => x.Role, "member");
        var replacement = new UserRecord("1", "fixed", 30, "member");

        // ruleid: csharp.nosql-injection
        _users.Find(filterJson);
        // ruleid: csharp.nosql-injection
        _users.Find(_session, filterJson);
        // ruleid: csharp.nosql-injection
        await _users.FindAsync(body.FilterJson);
        // ruleid: csharp.nosql-injection
        _users.FindSync(body.FilterJson);
        // ruleid: csharp.nosql-injection
        _users.DeleteOne(filterJson);
        // ruleid: csharp.nosql-injection
        await _users.DeleteOneAsync(filterJson);
        // ruleid: csharp.nosql-injection
        _users.DeleteMany(filterJson);
        // ruleid: csharp.nosql-injection
        await _users.DeleteManyAsync(filterJson);
        // ruleid: csharp.nosql-injection
        _users.UpdateOne(filterJson, update);
        // ruleid: csharp.nosql-injection
        await _users.UpdateOneAsync(filterJson, update);
        // ruleid: csharp.nosql-injection
        _users.UpdateMany(filterJson, update);
        // ruleid: csharp.nosql-injection
        await _users.UpdateManyAsync(filterJson, update);
        // ruleid: csharp.nosql-injection
        _users.ReplaceOne(filterJson, replacement);
        // ruleid: csharp.nosql-injection
        await _users.ReplaceOneAsync(filterJson, replacement);
        // ruleid: csharp.nosql-injection
        _users.CountDocuments(filterJson);
        // ruleid: csharp.nosql-injection
        await _users.CountDocumentsAsync(filterJson);
        // ruleid: csharp.nosql-injection
        _users.FindOneAndDelete(filterJson);
        // ruleid: csharp.nosql-injection
        await _users.FindOneAndDeleteAsync(filterJson);
        // ruleid: csharp.nosql-injection
        _users.FindOneAndUpdate(filterJson, update);
        // ruleid: csharp.nosql-injection
        await _users.FindOneAndUpdateAsync(filterJson, update);
        // ruleid: csharp.nosql-injection
        _users.FindOneAndReplace(filterJson, replacement);
        // ruleid: csharp.nosql-injection
        await _users.FindOneAndReplaceAsync(filterJson, replacement);

        // Local var from GetCollection and inline GetCollection call.
        var col = _db.GetCollection<UserRecord>("users");
        // ruleid: csharp.nosql-injection
        col.Find("{ \"name\": \"" + extra + "\" }");
        // ruleid: csharp.nosql-injection
        _db.GetCollection<UserRecord>("users").DeleteOne("{ \"name\": \"" + extra + "\" }");
        // Explicit FilterDefinition<T> variable assigned from a tainted string.
        FilterDefinition<UserRecord> implicitFilter = "{ \"name\": \"" + extra + "\" }";
        // ruleid: csharp.nosql-injection
        _users.Find(implicitFilter);
        return Ok();
    }

    // Request properties (Query, Headers, Cookies, StringBuilder, TryGetValue).
    [HttpGet("request-parts")]
    public IActionResult RequestParts()
    {
        var sb = new StringBuilder("{ \"name\": \"");
        sb.Append(Request.Query["name"].ToString()).Append("\" }");
        // ruleid: csharp.nosql-injection
        BsonDocument.Parse(sb.ToString());
        // ruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"role\": \"" + Request.Headers["X-Role"] + "\" }");
        // ruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"tag\": \"" + Request.Cookies["tag"] + "\" }");
        if (Request.Query.TryGetValue("q", out var qVal))
        {
            // ruleid: csharp.nosql-injection
            _users.Find("{ \"q\": \"" + qVal + "\" }");
        }
        return Ok();
    }

    // Safe forms: typed FilterDefinitionBuilder, lambda filters, typed BsonDocument field value,
    // ObjectId.Parse, scalars, constants, and allow-lists.
    [HttpGet("safe")]
    public IActionResult Safe(string name, string id, string preset, string role, int minAge, string[] roles, UserStatus status)
    {
        // ok: csharp.nosql-injection
        var f1 = Builders<UserRecord>.Filter.Eq(x => x.Name, name);
        // ok: csharp.nosql-injection
        _users.Find(f1);
        // ok: csharp.nosql-injection
        var f2 = Builders<UserRecord>.Filter.Eq("Name", name);
        // ok: csharp.nosql-injection
        _users.Find(f2);
        // ok: csharp.nosql-injection
        var f3 = Builders<UserRecord>.Filter.And(
            Builders<UserRecord>.Filter.Gt(x => x.Age, minAge),
            Builders<UserRecord>.Filter.Lt(x => x.Age, 120));
        // ok: csharp.nosql-injection
        _users.Find(f3);
        // ok: csharp.nosql-injection
        var f4 = Builders<UserRecord>.Filter.Or(
            Builders<UserRecord>.Filter.Eq(x => x.Name, name),
            Builders<UserRecord>.Filter.In(x => x.Role, roles));
        // ok: csharp.nosql-injection
        _users.Find(f4);
        // ok: csharp.nosql-injection
        var f5 = Builders<UserRecord>.Filter.Where(x => x.Name == name);
        // ok: csharp.nosql-injection
        _users.Find(f5);
        var builder = Builders<UserRecord>.Filter;
        var f6 = builder.Eq(x => x.Name, name);
        // ok: csharp.nosql-injection
        _users.Find(f6);
        // ok: csharp.nosql-injection
        _users.Find(_filterBuilder.Eq(x => x.Name, name));
        // Safe filter with request data in the update value (not the filter): not a filter injection.
        // ok: csharp.nosql-injection
        _users.UpdateOne(Builders<UserRecord>.Filter.Eq(x => x.Id, "1"), Builders<UserRecord>.Update.Set(x => x.Name, name));
        // ok: csharp.nosql-injection
        _users.Find(x => x.Name == name);
        // ok: csharp.nosql-injection
        _users.Find((UserRecord x) => x.Name == name);
        // ok: csharp.nosql-injection
        _users.DeleteOne(x => x.Name == name);
        // ok: csharp.nosql-injection
        _users.CountDocuments(x => x.Name == name);

        // Constant field name with typed string value: BSON string, not JSON operator syntax.
        // ok: csharp.nosql-injection
        var safeDoc = new BsonDocument("Name", name);
        // ok: csharp.nosql-injection
        _users.Find(safeDoc);
        // ok: csharp.nosql-injection
        var safeElem = new BsonElement("Name", name);
        // ok: csharp.nosql-injection
        BsonSerializer.Deserialize<UserRecord>(safeDoc);

        // ObjectId.Parse validates a 24-hex ObjectId.
        var oid = ObjectId.Parse(id);
        // ok: csharp.nosql-injection
        _users.Find(new BsonDocument("_id", oid));
        // ok: csharp.nosql-injection
        BsonDocument.Parse("{ \"_id\": ObjectId('" + oid + "') }");
        // ok: csharp.nosql-injection
        BsonDocument.Parse("{ \"_id\": ObjectId('" + MongoDB.Bson.ObjectId.Parse(id) + "') }");

        // Numbers, GUIDs, enums, constants.
        // ok: csharp.nosql-injection
        BsonDocument.Parse("{ \"age\": " + int.Parse(role) + " }");
        // ok: csharp.nosql-injection
        BsonDocument.Parse("{ \"id\": \"" + Guid.Parse(id) + "\" }");
        // ok: csharp.nosql-injection
        BsonDocument.Parse("{ \"status\": \"" + status + "\" }");
        // ok: csharp.nosql-injection
        BsonDocument.Parse("{ \"active\": true }");
        // ok: csharp.nosql-injection
        _users.Find("{ \"active\": true }");
        // ok: csharp.nosql-injection
        new JsonFilterDefinition<UserRecord>("{ \"active\": true }");

        // Allow-list lookups and guards.
        // ok: csharp.nosql-injection
        _users.Find(PresetFilters[preset]);
        // ok: csharp.nosql-injection
        _users.Find(PresetFilters.GetValueOrDefault(preset, "{ \"active\": true }"));
        var chosen = AllowedPresets.Contains(preset) ? preset : "active";
        // ok: csharp.nosql-injection
        BsonDocument.Parse("{ \"preset\": \"" + chosen + "\" }");
        if (!AllowedPresets.Contains(name)) return BadRequest();
        // ok: csharp.nosql-injection
        BsonDocument.Parse("{ \"preset\": \"" + name + "\" }");
        return Ok();
    }

    // Mutated allow-list and tainted fallback must still be reported.
    [HttpPost("unsafe-table")]
    public IActionResult UnsafeTable(string key, string fallback)
    {
        MutableFilters["custom"] = fallback;
        // ruleid: csharp.nosql-injection
        _users.Find(MutableFilters[key]);
        // ruleid: csharp.nosql-injection
        _users.Find(PresetFilters.GetValueOrDefault(key, fallback));
        return Ok();
    }

    // Look-alikes: unrelated store Find, NonAction.
    [HttpGet("lookalikes")]
    public IActionResult LookAlikes(string name)
    {
        // ok: csharp.nosql-injection
        var item = _store.Find(name);
        // ok: csharp.nosql-injection
        var deleted = _store.DeleteOne(name);
        return Ok(item);
    }

    [NonAction]
    public BsonDocument InternalParse(string json)
    {
        // ok: csharp.nosql-injection
        return BsonDocument.Parse(json);
    }

    // Shared source-block limits.
    [HttpGet("tried")]
    public IActionResult Tried(string other)
    {
        // todoruleid: csharp.nosql-injection
        BsonDocument.Parse(FilterOf(Request));
        // todoruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"name\": \"" + RequestedName + "\" }");
        // todoruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"role\": \"" + RequestedRole + "\" }");
        if (!PresetFilters.ContainsKey(other)) return BadRequest();
        other = Request.Query["again"].ToString();
        // todoruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"preset\": \"" + other + "\" }");
        return Ok();
    }

    [HttpGet("prio")]
    public IActionResult Prio(Tier tier, string region, string other)
    {
        // todook: csharp.nosql-injection
        BsonDocument.Parse("{ \"tier\": \"" + tier + "\" }");
        if (region != "eu" && region != "us")
        {
            return BadRequest();
        }
        // todook: csharp.nosql-injection
        BsonDocument.Parse("{ \"region\": \"" + region + "\" }");
        var chosen = Enumerable.Contains(PresetFilters.Keys, other) ? other : "active";
        // todook: csharp.nosql-injection
        BsonDocument.Parse("{ \"preset\": \"" + chosen + "\" }");
        return Ok();
    }

    private static string FilterOf(HttpRequest request) => "{ \"name\": \"" + request.Query["n"] + "\" }";
    private string RequestedName => Request.Query["name"].ToString();
    private string RequestedRole
    {
        get { return Request.Headers["X-Role"].ToString(); }
    }
}

public static class UserEndpoints
{
    public static IEndpointRouteBuilder MapUsers(this IEndpointRouteBuilder routes)
    {
        routes.MapPost("/users/find", (UserQuery query, IMongoCollection<UserRecord> users) =>
        {
            // todoruleid: csharp.nosql-injection
            return Results.Ok(users.Find("{ \"name\": \"" + query.Name + "\" }"));
        });
        routes.MapGet("/users/by-name", ByName);
        routes.MapGet("/users/other", OtherUserHandlers.ByName);
        return routes;
    }

    public static IResult ByName(string name, IMongoCollection<UserRecord> users)
    {
        // ruleid: csharp.nosql-injection
        return Results.Ok(users.Find("{ \"name\": \"" + name + "\" }"));
    }
}

public static class OtherUserHandlers
{
    public static IResult ByName(string name, IMongoCollection<UserRecord> users)
    {
        // ruleid: csharp.nosql-injection
        return Results.Ok(users.Find("{ \"name\": \"" + name + "\" }"));
    }

    public static IResult Unmapped(string name, IMongoCollection<UserRecord> users)
    {
        // ok: csharp.nosql-injection
        return Results.Ok(users.Find("{ \"name\": \"" + name + "\" }"));
    }
}

public abstract class AppBase : ControllerBase { }

public class ProfileController : AppBase
{
    private readonly IMongoCollection<UserRecord> _users;
    public ProfileController(IMongoCollection<UserRecord> users) => _users = users;

    public IActionResult Lookup(string name)
    {
        // todoruleid: csharp.nosql-injection
        return Ok(_users.Find("{ \"name\": \"" + name + "\" }"));
    }
}

// Razor Pages: [BindProperty] and handler parameter.
public class DirectoryModel : PageModel
{
    private readonly IMongoCollection<UserRecord> _users;
    public DirectoryModel(IMongoCollection<UserRecord> users) => _users = users;

    [BindProperty]
    public string Query { get; set; } = "";

    public void OnPost()
    {
        // ruleid: csharp.nosql-injection
        _users.Find("{ \"name\": \"" + Query + "\" }");
    }

    public void OnGetByRole(string role)
    {
        // ruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"role\": \"" + role + "\" }");
    }
}

// A plain service: its parameters are not request data.
public class UserQueryService
{
    private readonly IMongoCollection<UserRecord> _users;
    public UserQueryService(IMongoCollection<UserRecord> users) => _users = users;

    public object RawFind(string json)
    {
        // ok: csharp.nosql-injection
        return _users.Find(json);
    }
}

public interface IUserStore
{
    object Find(string name);
    object DeleteOne(string name);
}

public enum Tier { Free, Pro }

// C1 (safe BsonDocument builders), C2 (combinators with raw JSON), C3 ($where/$function/$accumulator
// initializers), I1 (BsonSerializer.Deserialize<DTO>), I2 (session overloads on GetCollection),
// M4 (IAggregateFluent.Match).
[ApiController]
[Route("api/[controller]")]
public class NosqlBuildersController : ControllerBase
{
    private readonly IMongoCollection<UserRecord> _users;
    private readonly IMongoDatabase _db;
    private readonly IClientSessionHandle _session;
    private readonly IAggregateFluent<UserRecord> _agg;

    public NosqlBuildersController(
        IMongoCollection<UserRecord> users,
        IMongoDatabase db,
        IClientSessionHandle session,
        IAggregateFluent<UserRecord> agg)
    {
        _users = users;
        _db = db;
        _session = session;
        _agg = agg;
    }

    [HttpGet("safe-builders")]
    public IActionResult SafeBuilders(string name, string rawDtoJson)
    {
        var d1 = new BsonDocument { { "name", name } };
        // ok: csharp.nosql-injection
        _users.Find(d1);

        var d2 = new BsonDocument { ["name"] = name };
        // ok: csharp.nosql-injection
        _users.Find(d2);

        var d3 = new BsonDocument();
        d3.Add("name", name);
        // ok: csharp.nosql-injection
        _users.Find(d3);

        var d4 = new BsonDocument();
        d4["name"] = name;
        // ok: csharp.nosql-injection
        _users.Find(d4);

        var d5 = new BsonDocument().Add("name", name);
        // ok: csharp.nosql-injection
        _users.Find(d5);

        BsonDocument d6 = new BsonDocument();
        d6["name"] = name;
        // ok: csharp.nosql-injection
        _users.Find(d6);

        // ok: csharp.nosql-injection
        _users.Find(new BsonDocument("name", name));
        // ok: csharp.nosql-injection
        _users.Find(new BsonDocument { { "name", name } });
        // ok: csharp.nosql-injection
        _users.Find(new BsonDocumentFilterDefinition<UserRecord>(WrapName(name)));
        // ok: csharp.nosql-injection
        _users.Aggregate().Match(d1);

        // Typed DTO deserialization is not raw BSON filter parsing.
        // ok: csharp.nosql-injection
        var dto = BsonSerializer.Deserialize<UserRecord>(rawDtoJson);
        // ok: csharp.nosql-injection
        var obj = BsonSerializer.Deserialize(rawDtoJson, typeof(UserRecord));
        return Ok(new { dto, obj });
    }

    [HttpPost("unsafe-combinators")]
    public IActionResult UnsafeCombinators(string rawJson, string expr)
    {
        // C2: combinators accepting FilterDefinition<T> / implicit raw JSON strings.
        var f1 = Builders<UserRecord>.Filter.And(Builders<UserRecord>.Filter.Eq(x => x.Role, "user"), rawJson);
        // ruleid: csharp.nosql-injection
        _users.Find(f1);

        var f2 = Builders<UserRecord>.Filter.Or(Builders<UserRecord>.Filter.Eq(x => x.Role, "user"), rawJson);
        // ruleid: csharp.nosql-injection
        _users.Find(f2);

        var f3 = Builders<UserRecord>.Filter.Not(rawJson);
        // ruleid: csharp.nosql-injection
        _users.Find(f3);

        var f4 = Builders<UserRecord>.Filter.Nor(Builders<UserRecord>.Filter.Eq(x => x.Role, "admin"), rawJson);
        // ruleid: csharp.nosql-injection
        _users.Find(f4);

        var f5 = Builders<UserRecord>.Filter.ElemMatch<UserRecord>("tags", rawJson);
        // ruleid: csharp.nosql-injection
        _users.Find(f5);

        var f6 = Builders<UserRecord>.Filter.Eq(x => x.Role, "user") & (FilterDefinition<UserRecord>)rawJson;
        // ruleid: csharp.nosql-injection
        _users.Find(f6);

        // C3: $where / $function / $accumulator in collection & indexer initializers.
        // ruleid: csharp.nosql-injection
        var w1 = new BsonDocument { { "$where", expr } };
        // ok: csharp.nosql-injection
        _users.Find(w1);

        // ruleid: csharp.nosql-injection
        var w2 = new BsonDocument { ["$where"] = expr };
        // ok: csharp.nosql-injection
        _users.Find(w2);

        // ruleid: csharp.nosql-injection
        var w3 = new BsonDocument { { "$function", expr } };
        // ruleid: csharp.nosql-injection
        var w4 = new BsonDocument("$accumulator", expr);
        // ruleid: csharp.nosql-injection
        var w5 = new BsonDocument().Add("$where", expr);

        // I2: session overloads on GetCollection<T>.
        var col = _db.GetCollection<UserRecord>("users");
        // ruleid: csharp.nosql-injection
        col.Find(_session, rawJson);
        // ruleid: csharp.nosql-injection
        _db.GetCollection<UserRecord>("users").DeleteOne(_session, rawJson);

        // M4: IAggregateFluent.Match.
        // ruleid: csharp.nosql-injection
        _users.Aggregate().Match(rawJson);
        // ruleid: csharp.nosql-injection
        _db.GetCollection<UserRecord>("users").Aggregate().Match(rawJson);
        // ruleid: csharp.nosql-injection
        _agg.Match(rawJson);
        var localAgg = _users.Aggregate();
        // ruleid: csharp.nosql-injection
        localAgg.Match(rawJson);

        return Ok(new { w3, w4, w5 });
    }

    private static BsonDocument WrapName(string name) => new("name", name);
}

[ApiController]
[Route("api/null-conditional")]
public class NullConditionalNoSqlController : ControllerBase
{
    [HttpGet("read")]
    public async Task<IActionResult> Read([FromServices] IHttpContextAccessor accessor)
    {
        // ruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"q\": \"" + HttpContext?.Request.Query["q"] + "\" }");
        // ruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"h\": \"" + accessor.HttpContext?.Request.Headers["X-Role"] + "\" }");
        // ruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"f\": \"" + accessor.HttpContext?.Request?.Form["f"] + "\" }");
        // ruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"c\": \"" + HttpContext.Request?.Cookies["c"] + "\" }");
        // ruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"r\": \"" + Request?.RouteValues["slug"] + "\" }");
        using var reader = new StreamReader(HttpContext?.Request.Body!);
        // ruleid: csharp.nosql-injection
        BsonDocument.Parse(await reader.ReadToEndAsync());
        // ok: csharp.nosql-injection
        BsonDocument.Parse("{ \"m\": \"" + HttpContext?.Request.Method + "\" }");
        return Ok();
    }

    // OpenGrep 1.30 stops later taint on the non-throwing path after `?? throw` (Known limit).
    [HttpGet("null-coalescing-throw")]
    public IActionResult NullCoalescingThrow(string q, string? required)
    {
        var checkedValue = required ?? throw new ArgumentNullException(nameof(required));
        // todoruleid: csharp.nosql-injection
        BsonDocument.Parse("{ \"q\": \"" + q + "\" }");
        return Ok(checkedValue);
    }
}

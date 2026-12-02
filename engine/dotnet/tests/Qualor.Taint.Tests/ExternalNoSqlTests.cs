using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Qualor.Taint.Tests.Fixtures;

namespace Qualor.Taint.Tests;

/// Verifies csharp.nosql-injection against the MongoDB driver types compiled into an external DLL
/// MetadataReference (not source-compiled shims), where BsonDocument implements IEnumerable<BsonElement>
/// and BsonDocument.Add / indexer setter / FilterDefinitionBuilder combinators hit MethodAnalyzer.External.
public class ExternalNoSqlTests
{
    private static readonly Lazy<ModelSet> Models = new(() => ModelLoader.Load(Path.Combine(Repo.Root, "models", "csharp")));

    private static readonly Lazy<MetadataReference> ExternalMongoDll = new(() =>
    {
        var shimPath = Path.Combine(Repo.EngineDir, "fixtures", "shims", "nosql-injection.shim.cs");
        var parse = new CSharpParseOptions(LanguageVersion.CSharp12);
        var shimTrees = new[]
        {
            CSharpSyntaxTree.ParseText(File.ReadAllText(shimPath), parse, shimPath),
            CSharpSyntaxTree.ParseText(FixtureRunner.ImplicitUsings, parse, "Shim.GlobalUsings.g.cs"),
        };
        var compilation = CSharpCompilation.Create(
            "MongoDB.ExternalShim",
            shimTrees,
            FixtureReferences.All,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        using var pe = new MemoryStream();
        var emit = compilation.Emit(pe);
        Assert.True(emit.Success, string.Join(Environment.NewLine, emit.Diagnostics.Select(d => d.ToString())));
        pe.Position = 0;
        return MetadataReference.CreateFromImage(pe.ToArray());
    });

    private static AnalysisResult Analyze(string code)
    {
        var refs = FixtureReferences.All.Concat(new[] { ExternalMongoDll.Value }).ToList();
        var parse = new CSharpParseOptions(LanguageVersion.CSharp12);
        var trees = new[]
        {
            CSharpSyntaxTree.ParseText(code, parse, "Test.cs"),
            CSharpSyntaxTree.ParseText(FixtureRunner.ImplicitUsings, parse, "GlobalUsings.g.cs"),
        };
        var options = new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Enable);
        var compilation = CSharpCompilation.Create("ExternalNoSqlApp", trees, refs, options);
        var errors = compilation.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error).ToList();
        Assert.True(errors.Count == 0, string.Join(Environment.NewLine, errors.Select(e => e.ToString())));
        var input = new CompilationInput(
            "Test.cs", "net8.0", compilation.AssemblyName!, OutputKind.DynamicallyLinkedLibrary,
            LanguageVersion.CSharp12, NullableContextOptions.Enable,
            Array.Empty<string>(), true, null, new[] { "Test.cs" },
            Array.Empty<string>(), Array.Empty<string>(), "Test.cs");
        var solution = new LoadedSolution(new[] { new ProjectCompilation(input, compilation, errors) });
        var result = new TaintEngine(Models.Value, new TaintEngineOptions(TimeSpan.FromMinutes(2), 1L << 30))
            .Analyze(solution, CancellationToken.None);
        Assert.True(result.Complete && result.Stats.FailedMethods == 0,
            result.IncompleteReason + "; " + string.Join("; ", result.Stats.FirstErrors));
        return result;
    }

    [Fact]
    public void Safe_BsonDocument_builders_and_DTO_deserialization_are_quiet_with_external_dll()
    {
        var result = Analyze("""
            using Microsoft.AspNetCore.Mvc;
            using MongoDB.Bson;
            using MongoDB.Bson.Serialization;
            using MongoDB.Driver;

            public record UserDto(string Name, string Role);

            [ApiController]
            public class SafeController : ControllerBase
            {
                private readonly IMongoCollection<UserDto> _users;
                public SafeController(IMongoCollection<UserDto> users) => _users = users;

                [HttpGet("safe")]
                public IActionResult Safe(string name, string rawJson)
                {
                    var d1 = new BsonDocument { { "name", name } };
                    _users.Find(d1);

                    var d2 = new BsonDocument { ["name"] = name };
                    _users.Find(d2);

                    var d3 = new BsonDocument();
                    d3.Add("name", name);
                    _users.Find(d3);

                    var d4 = new BsonDocument();
                    d4["name"] = name;
                    _users.Find(d4);

                    var d5 = new BsonDocument().Add("name", name);
                    _users.Find(d5);

                    _users.Aggregate().Match(d1);
                    _users.Find(Builders<UserDto>.Filter.And(d1, Builders<UserDto>.Filter.Eq(x => x.Role, "user")));

                    var dto = BsonSerializer.Deserialize<UserDto>(rawJson);
                    var obj = BsonSerializer.Deserialize(rawJson, typeof(UserDto));
                    return Ok(new { dto, obj });
                }
            }
            """);

        var nosql = result.Findings.Where(f => f.RuleId == "csharp.nosql-injection").ToList();
        Assert.Empty(nosql);
    }

    [Fact]
    public void Unsafe_combinators_where_initializers_parse_and_aggregate_match_report_with_external_dll()
    {
        var result = Analyze("""
            using Microsoft.AspNetCore.Mvc;
            using MongoDB.Bson;
            using MongoDB.Bson.Serialization;
            using MongoDB.Driver;

            public record UserDto(string Name, string Role);

            [ApiController]
            public class UnsafeController : ControllerBase
            {
                private readonly IMongoCollection<UserDto> _users;
                public UnsafeController(IMongoCollection<UserDto> users) => _users = users;

                [HttpPost("unsafe")]
                public IActionResult Unsafe(string rawJson, string expr)
                {
                    var w1 = new BsonDocument { { "$where", expr } };
                    _users.Find(w1);

                    var w2 = new BsonDocument { ["$where"] = expr };
                    _users.Find(w2);

                    var parsed = BsonDocument.Parse(rawJson);
                    _users.Find(parsed);

                    var des1 = BsonSerializer.Deserialize<BsonDocument>(rawJson);
                    _users.Find(des1);

                    var des2 = BsonSerializer.Deserialize(rawJson, typeof(BsonDocument));

                    var f1 = Builders<UserDto>.Filter.And(Builders<UserDto>.Filter.Eq(x => x.Role, "user"), rawJson);
                    _users.Find(f1);

                    var f2 = Builders<UserDto>.Filter.Or(Builders<UserDto>.Filter.Eq(x => x.Role, "user"), rawJson);
                    _users.Find(f2);

                    var f3 = Builders<UserDto>.Filter.Not(rawJson);
                    _users.Find(f3);

                    var f4 = Builders<UserDto>.Filter.Nor(Builders<UserDto>.Filter.Eq(x => x.Role, "admin"), rawJson);
                    _users.Find(f4);

                    var f5 = Builders<UserDto>.Filter.Eq(x => x.Role, "user") & (FilterDefinition<UserDto>)rawJson;
                    _users.Find(f5);

                    _users.Aggregate().Match(rawJson);

                    return Ok(des2);
                }
            }
            """);

        var lines = result.Findings
            .Where(f => f.RuleId == "csharp.nosql-injection")
            .Select(f => f.Sink.GetLineSpan().StartLinePosition.Line + 1)
            .OrderBy(l => l)
            .ToList();

        // Exact 11 findings: w1 ($where), w2 ($where), Parse, Deserialize<BsonDocument>,
        // Deserialize(typeof(BsonDocument)), Find(f1..f5), Aggregate().Match(rawJson).
        // Zero duplicate findings on Find(w1), Find(w2), Find(parsed), Find(des1).
        Assert.Equal(new[] { 17, 20, 23, 26, 29, 32, 35, 38, 41, 44, 46 }, lines);
    }
}

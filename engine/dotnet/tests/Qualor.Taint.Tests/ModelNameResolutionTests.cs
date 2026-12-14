using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Qualor.Taint.Tests.Fixtures;
using YamlDotNet.RepresentationModel;

namespace Qualor.Taint.Tests;

/// Every type and member the models in models/csharp name resolves against FixtureReferences.All (a misspelt name
/// fails here). The names that cannot resolve are listed under `unresolved-model-names:` in expectations.yml with
/// the reason; the list must match exactly, so a name that starts to resolve (or a new misspelling) fails too.
public class ModelNameResolutionTests
{
    private static readonly string ModelsDir = Path.Combine(Repo.Root, "models", "csharp");

    [Fact]
    public void Model_names_resolve_against_the_fixture_references()
    {
        var models = ModelLoader.Load(ModelsDir);
        var compilation = CSharpCompilation.Create("ModelNames", references: FixtureReferences.All);

        var unresolved = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var (name, _) in TypeNames(models))
            if (Resolve(compilation, name) == null) unresolved.Add(name);
        foreach (var (pattern, _) in Members(models))
        {
            var type = Resolve(compilation, pattern.TypeName);
            if (type == null) continue; // reported as a type
            if (!HasMember(compilation, type, pattern)) unresolved.Add(pattern.ToString() + " [" + pattern.Kind + "]");
        }
        foreach (var (pattern, _) in Values(models))
        {
            var type = Resolve(compilation, pattern.TypeName);
            if (type == null) continue; // reported as a type
            if (!type.GetMembers(pattern.MemberName).Any(m => m is IFieldSymbol or IPropertySymbol)) unresolved.Add(pattern.ToString() + " [Value]");
        }

        var allowed = AllowedUnresolved();
        var unexpected = unresolved.Except(allowed.Keys).ToList();
        var stale = allowed.Keys.Except(unresolved).ToList();
        Assert.True(unexpected.Count == 0 && stale.Count == 0,
            "unresolved model names not allowed in expectations.yml:" + Environment.NewLine + string.Join(Environment.NewLine, unexpected) +
            Environment.NewLine + "allowed names that resolve now (remove them):" + Environment.NewLine + string.Join(Environment.NewLine, stale));
    }

    [Fact]
    public void A_misspelt_name_is_found()
    {
        var compilation = CSharpCompilation.Create("ModelNames", references: FixtureReferences.All);
        Assert.NotNull(Resolve(compilation, "System.Data.Common.DbCommand"));
        Assert.Null(Resolve(compilation, "System.Data.Common.DbComand"));
        var command = Resolve(compilation, "System.Data.Common.DbCommand")!;
        Assert.True(HasMember(compilation, command, new MemberPattern("System.Data.Common.DbCommand", "CommandText", false, MemberKind.PropertySet)));
        Assert.False(HasMember(compilation, command, new MemberPattern("System.Data.Common.DbCommand", "CommandTxt", false, MemberKind.PropertySet)));
        Assert.True(HasMember(compilation, command, new MemberPattern("System.Data.Common.DbCommand", "Execute", true, MemberKind.Method)));
        Assert.False(HasMember(compilation, command, new MemberPattern("System.Data.Common.DbCommand", "Zzz", true, MemberKind.Method)));
        Assert.True(HasMember(compilation, command, new MemberPattern("System.Data.Common.DbCommand", ".ctor", false, MemberKind.Constructor)));
    }

    [Fact]
    public void Extended_misuse_names_are_included_in_resolution_checks()
    {
        var baseModels = ModelLoader.Load(ModelsDir);
        var synthetic = baseModels with
        {
            Rules = new[]
            {
                new RuleModel("csharp.test-misuse", RuleKind.Misuse, Array.Empty<SinkModel>(), Array.Empty<MemberPattern>(), Array.Empty<GuardModel>(),
                    new MisuseModel(Array.Empty<string>())
                    {
                        Calls = new[]
                        {
                            new CallCheck(new MemberPattern("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder", "AllowAnyOrigin", false, MemberKind.Method))
                            {
                                OutsideIf = new[]
                                {
                                    new OutsideIfGuard(new MemberPattern("Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions", "IsDevelopment", false, MemberKind.Method)),
                                    new OutsideIfGuard(new MemberPattern("Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions", "IsEnvironment", false, MemberKind.Method))
                                    {
                                        Arg = 1,
                                        Is = new MemberPattern("Microsoft.Extensions.Hosting.Environments", "Development", false, MemberKind.PropertyGet),
                                    },
                                    new OutsideIfGuard(null) { Preprocessor = "DEBUG" },
                                },
                                SafeArgCalls = new[] { new MemberPattern("System.Net.WebUtility", "HtmlEncode", false, MemberKind.Method) },
                                WithCall = new[] { new MemberPattern("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder", "AllowCredentials", false, MemberKind.Method) },
                            },
                        },
                        Values = new[]
                        {
                            new ValueCheck(new MemberPattern("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder", "WithOrigins", false, MemberKind.Method), new[] { 0 })
                            {
                                Constant = "*",
                                OutsideIf = new[] { new OutsideIfGuard(new MemberPattern("Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions", "IsStaging", false, MemberKind.Method)) },
                                WithCall = new[] { new MemberPattern("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder", "AllowAnyHeader", false, MemberKind.Method) },
                            },
                            new ValueCheck(new MemberPattern("System.Security.Cryptography.IncrementalHash", "CreateHash", false, MemberKind.Method), new[] { 0 })
                            {
                                Is = new MemberPattern("System.Security.Cryptography.HashAlgorithmName", "MD5", false, MemberKind.PropertyGet),
                            },
                        },
                        Attributes = new[]
                        {
                            new AttributeCheck("Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute"),
                        },
                    }),
            },
        };

        var types = TypeNames(synthetic).Select(x => x.Name).ToHashSet(StringComparer.Ordinal);
        var members = Members(synthetic).Select(x => x.Pattern.ToString()).ToHashSet(StringComparer.Ordinal);
        var values = Values(synthetic).Select(x => x.Pattern.ToString()).ToHashSet(StringComparer.Ordinal);

        Assert.Contains("Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute", types);
        Assert.Contains("Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions", types);
        Assert.Contains("System.Security.Cryptography.HashAlgorithmName", types);
        Assert.Contains("Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsDevelopment", members);
        Assert.Contains("Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsEnvironment", members);
        Assert.Contains("Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsStaging", members);
        Assert.Contains("System.Net.WebUtility.HtmlEncode", members);
        Assert.Contains("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials", members);
        Assert.Contains("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowAnyHeader", members);
        Assert.Contains("System.Security.Cryptography.HashAlgorithmName.MD5", values);
        Assert.Contains("Microsoft.Extensions.Hosting.Environments.Development", values);

        var compilation = CSharpCompilation.Create("ModelNames", references: FixtureReferences.All);
        Assert.NotNull(Resolve(compilation, "Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute"));
        Assert.True(HasMember(compilation, Resolve(compilation, "Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions")!,
            new MemberPattern("Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions", "IsDevelopment", false, MemberKind.Method)));
        Assert.True(HasMember(compilation, Resolve(compilation, "Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder")!,
            new MemberPattern("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder", "AllowCredentials", false, MemberKind.Method)));
    }

    // GetTypeByMetadataName gives null for a name two references both define (Npgsql bundles System.Text.EncodingExtensions
    // next to System.Memory), so the first of all definitions is taken.
    private static INamedTypeSymbol? Resolve(Compilation compilation, string name)
    {
        if (name.EndsWith("[]", StringComparison.Ordinal)) name = name[..^2];
        return compilation.GetTypesByMetadataName(name).FirstOrDefault();
    }

    private static bool HasMember(Compilation compilation, INamedTypeSymbol type, MemberPattern p)
    {
        var types = new List<INamedTypeSymbol> { type };
        for (var b = type.BaseType; b != null; b = b.BaseType) types.Add(b);
        types.AddRange(type.AllInterfaces);
        if (type.TypeKind == TypeKind.Interface) types.Add(compilation.GetSpecialType(SpecialType.System_Object));
        bool Named(string name, string metadataName) => p.Prefix ? name.StartsWith(p.MemberName, StringComparison.Ordinal) || metadataName.StartsWith(p.MemberName, StringComparison.Ordinal) : name == p.MemberName || metadataName == p.MemberName;
        foreach (var t in types)
        {
            foreach (var m in t.GetMembers())
            {
                switch (p.Kind)
                {
                    case MemberKind.Constructor when m is IMethodSymbol { MethodKind: MethodKind.Constructor }: return true;
                    case MemberKind.Method when m is IMethodSymbol { MethodKind: not (MethodKind.Constructor or MethodKind.PropertyGet or MethodKind.PropertySet or MethodKind.StaticConstructor) } ms && Named(ms.Name, ms.MetadataName): return true;
                    case MemberKind.PropertyGet when m is IPropertySymbol { GetMethod: not null } ps && Named(ps.Name, ps.MetadataName): return true;
                    case MemberKind.PropertySet when m is IPropertySymbol { SetMethod: not null } ps && Named(ps.Name, ps.MetadataName): return true;
                }
            }
        }
        return false;
    }

    private static IEnumerable<(string Name, string Where)> TypeNames(ModelSet m)
    {
        var s = m.Sources;
        foreach (var n in s.Controllers.Bases.Concat(s.Controllers.ClassAttributes).Concat(s.Controllers.NotClassAttributes).Concat(s.Controllers.NotMethodAttributes)) yield return (n, "controllers");
        foreach (var n in s.RazorPages.Bases) yield return (n, "razor-pages");
        foreach (var n in s.BoundProperties.PropertyAttributes.Concat(s.BoundProperties.ClassAttributes)) yield return (n, "bound-properties");
        foreach (var n in s.MinimalApi.SourceTypes) yield return (n, "minimal-api");
        foreach (var n in s.BindingAttributes.Concat(s.NotSourceAttributes)) yield return (n, "attributes");
        var pt = s.ParameterTypes;
        foreach (var n in pt.Scalars.Concat(pt.ScalarCollections).Concat(pt.NotScalarElements).Concat(pt.NotSourceTypes).Concat(pt.SourceInterfaces)) yield return (n, "parameter-types");
        foreach (var (p, w) in Members(m)) yield return (p.TypeName, w);
        foreach (var (p, w) in Values(m)) yield return (p.TypeName, w);
        foreach (var p in m.Propagators)
            foreach (var n in p.ParamTypes) yield return (n, p.Member + " propagators param-types");
        foreach (var rule in m.Rules)
        {
            foreach (var k in rule.KeySanitizers.Where(k => k.ReceiverType != null)) yield return (k.ReceiverType!, rule.RuleId + " key receiver-type");
            foreach (var sink in rule.Sinks)
            {
                foreach (var n in sink.ParamTypes) yield return (n, rule.RuleId + " param-types");
                foreach (var t in sink.TypeArgs) yield return (t.Type, rule.RuleId + " sink type-args");
                foreach (var c in sink.When.Where(c => c.TypeOf != null)) yield return (c.TypeOf!, rule.RuleId + " when typeof");
            }
            foreach (var (_, receiverType) in rule.ReceiverSanitizers) yield return (receiverType, rule.RuleId + " receiver-type");
            foreach (var es in rule.EncodingSanitizers)
                if (es.ReceiverType != null) yield return (es.ReceiverType, rule.RuleId + " encoding receiver-type");
            foreach (var (_, paramTypes) in rule.TypedSanitizers)
                foreach (var n in paramTypes) yield return (n, rule.RuleId + " sanitizer param-types");
            foreach (var prefix in rule.StringSanitizers.Where(p => p.Type != null)) yield return (prefix.Type!, rule.RuleId + " string-prefix type");
            if (rule.Misuse is { } misuse)
            {
                foreach (var e in misuse.EnumValues) yield return (e.Type, rule.RuleId + " enum-values");
                foreach (var t in misuse.Calls.SelectMany(c => c.TypeArgs)) yield return (t.Type, rule.RuleId + " calls type-args");
                foreach (var n in misuse.Values.SelectMany(v => v.Created)) yield return (n, rule.RuleId + " values created");
                foreach (var n in misuse.Values.SelectMany(v => v.TypeOf)) yield return (n, rule.RuleId + " values typeof");
                foreach (var a in misuse.Attributes) yield return (a.Type, rule.RuleId + " attributes");
                if (misuse.AcceptsAllMethods != null) yield return (misuse.AcceptsAllMethods, rule.RuleId + " accepts-all-methods");
            }
        }
    }

    /// The fields and properties the `is:` conditions, `misuse.values` `is:` checks, and `key-is:` sanitizers read,
    /// and the `known-text:` members (Task 29).
    private static IEnumerable<(MemberPattern Pattern, string Where)> Values(ModelSet m) =>
        m.Rules.SelectMany(rule => rule.Sinks.SelectMany(s => s.When)
            .Where(c => c.Kind == SinkConditionKind.Argument && c.Member != null)
            .Select(c => (c.Member!, rule.RuleId + " when is"))
            .Concat(rule.KeySanitizers.Where(k => k.Is != null).Select(k => (k.Is!, rule.RuleId + " key-is")))
            .Concat(rule.Misuse == null
                ? Array.Empty<(MemberPattern, string)>()
                : rule.Misuse.Values.Where(v => v.Is != null).Select(v => (v.Is!, rule.RuleId + " values is"))
                    .Concat(rule.Misuse.Calls.SelectMany(c => c.OutsideIf).Where(o => o.Is != null).Select(o => (o.Is!, rule.RuleId + " calls outside-if is")))
                    .Concat(rule.Misuse.Values.SelectMany(v => v.OutsideIf).Where(o => o.Is != null).Select(o => (o.Is!, rule.RuleId + " values outside-if is")))))
        .Concat(m.KnownTexts.Keys.Select(k => (new MemberPattern(k[..k.LastIndexOf('.')], k[(k.LastIndexOf('.') + 1)..], false, MemberKind.PropertyGet), "known-text")));

    private static IEnumerable<(MemberPattern Pattern, string Where)> Members(ModelSet m)
    {
        foreach (var p in m.Sources.MinimalApi.MapMethods) yield return (p, "minimal-api");
        foreach (var p in m.Sources.Members) yield return (p, "sources");
        foreach (var p in m.Propagators) yield return (p.Member, "propagators");
        foreach (var rule in m.Rules)
        {
            foreach (var s in rule.Sinks) yield return (s.Member, rule.RuleId + " sinks");
            foreach (var c in rule.Sinks.SelectMany(s => s.When).Where(c => c.Kind == SinkConditionKind.Receiver)) yield return (c.Member!, rule.RuleId + " when receiver");
            foreach (var s in rule.Sanitizers) yield return (s, rule.RuleId + " sanitizers");
            foreach (var k in rule.KeySanitizers) yield return (k.Member, rule.RuleId + " sanitizers key");
            foreach (var src in rule.Sources)
            {
                yield return (src.Member, rule.RuleId + " sources");
                if (src.Receiver != null) yield return (src.Receiver, rule.RuleId + " sources receiver");
            }
            foreach (var (s, _) in rule.ReceiverSanitizers) yield return (s, rule.RuleId + " sanitizers");
            foreach (var es in rule.EncodingSanitizers) yield return (es.Member, rule.RuleId + " sanitizers encoding");
            foreach (var d in rule.Decoders) yield return (d.Member, rule.RuleId + " decoders");
            foreach (var (s, _) in rule.TypedSanitizers) yield return (s, rule.RuleId + " sanitizers param-types");
            foreach (var g in rule.Guards) yield return (g.Member, rule.RuleId + " guards");
            foreach (var c in rule.Guards.SelectMany(g => g.When).Where(c => c.Member != null)) yield return (c.Member!, rule.RuleId + " guards assigned-from");
            if (rule.Misuse is { } misuse)
            {
                foreach (var c in misuse.Calls)
                {
                    yield return (c.Member, rule.RuleId + " calls");
                    foreach (var s in c.SafeArgCalls) yield return (s, rule.RuleId + " calls safe-arg-calls");
                    foreach (var o in c.OutsideIf) if (o.Member != null) yield return (o.Member, rule.RuleId + " calls outside-if");
                    foreach (var w in c.WithCall) yield return (w, rule.RuleId + " calls with-call");
                    foreach (var wo in c.WithoutCall) yield return (wo, rule.RuleId + " calls without-call");
                    foreach (var up in c.UnlessPassedTo) yield return (up, rule.RuleId + " calls unless-passed-to");
                }
                foreach (var v in misuse.Values)
                {
                    yield return (v.Member, rule.RuleId + " values");
                    foreach (var r in v.ReturnsOnly) yield return (r, rule.RuleId + " values returns-only");
                    foreach (var o in v.OutsideIf) if (o.Member != null) yield return (o.Member, rule.RuleId + " values outside-if");
                    foreach (var w in v.WithCall) yield return (w, rule.RuleId + " values with-call");
                    foreach (var up in v.UnlessPassedTo) yield return (up, rule.RuleId + " values unless-passed-to");
                }
            }
        }
    }

    private static Dictionary<string, string> AllowedUnresolved()
    {
        var yaml = new YamlStream();
        using (var reader = new StreamReader(Path.Combine(Repo.EngineDir, "expectations.yml"))) yaml.Load(reader);
        var root = (YamlMappingNode)yaml.Documents[0].RootNode;
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        if (!root.Children.TryGetValue(new YamlScalarNode("unresolved-model-names"), out var node)) return result;
        foreach (var item in ((YamlSequenceNode)node).Children.Cast<YamlMappingNode>())
            result[((YamlScalarNode)item.Children[new YamlScalarNode("name")]).Value!] = ((YamlScalarNode)item.Children[new YamlScalarNode("reason")]).Value!;
        return result;
    }
}

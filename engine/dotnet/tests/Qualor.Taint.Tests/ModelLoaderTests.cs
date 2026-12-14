using System.Text;

namespace Qualor.Taint.Tests;

public sealed class ModelLoaderTests : TempDirs
{
    /// The repository's models/csharp, found upwards from the test assembly.
    internal static string ShippedModels()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "models", "csharp");
            if (File.Exists(Path.Combine(candidate, "sources.yml"))) return candidate;
        }
        throw new InvalidOperationException("models/csharp not found above " + AppContext.BaseDirectory);
    }

    [Fact]
    public void Loads_the_shared_models_and_the_sql_injection_model()
    {
        var set = ModelLoader.Load(ShippedModels());

        var sql = Assert.Single(set.Rules, r => r.RuleId == "csharp.sql-injection");
        Assert.Equal(RuleKind.Taint, sql.Kind);
        Assert.Contains(sql.Sinks, s => s.Member == new MemberPattern("Microsoft.Data.SqlClient.SqlCommand", ".ctor", false, MemberKind.Constructor)
            && s.Args.SequenceEqual(new[] { 0 }));
        Assert.Contains(sql.Sinks, s => s.Member == new MemberPattern("System.Data.Common.DbCommand", "CommandText", false, MemberKind.PropertySet));
        Assert.Contains(sql.Sinks, s => s.Member == new MemberPattern("Microsoft.EntityFrameworkCore.RelationalQueryableExtensions", "FromSqlRaw", false, MemberKind.Method)
            && s.Args.SequenceEqual(new[] { 1 }));
        Assert.Contains(sql.Sinks, s => s.Member == new MemberPattern("Dapper.SqlMapper", "Query", true, MemberKind.Method)
            && s.ParamTypes.SequenceEqual(new[] { "System.String" }));
        Assert.Contains(sql.Sanitizers, m => m == new MemberPattern("System.Int32", "Parse", false, MemberKind.Method));
        Assert.Contains(sql.Sanitizers, m => m == new MemberPattern("System.Version", "Parse", false, MemberKind.Method));
        Assert.Empty(sql.Guards);

        Assert.Contains("Microsoft.AspNetCore.Mvc.FromQueryAttribute", set.Sources.BindingAttributes);
        Assert.Contains("Microsoft.AspNetCore.Mvc.FromServicesAttribute", set.Sources.NotSourceAttributes);
        Assert.Contains("Microsoft.AspNetCore.Mvc.ControllerBase", set.Sources.Controllers.Bases);
        Assert.Contains("OnGet", set.Sources.RazorPages.HandlerPrefixes);
        Assert.Contains("System.Guid", set.Sources.ParameterTypes.Scalars);
        Assert.Contains("System.Version", set.Sources.ParameterTypes.Scalars);
        Assert.Contains(set.Sources.Members, m => m == new MemberPattern("Microsoft.AspNetCore.Http.HttpRequest", "Query", false, MemberKind.PropertyGet));
        Assert.Contains(set.Sources.MinimalApi.MapMethods, m => m.MemberName == "MapGet");

        var append = Assert.Single(set.Propagators, p => p.Member == new MemberPattern("System.Text.StringBuilder", "Append", true, MemberKind.Method));
        Assert.Equal(new[] { "args" }, append.From);
        Assert.Equal(new[] { "this", "return" }, append.To);
        var concat = Assert.Single(set.Propagators, p => p.Member.TypeName == "System.String" && p.Member.MemberName == "Concat");
        Assert.Equal(new[] { "this", "args" }, concat.From);   // the default for a method
        Assert.Equal(new[] { "return" }, concat.To);
        Assert.Equal("string-or-collection-return", set.UnmodelledExternal);
    }

    [Fact]
    public void A_guard_and_a_misuse_model_are_read()
    {
        var dir = WriteModels(("open-redirect.yml", """
            rule: csharp.open-redirect
            kind: taint
            sinks:
              - method: Microsoft.AspNetCore.Mvc.ControllerBase.Redirect
                args: [0]
            guards:
              - method: Microsoft.AspNetCore.Mvc.IUrlHelper.IsLocalUrl
                arg: 0
                clean-when: true
            """), ("xxe.yml", """
            rule: csharp.xxe
            kind: misuse
            misuse:
              test-code: ['tests/', '*Tests.cs']
              calls:
                - method: System.Runtime.Serialization.Formatters.Binary.BinaryFormatter.Deserialize*
                - property-get: System.Net.Http.HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
              enum-values:
                - type: Newtonsoft.Json.TypeNameHandling
                  safe: [None]
              values:
                - property-set: System.Xml.XmlReaderSettings.XmlResolver
                  created: [System.Xml.XmlUrlResolver]
                  with: { property: DtdProcessing, values: [Parse] }
                  at: object
                - property-set: System.Xml.XmlTextReader.XmlResolver
                  created: [System.Xml.XmlUrlResolver]
                  without: { property: DtdProcessing, values: [Prohibit, Ignore] }
                - method: System.Net.Security.SslStream..ctor
                  args: [2]
                  accepts-all: true
              accepts-all-methods: System.Net.Security.SslPolicyErrors
            """));

        var set = ModelLoader.Load(dir);

        var redirect = set.Rules.Single(r => r.RuleId == "csharp.open-redirect");
        var guard = Assert.Single(redirect.Guards);
        Assert.Equal(new GuardModel(new MemberPattern("Microsoft.AspNetCore.Mvc.IUrlHelper", "IsLocalUrl", false, MemberKind.Method), 0, true), guard);
        Assert.Null(redirect.Misuse);
        var xxe = set.Rules.Single(r => r.RuleId == "csharp.xxe");
        Assert.Equal(RuleKind.Misuse, xxe.Kind);
        var m = xxe.Misuse!;
        Assert.Equal(new[] { "tests/", "*Tests.cs" }, m.TestCode);
        Assert.Equal(new[]
        {
            new MemberPattern("System.Runtime.Serialization.Formatters.Binary.BinaryFormatter", "Deserialize", true, MemberKind.Method),
            new MemberPattern("System.Net.Http.HttpClientHandler", "DangerousAcceptAnyServerCertificateValidator", false, MemberKind.PropertyGet),
        }, m.Calls.Select(c => c.Member));
        var e = Assert.Single(m.EnumValues);
        Assert.Equal("Newtonsoft.Json.TypeNameHandling", e.Type);
        Assert.Equal(new[] { "None" }, e.Safe);
        Assert.Equal(3, m.Values.Count);
        Assert.Equal(new MemberPattern("System.Xml.XmlReaderSettings", "XmlResolver", false, MemberKind.PropertySet), m.Values[0].Member);
        Assert.Equal(new[] { "System.Xml.XmlUrlResolver" }, m.Values[0].Created);
        Assert.Equal("DtdProcessing", m.Values[0].With!.Property);
        Assert.Equal(new[] { "Parse" }, m.Values[0].With!.Values);
        Assert.True(m.Values[0].AtObject);
        Assert.Null(m.Values[0].Without);
        Assert.Equal(new[] { "Prohibit", "Ignore" }, m.Values[1].Without!.Values);
        Assert.False(m.Values[1].AtObject);
        Assert.Equal(new MemberPattern("System.Net.Security.SslStream", ".ctor", false, MemberKind.Constructor), m.Values[2].Member);
        Assert.Equal(new[] { 2 }, m.Values[2].Args);
        Assert.True(m.Values[2].AcceptsAll);
        Assert.Empty(m.Values[2].Created);
        Assert.Equal("System.Net.Security.SslPolicyErrors", m.AcceptsAllMethods);
    }

    [Theory]
    [InlineData("misuse:\n  calls: []\n", 4, "test-code")]                                                            // test-code missing
    [InlineData("misuse:\n  test-code: []\n  colour: x\n", 5, "colour")]                                             // unknown key
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - property-set: A.B\n", 6, "unknown key property-set")]     // a setter is no call
    [InlineData("misuse:\n  test-code: []\n  enum-values:\n    - type: A\n", 6, "safe")]                             // safe missing
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n", 6, "created or accepts-all")]      // no value kind
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      created: [C]\n      accepts-all: true\n", 6, "created or accepts-all")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - method: A.B\n      created: [C]\n", 6, "args")]          // a method without args
    [InlineData("misuse:\n  test-code: []\n  values:\n    - method: A.B\n      args: [0]\n      created: [C]\n      with: { property: P, values: [V] }\n", 9, "property-set")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      created: [C]\n      at: here\n", 8, "at")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      created: [C]\n      with: { property: P }\n", 8, "values")]
    [InlineData("misuse:\n  test-code: ['']\n", 4, "non-empty")]
    [InlineData("misuse:\n  test-code: []\n  accepts-all-methods: [A]\n", 5, "non-empty value")]
    [InlineData("misuse: {}\n", 3, "test-code")]
    public void An_invalid_misuse_model_throws_with_its_line(string misuse, int line, string fragment)
    {
        var dir = WriteModels(("xxe.yml", "rule: csharp.xxe\nkind: misuse\n" + misuse));

        var e = Assert.Throws<ModelException>(() => ModelLoader.Load(dir));

        Assert.Equal(line, e.Line);
        Assert.Contains(fragment, e.Message);
    }

    [Fact]
    public void A_conditional_sink_is_read()
    {
        var dir = WriteModels(("command-injection.yml", """
            rule: csharp.command-injection
            kind: taint
            sinks:
              - method: System.Diagnostics.Process.Start
                args: [1]
                when:
                  - arg: 0
                    matches: '^(sh|bash)$'
                  - literal-text: '-c'
                  - after: '^-c$'
                    next: true
              - method: System.Collections.ObjectModel.Collection`1.Add
                args: [0]
                when:
                  - receiver: System.Diagnostics.ProcessStartInfo.ArgumentList
                  - property: FileName
                    of: 1
                    matches: 'sh'
              - method: A.Write
                args: [0]
                when:
                  - outside: A.Open
                    until: A.Close
            """));

        var rule = ModelLoader.Load(dir).Rules.Single(r => r.RuleId == "csharp.command-injection");

        var start = rule.Sinks[0].When;
        Assert.Equal(new[] { SinkConditionKind.Argument, SinkConditionKind.LiteralText, SinkConditionKind.After }, start.Select(c => c.Kind));
        Assert.Equal(0, start[0].Arg);
        Assert.Matches(start[0].Pattern!, "bash");
        Assert.True(start[2].Next);
        var add = rule.Sinks[1].When;
        Assert.Equal(new MemberPattern("System.Diagnostics.ProcessStartInfo", "ArgumentList", false, MemberKind.PropertyGet), add[0].Member);
        Assert.Equal(("FileName", 1), (add[1].Property, add[1].Arg));
        var write = rule.Sinks[2].When.Single();
        Assert.Equal(SinkConditionKind.Outside, write.Kind);
        Assert.Equal(new MemberPattern("A", "Open", false, MemberKind.Method), write.Member);
        Assert.Equal(new MemberPattern("A", "Close", false, MemberKind.Method), write.Until);
    }

    [Theory]
    [InlineData("  - method: A.B\n    args: [0]\n    when: []\n", 6, "when")]                                       // empty
    [InlineData("  - method: A.B\n    args: [0]\n    when:\n      - arg: 0\n", 7, "matches")]                       // missing matches
    [InlineData("  - method: A.B\n    args: [0]\n    when:\n      - arg: 0\n        matches: '('\n", 8, "regular expression")]
    [InlineData("  - method: A.B\n    args: [0]\n    when:\n      - arg: 0\n        literal-text: x\n", 7, "exactly one")]
    [InlineData("  - method: A.B\n    args: [0]\n    when:\n      - literal-text: x\n        next: true\n", 8, "next")]
    [InlineData("  - property-set: A.B\n    when:\n      - after: x\n", 6, "method sink")]
    [InlineData("  - method: A..ctor\n    args: [0]\n    when:\n      - receiver: A.B\n", 7, "receiver")]
    [InlineData("  - method: A.B\n    args: [0]\n    when:\n      - receiver: A.B*\n", 7, "'*'")]
    [InlineData("  - method: A.B\n    args: [0]\n    when:\n      - property: 1x\n        matches: x\n", 7, "not a name")]
    [InlineData("  - method: A.B\n    args: [0]\n    when:\n      - outside: A.C\n", 7, "until")]
    [InlineData("  - method: A.B\n    args: [0]\n    when:\n      - outside: A.C*\n        until: A.D\n", 7, "'*'")]
    [InlineData("  - method: A.B\n    args: [0]\n    when:\n      - arg: 0\n        matches: x\n        until: A.D\n", 9, "until")]
    public void An_invalid_condition_throws_with_its_line(string sink, int line, string fragment)
    {
        var dir = WriteModels(("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsinks:\n" + sink));

        var e = Assert.Throws<ModelException>(() => ModelLoader.Load(dir));

        Assert.Equal(line, e.Line);
        Assert.Contains(fragment, e.Message);
    }

    [Theory]
    [InlineData("  - method: Dapper.SqlMapper.Query*\n    args: [1]\n    flavour: x\n", 6, "flavour")]       // unknown key
    [InlineData("  - method: Dapper.SqlMapper.Query*\n    args: [x]\n", 5, "args")]                         // not an ordinal
    [InlineData("  - method: Dapper.SqlMapper.Query*\n    args: [-1]\n", 5, "args")]                        // negative
    [InlineData("  - method: Dapper.SqlMapper.Query*\n    args: []\n", 5, "args")]                          // empty
    [InlineData("  - method: Dapper.SqlMapper.Query*\n", 4, "args")]                                        // missing
    [InlineData("  - method: Dapper.SqlMapper.Qu*ery\n    args: [1]\n", 4, "*")]                            // '*' not at the end
    [InlineData("  - method: SqlMapper\n    args: [1]\n", 4, "Type.Member")]                                // no type
    [InlineData("  - property-set: Dapper.SqlMapper..ctor\n", 4, ".ctor")]                                  // a constructor setter
    [InlineData("  - property-set: System.Data.Common.DbCommand.CommandText\n    args: [0]\n", 5, "args")]  // args on a setter
    [InlineData("  - method: A.B\n    property-set: A.C\n    args: [0]\n", 4, "exactly one")]               // two members
    public void An_invalid_rule_model_throws_with_its_file_and_line(string sink, int line, string fragment)
    {
        var dir = WriteModels(("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsinks:\n" + sink));

        var e = Assert.Throws<ModelException>(() => ModelLoader.Load(dir));

        Assert.Equal(Path.Combine(dir, "sql-injection.yml"), e.File);
        Assert.Equal(line, e.Line);
        Assert.Contains(fragment, e.Message);
        Assert.StartsWith(e.File + ":" + line + ": ", e.Message);
    }

    [Theory]
    [InlineData("sql-injection.yml", "rule: csharp.sqli\nkind: taint\nsinks:\n  - method: A.B\n    args: [0]\n", 1, "csharp.sql-injection")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsinks: []\n", 3, "sink")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taintt\nsinks:\n  - method: A.B\n    args: [0]\n", 2, "kind")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nmisuse: {}\nsinks:\n  - method: A.B\n    args: [0]\n", 3, "misuse")]
    [InlineData("xxe.yml", "rule: csharp.xxe\nkind: misuse\n", 1, "misuse")]                                             // misuse: missing
    // Task 29: a misuse rule may have a taint form (sinks), but no guards, and no sanitizers or sources without sinks.
    [InlineData("xxe.yml", "rule: csharp.xxe\nkind: misuse\nmisuse:\n  test-code: []\nsinks:\n  - method: A.B\n    args: [0]\nguards: []\n", 8, "guards")]
    [InlineData("xxe.yml", "rule: csharp.xxe\nkind: misuse\nmisuse:\n  test-code: []\nsanitizers:\n  - method: A.B\n", 6, "sinks")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsources: []\nsinks:\n  - method: A.B\n    args: [0]\n", 3, "sources")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsources:\n  - property-set: A.B\nsinks:\n  - method: A.B\n    args: [0]\n", 4, "property-set")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsinks:\n  - method: A.B\n    args: [0]\nsanitizers:\n  - property-get: A.Item\n    key: x\n    key-is: A.C\n", 7, "key or key-is")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsinks:\n  - method: A.B\n    args: [0]\nsanitizers:\n  - method: A.C\n    key: x\n", 7, "receiver-type")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsinks:\n  - method: A.B\n    args: [0]\n    when:\n      - property: P\n        matches: x\n        unless: y\n", 7, "matches or unless")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsinks:\n  - method: A.B\n    args: [0]\n    when:\n      - property: P..Q\n        unless: y\n", 7, "not a name")]
    [InlineData("propagators.yml", "propagators:\n  - method: A.B\n    only-for: [sql]\nunmodelled-external: none\n", 3, "rule id")]
    [InlineData("propagators.yml", "propagators:\n  - method: A.B\n    only-for: [csharp.sql-injection, csharp.unsafe-deserialisation]\nunmodelled-external: none\n", 3, "csharp.unsafe-deserialisation is no rule")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsinks:\n  - method: A.B\n    args: [0]\nsanitizers:\n  - property-get: A.Item\n    receiver-type: A\n    key: x\n", 8, "receiver-type")]
    [InlineData("propagators.yml", "propagators:\n  - method: A.B\n    from: [this]\n    param-types: [System.IO.Stream]\nunmodelled-external: none\n", 4, "ordinals")]
    [InlineData("propagators.yml", "propagators:\n  - method: A.B\n    param-types: [System.IO.Stream]\nunmodelled-external: none\n", 3, "ordinals")]
    [InlineData("propagators.yml", "propagators: []\nunmodelled-external: none\nknown-text:\n  - { member: A.B*, text: x }\n", 4, "'*'")]
    [InlineData("propagators.yml", "propagators: []\nunmodelled-external: none\nknown-text:\n  - { member: A.B, text: x }\n  - { member: A.B, text: y }\n", 5, "duplicate")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsinks:\n  - method: A.B\n    args: [0]\nguards:\n  - method: A.C\n    arg: 0\n    clean-when: maybe\n", 9, "clean-when")]
    [InlineData("sql-injection.yml", "rule: csharp.sql-injection\nrule: csharp.sql-injection\n", 2, "")]  // duplicate key
    [InlineData("sql-injection.yml", "rule: [unclosed\n", 2, "")]                                           // not YAML
    [InlineData("propagators.yml", "propagators:\n  - method: System.String.Concat\n    to: [nowhere]\nunmodelled-external: string-or-collection-return\n", 3, "to")]
    [InlineData("propagators.yml", "propagators: []\nunmodelled-external: everything\n", 2, "unmodelled-external")]
    [InlineData("sources.yml", "controllers: {}\n", 1, "")]                                                 // keys missing
    public void Invalid_files_throw_with_their_line(string name, string text, int line, string fragment)
    {
        var dir = WriteModels((name, text));

        var e = Assert.Throws<ModelException>(() => ModelLoader.Load(dir));

        Assert.Equal(Path.Combine(dir, name), e.File);
        Assert.Equal(line, e.Line);
        Assert.Contains(fragment, e.Message);
    }

    /// Task 29: a rule's own sources (`sources:`, with `receiver:`), a sink's `message:`, keyed sanitizers (`key:`,
    /// `key-is:`), a property path and `unless:` in a condition, a misuse rule's taint form, `only-for:` and `known-text:`.
    [Fact]
    public void The_task_29_keys_are_read()
    {
        var dir = WriteModels(
            ("sql-injection.yml", """
                rule: csharp.sql-injection
                kind: taint
                sources:
                  - property-get: A.Host
                  - property-get: B.Value
                    receiver: A.Base
                sinks:
                  - method: T.Select
                    args: [0]
                    message: "a filter"
                    when:
                      - property: StartInfo.FileName
                        unless: '^x$'
                sanitizers:
                  - property-get: H.Item
                    key: '(?i)^host$'
                  - property-get: H.Item
                    key-is: N.Host
                  - method: D.TryGetValue
                    receiver-type: H
                    key: '^host$'
                """),
            ("xxe.yml", "rule: csharp.xxe\nkind: misuse\nmisuse:\n  test-code: []\nsinks:\n  - method: S..ctor\n    args: [0]\n"),
            ("propagators.yml", "propagators:\n  - method: System.Type.GetType\n    from: [0]\n    only-for: [csharp.xxe]\nunmodelled-external: none\nknown-text:\n  - { member: System.Uri.SchemeDelimiter, text: \"://\" }\n"));

        var models = ModelLoader.Load(dir);

        var sql = models.Rules.Single(r => r.RuleId == "csharp.sql-injection");
        Assert.Equal(new[] { "A.Host", "B.Value" }, sql.Sources.Select(s => s.Member.ToString()));
        Assert.Null(sql.Sources[0].Receiver);
        Assert.Equal("A.Base", sql.Sources[1].Receiver!.ToString());
        var sink = Assert.Single(sql.Sinks);
        Assert.Equal("a filter", sink.Message);
        var condition = Assert.Single(sink.When);
        Assert.Equal("StartInfo.FileName", condition.Property);
        Assert.True(condition.Negated);
        Assert.Equal(3, sql.KeySanitizers.Count);
        Assert.Null(sql.KeySanitizers[0].ReceiverType);
        Assert.Equal(MemberKind.Method, sql.KeySanitizers[2].Member.Kind);
        Assert.Equal("H", sql.KeySanitizers[2].ReceiverType);
        Assert.Equal("(?i)^host$", sql.KeySanitizers[0].Matches!.ToString());
        Assert.Equal("N.Host", sql.KeySanitizers[1].Is!.ToString());
        Assert.Empty(sql.Sanitizers);
        var xxe = models.Rules.Single(r => r.RuleId == "csharp.xxe");
        Assert.Equal(RuleKind.Misuse, xxe.Kind);
        Assert.Equal(MemberKind.Constructor, Assert.Single(xxe.Sinks).Member.Kind);
        Assert.Equal(new[] { "csharp.xxe" }, Assert.Single(models.Propagators).OnlyFor);
        Assert.Equal("://", models.KnownTexts["System.Uri.SchemeDelimiter"]);
    }

    /// Task 31: sources.yml's `validation:` and a rule's `validation: metacharacters:` (one character class).
    [Fact]
    public void The_validation_models_are_read()
    {
        var models = ModelLoader.Load(ShippedModels());
        var v = models.Sources.Validation!;
        Assert.Equal(new MemberPattern("Microsoft.AspNetCore.Mvc.ModelBinding.ModelStateDictionary", "IsValid", false, MemberKind.PropertyGet), v.IsValid);
        Assert.Contains(v.TryValidate, p => p.TypeName == "Microsoft.AspNetCore.Mvc.ControllerBase" && p.MemberName == "TryValidateModel");
        Assert.Equal("SuppressModelStateInvalidFilter", v.SuppressOption);
        Assert.Equal("System.ComponentModel.DataAnnotations.RegularExpressionAttribute", v.RegularExpression);
        var taint = models.Rules.Where(r => r.Kind == RuleKind.Taint).ToList();
        Assert.Equal(15, taint.Count);
        // Ruling R-E34: command-injection, code-injection and unsafe-reflection are never cleaned by validation; the others name their metacharacters.
        var neverIds = new HashSet<string>(StringComparer.Ordinal) { "csharp.command-injection", "csharp.code-injection", "csharp.unsafe-reflection" };
        Assert.All(taint.Where(r => neverIds.Contains(r.RuleId)), r =>
        {
            Assert.True(r.ValidationNever);
            Assert.Null(r.ValidationMetacharacters);
        });
        Assert.All(taint.Where(r => !neverIds.Contains(r.RuleId)), r => Assert.True(r.ValidationMetacharacters != null && !r.ValidationNever));
        Assert.Equal("InvalidModelStateResponseFactory", v.ResponseFactory);
        Assert.Contains("AddModelError", v.KeepsValidity);
        Assert.DoesNotContain("Remove", v.KeepsValidity);
        var sql = models.Rules.Single(r => r.RuleId == "csharp.sql-injection").ValidationMetacharacters!;
        Assert.True(sql.IsMatch("'") && sql.IsMatch(" ") && sql.IsMatch("ʼ") && !sql.IsMatch("a") && !sql.IsMatch("_"));
        var path = models.Rules.Single(r => r.RuleId == "csharp.path-traversal").ValidationMetacharacters!;
        Assert.True(path.IsMatch("/") && path.IsMatch("\\") && !path.IsMatch("."));
    }

    [Theory]
    [InlineData("validation:\n  metacharacters: 'abc'\n", 7, "character class")]          // no class
    [InlineData("validation:\n  metacharacters: '[a]b]'\n", 7, "character class")]        // more than one character
    [InlineData("validation:\n  metacharacters: '[z-a]'\n", 7, "regular expression")]     // does not parse (a reversed range)
    [InlineData("validation:\n  characters: '[a]'\n", 7, "unknown key")]
    [InlineData("validation: sometimes\n", 6, "never")]                                     // a scalar other than never
    public void An_invalid_validation_model_throws_with_its_line(string validation, int line, string fragment)
    {
        var dir = WriteModels(("sql-injection.yml", "rule: csharp.sql-injection\nkind: taint\nsinks:\n  - method: A.B\n    args: [0]\n" + validation));

        var e = Assert.Throws<ModelException>(() => ModelLoader.Load(dir));

        Assert.Equal(line, e.Line);
        Assert.Contains(fragment, e.Message);
    }

    [Fact]
    public void A_missing_shared_file_is_an_error()
    {
        var dir = WriteModels();
        File.Delete(Path.Combine(dir, "propagators.yml"));
        var e = Assert.Throws<ModelException>(() => ModelLoader.Load(dir));
        Assert.Equal(Path.Combine(dir, "propagators.yml"), e.File);
    }

    [Fact]
    public void Own_sources_only_and_extended_misuse_models_are_read()
    {
        var dir = WriteModels(
            ("zip-slip.yml", """
                rule: csharp.zip-slip
                kind: taint
                own-sources-only: true
                sources:
                  - property-get: System.IO.Compression.ZipArchiveEntry.FullName
                sinks:
                  - method: System.IO.Compression.ZipFileExtensions.ExtractToFile
                    args: [1]
                """),
            ("sql-injection.yml", """
                rule: csharp.sql-injection
                kind: taint
                own-sources-only: false
                sinks:
                  - method: System.Data.Common.DbCommand.CommandText
                    args: [0]
                """),
            ("cors-credentials.yml", """
                rule: csharp.cors-credentials
                kind: misuse
                misuse:
                  test-code: ['tests/']
                  calls:
                    - method: Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper.Raw
                      non-constant-args: [0]
                      safe-arg-calls:
                        - System.Net.WebUtility.HtmlEncode
                      message: "renders unencoded HTML"
                    - method: Microsoft.AspNetCore.Builder.DeveloperExceptionPageExtensions.UseDeveloperExceptionPage
                      outside-if:
                        - Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsDevelopment
                        - { method: Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsEnvironment, arg: 1, matches: '(?i)^(dev(elopment)?|local)$' }
                        - { property: Microsoft.Extensions.Hosting.IHostEnvironment.EnvironmentName, is: Microsoft.Extensions.Hosting.Environments.Development }
                        - { preprocessor: DEBUG }
                      message: "enables developer exception page"
                    - method: Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowAnyOrigin
                      with-call:
                        - Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials
                      message: "allows any origin with credentials"
                    - method: System.Security.Cryptography.HashAlgorithm.Create
                      param-count: 0
                  values:
                    - property-set: Microsoft.IdentityModel.Tokens.TokenValidationParameters.RequireSignedTokens
                      constant: false
                      outside-if:
                        - Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsDevelopment
                      message: "disables signature verification"
                    - method: Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.WithOrigins
                      args: [0]
                      constant: "*"
                      with-call:
                        - Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials
                      message: "allows wildcard origin with credentials"
                    - method: Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.SetIsOriginAllowed
                      args: [0]
                      accepts-all: true
                      with-call:
                        - Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials
                      message: "allows every origin with credentials"
                    - method: System.Security.Cryptography.HashAlgorithm.Create
                      args: [0]
                      matches: '(?i)^(MD5|SHA1)$'
                    - method: System.Security.Cryptography.IncrementalHash.CreateHash
                      args: [0]
                      is: System.Security.Cryptography.HashAlgorithmName.MD5
                  attributes:
                    - type: Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute
                    - type: System.Web.Http.Cors.EnableCorsAttribute
                      args:
                        - { arg: 0, constant: "*" }
                        - { arg: 1, matches: '^\*$' }
                      named:
                        SupportsCredentials: true
                      message: "enables wildcard CORS with credentials"
                """));

        var models = ModelLoader.Load(dir);

        var zip = models.Rules.Single(r => r.RuleId == "csharp.zip-slip");
        Assert.Equal(RuleKind.Taint, zip.Kind);
        Assert.True(zip.OwnSourcesOnly);
        Assert.False(models.Rules.Single(r => r.RuleId == "csharp.sql-injection").OwnSourcesOnly);

        var cors = models.Rules.Single(r => r.RuleId == "csharp.cors-credentials");
        Assert.Equal(RuleKind.Misuse, cors.Kind);
        var m = cors.Misuse!;
        Assert.Equal(4, m.Calls.Count);
        Assert.Equal(new[] { 0 }, m.Calls[0].NonConstantArgs);
        Assert.Equal("System.Net.WebUtility.HtmlEncode", Assert.Single(m.Calls[0].SafeArgCalls).ToString());
        Assert.Equal("renders unencoded HTML", m.Calls[0].Message);
        Assert.Equal(4, m.Calls[1].OutsideIf.Count);
        Assert.Equal("Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsDevelopment", m.Calls[1].OutsideIf[0].Member!.ToString());
        Assert.Equal(1, m.Calls[1].OutsideIf[1].Arg);
        Assert.Matches(m.Calls[1].OutsideIf[1].Matches!, "Local");
        Assert.Equal(MemberKind.PropertyGet, m.Calls[1].OutsideIf[2].Member!.Kind);
        Assert.Equal("Microsoft.Extensions.Hosting.Environments.Development", m.Calls[1].OutsideIf[2].Is!.ToString());
        Assert.Equal("DEBUG", m.Calls[1].OutsideIf[3].Preprocessor);
        Assert.Equal("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials", Assert.Single(m.Calls[2].WithCall).ToString());
        Assert.Equal(0, m.Calls[3].ParamCount);

        Assert.Equal(5, m.Values.Count);
        Assert.Equal(false, m.Values[0].Constant);
        Assert.Equal(new[] { "Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsDevelopment" }, m.Values[0].OutsideIf.Select(p => p.Member!.ToString()));
        Assert.Equal("disables signature verification", m.Values[0].Message);
        Assert.Equal("*", m.Values[1].Constant);
        Assert.Equal("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials", Assert.Single(m.Values[1].WithCall).ToString());
        Assert.True(m.Values[2].AcceptsAll);
        Assert.Equal("Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials", Assert.Single(m.Values[2].WithCall).ToString());
        Assert.Matches(m.Values[3].Matches!, "sha1");
        Assert.Equal("System.Security.Cryptography.HashAlgorithmName.MD5", m.Values[4].Is!.ToString());

        Assert.Equal(2, m.Attributes.Count);
        Assert.Equal("Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute", m.Attributes[0].Type);
        Assert.Empty(m.Attributes[0].Args);
        Assert.Empty(m.Attributes[0].Named);
        Assert.Null(m.Attributes[0].Message);
        Assert.Equal("System.Web.Http.Cors.EnableCorsAttribute", m.Attributes[1].Type);
        Assert.Equal(2, m.Attributes[1].Args.Count);
        Assert.Equal((0, (object?)"*"), (m.Attributes[1].Args[0].Arg, m.Attributes[1].Args[0].Constant));
        Assert.Equal(1, m.Attributes[1].Args[1].Arg);
        Assert.Matches(m.Attributes[1].Args[1].Matches!, "*");
        Assert.Equal(true, m.Attributes[1].Named["SupportsCredentials"]);
        Assert.Equal("enables wildcard CORS with credentials", m.Attributes[1].Message);
    }

    [Theory]
    [InlineData("rule: csharp.zip-slip\nkind: taint\nown-sources-only: true\nsinks:\n  - method: A.B\n    args: [0]\n", 3, "sources")]
    [InlineData("rule: csharp.zip-slip\nkind: taint\nown-sources-only: maybe\nsources:\n  - property-get: A.B\nsinks:\n  - method: A.C\n    args: [0]\n", 3, "true or false")]
    [InlineData("rule: csharp.zip-slip\nkind: misuse\nown-sources-only: true\nmisuse:\n  test-code: []\n", 3, "taint")]
    public void Invalid_own_sources_only_throws_with_its_line(string text, int line, string fragment)
    {
        var dir = WriteModels(("zip-slip.yml", text));

        var e = Assert.Throws<ModelException>(() => ModelLoader.Load(dir));

        Assert.Equal(line, e.Line);
        Assert.Contains(fragment, e.Message);
    }

    [Theory]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      created: [C]\n      constant: false\n", 6, "created or accepts-all")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      constant: [a]\n", 7, "constant")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      constant:\n", 7, "constant")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      constant: false\n      with-call: []\n", 8, "with-call")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      constant: false\n      with-call: [A..ctor]\n", 8, "methods")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - property-get: A.B\n      non-constant-args: [0]\n", 7, "non-constant-args")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - property-get: A.B\n      param-count: 0\n", 7, "param-count")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      param-count: -1\n", 7, "param-count")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - method: A.B\n      args: [0]\n      matches: '('\n", 8, "regular expression")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - method: A.B\n      args: [0]\n      is: A.B*\n", 8, "'*'")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - method: A.B\n      args: [0]\n      constant: \"x\"\n      is: A.C\n", 6, "created or accepts-all")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      non-constant-args: []\n", 7, "non-constant-args")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      non-constant-args: [0, 0]\n", 7, "non-constant-args")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      outside-if: []\n", 7, "outside-if")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      outside-if: [A..ctor]\n", 7, "methods")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      safe-arg-calls: [A.C]\n", 7, "non-constant-args")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      non-constant-args: [0]\n      safe-arg-calls: []\n", 8, "safe-arg-calls")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      outside-if:\n        - { method: A.C, arg: 1 }\n", 8, "matches or is")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      outside-if:\n        - { property: A.P }\n", 8, "matches or is")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      outside-if:\n        - { preprocessor: DEBUG, arg: 0 }\n", 8, "preprocessor")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      with-call: []\n", 7, "with-call")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      with-call: [A..ctor]\n", 7, "methods")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      without-call: []\n", 7, "without-call")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      without-call: [A..ctor]\n", 7, "methods")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      missing-properties: [Secure]\n", 7, "constructor")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A..ctor\n      missing-properties: []\n", 7, "missing-properties")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      unless-deleted-cookie: true\n", 7, "constructor")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A..ctor\n      unless-deleted-cookie: false\n", 7, "unless-deleted-cookie")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      unless-passed-to: [A.C]\n", 7, "constructor")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      returns-only: []\n", 7, "returns-only")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - method: A.B\n      args: [0]\n      constant: false\n      unless-deleted-cookie: true\n", 9, "property-set")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - method: A.B\n      args: [0]\n      constant: false\n      unless-passed-to: [A.C]\n", 9, "property-set")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A..ctor\n      type-args:\n        - { arg: 0, type: B }\n", 8, "method")]
    [InlineData("misuse:\n  test-code: []\n  calls:\n    - method: A.B\n      type-args: []\n", 7, "type-args")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - method: A.B\n      args: [0]\n      typeof: []\n", 8, "empty")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      constant: true\n      with: { property: P }\n", 8, "values or matches")]
    [InlineData("misuse:\n  test-code: []\n  values:\n    - property-set: A.B\n      constant: true\n      with: { property: P, values: [X], matches: 'a' }\n", 8, "values or matches")]
    [InlineData("misuse:\n  test-code: []\n  attributes:\n    - message: \"x\"\n", 6, "type")]
    [InlineData("misuse:\n  test-code: []\n  attributes:\n    - type: A.B\n      args: []\n", 7, "args")]
    [InlineData("misuse:\n  test-code: []\n  attributes:\n    - type: A.B\n      args:\n        - { arg: 0 }\n", 8, "constant or matches")]
    [InlineData("misuse:\n  test-code: []\n  attributes:\n    - type: A.B\n      args:\n        - { arg: 0, constant: \"*\", matches: \"x\" }\n", 8, "constant or matches")]
    [InlineData("misuse:\n  test-code: []\n  attributes:\n    - type: A.B\n      args:\n        - { arg: 0, matches: \"(\" }\n", 8, "regular expression")]
    [InlineData("misuse:\n  test-code: []\n  attributes:\n    - type: A.B\n      named: {}\n", 7, "named")]
    [InlineData("misuse:\n  test-code: []\n  attributes:\n    - type: A.B\n      named: [a]\n", 7, "named")]
    [InlineData("misuse:\n  test-code: []\n  attributes:\n    - type: A.B\n      named:\n        1bad: true\n", 8, "not a name")]
    [InlineData("misuse:\n  test-code: []\n  attributes:\n    - type: A.B\n      named:\n        Ok: [a]\n", 8, "constant")]
    public void An_invalid_extended_misuse_model_throws_with_its_line(string misuse, int line, string fragment)
    {
        var dir = WriteModels(("xxe.yml", "rule: csharp.xxe\nkind: misuse\n" + misuse));

        var e = Assert.Throws<ModelException>(() => ModelLoader.Load(dir));

        Assert.Equal(line, e.Line);
        Assert.Contains(fragment, e.Message);
    }

    [Fact]
    public void Taint_test_code_and_strip_chars_models_are_read()
    {
        var dir = WriteModels(
            ("log-injection.yml", """
                rule: csharp.log-injection
                kind: taint
                test-code:
                  - 'tests/'
                  - '*Tests.cs'
                sinks:
                  - method: A.Log
                    args: [0]
                sanitizers:
                  - strip-chars: "\r\n"
                """));

        var models = ModelLoader.Load(dir);
        var log = models.Rules.Single(r => r.RuleId == "csharp.log-injection");
        Assert.Equal(new[] { "tests/", "*Tests.cs" }, log.TestCode);
        Assert.Equal(new[] { "\r\n" }, log.StripCharSanitizers);
    }

    [Theory]
    [InlineData("rule: csharp.log-injection\nkind: taint\nsinks:\n  - method: A.Log\n    args: [0]\nsanitizers:\n  - strip-chars: \"\"\n", 7, "non-empty")]
    [InlineData("rule: csharp.log-injection\nkind: taint\nsinks:\n  - method: A.Log\n    args: [0]\nsanitizers:\n  - strip-chars: \"\\r\\n\"\n    type: System.String\n", 8, "strip-chars")]
    [InlineData("rule: csharp.xxe\nkind: misuse\ntest-code: ['tests/']\nmisuse:\n  test-code: []\n", 3, "taint")]
    public void Invalid_taint_test_code_or_strip_chars_throws_with_its_line(string text, int line, string fragment)
    {
        var name = text.StartsWith("rule: csharp.xxe", StringComparison.Ordinal) ? "xxe.yml" : "log-injection.yml";
        var dir = WriteModels((name, text));

        var e = Assert.Throws<ModelException>(() => ModelLoader.Load(dir));

        Assert.Equal(line, e.Line);
        Assert.Contains(fragment, e.Message);
    }

    [Fact]
    public void Directory_sinks_and_segment_only_sanitizers_are_read_and_validated()
    {
        var validDir = WriteModels(("path-traversal.yml", """
            rule: csharp.path-traversal
            kind: taint
            sinks:
              - method: System.IO.Directory.CreateDirectory
                args: [0]
                directory: true
            sanitizers:
              - method: System.IO.Path.GetFileName
                segment-only: true
            """));
        var rule = ModelLoader.Load(validDir).Rules.Single(r => r.RuleId == "csharp.path-traversal");
        Assert.True(Assert.Single(rule.Sinks).Directory);
        Assert.Single(rule.SegmentSanitizers);

        var badSinkDir = WriteModels(("path-traversal.yml", """
            rule: csharp.path-traversal
            kind: taint
            sinks:
              - property-set: A.Dir
                directory: true
            """));
        var sinkEx = Assert.Throws<ModelException>(() => ModelLoader.Load(badSinkDir));
        Assert.Equal(5, sinkEx.Line);
        Assert.Contains("directory", sinkEx.Message);

        var badSanDir = WriteModels(("path-traversal.yml", """
            rule: csharp.path-traversal
            kind: taint
            sinks:
              - method: A.Dir
                args: [0]
            sanitizers:
              - method: A.Encode
                receiver-type: A.Encoder
                segment-only: true
            """));
        var sanEx = Assert.Throws<ModelException>(() => ModelLoader.Load(badSanDir));
        Assert.Equal(9, sanEx.Line);
        Assert.Contains("segment-only", sanEx.Message);
    }

    [Fact]
    public void Encoding_sanitizers_and_decoders_are_read_and_validated()
    {
        var validDir = WriteModels(("xss.yml", """
            rule: csharp.xss
            kind: taint
            sinks:
              - method: Microsoft.AspNetCore.Mvc.ControllerBase.Content
                args: [0]
            sanitizers:
              - method: System.Text.Encodings.Web.TextEncoder.Encode
                receiver-type: System.Text.Encodings.Web.UrlEncoder
                encoding: url
                clears: [html]
            decoders:
              - method: System.Net.WebUtility.UrlDecode
                undoes: [url]
            """));
        var rule = ModelLoader.Load(validDir).Rules.Single(r => r.RuleId == "csharp.xss");
        var es = Assert.Single(rule.EncodingSanitizers);
        Assert.Equal("url", es.Encoding);
        Assert.Equal(new[] { "html" }, es.Clears);
        Assert.Equal("System.Text.Encodings.Web.UrlEncoder", es.ReceiverType);
        var dec = Assert.Single(rule.Decoders);
        Assert.Equal(new[] { "url" }, dec.Undoes);

        var badClearsDir = WriteModels(("xss.yml", """
            rule: csharp.xss
            kind: taint
            sinks:
              - method: Microsoft.AspNetCore.Mvc.ControllerBase.Content
                args: [0]
            sanitizers:
              - method: System.Net.WebUtility.HtmlEncode
                clears: [html]
            """));
        var clearsEx = Assert.Throws<ModelException>(() => ModelLoader.Load(badClearsDir));
        Assert.Equal(8, clearsEx.Line);
        Assert.Contains("clears", clearsEx.Message);

        var selfClearsDir = WriteModels(("xss.yml", """
            rule: csharp.xss
            kind: taint
            sinks:
              - method: Microsoft.AspNetCore.Mvc.ControllerBase.Content
                args: [0]
            sanitizers:
              - method: System.Net.WebUtility.HtmlEncode
                encoding: html
                clears: [html]
            """));
        var selfEx = Assert.Throws<ModelException>(() => ModelLoader.Load(selfClearsDir));
        Assert.Equal(9, selfEx.Line);
        Assert.Contains("html", selfEx.Message);

        var badDecoderDir = WriteModels(("xss.yml", """
            rule: csharp.xss
            kind: taint
            sinks:
              - method: Microsoft.AspNetCore.Mvc.ControllerBase.Content
                args: [0]
            decoders:
              - method: System.Net.WebUtility.UrlDecode
                undoes: []
            """));
        var decEx = Assert.Throws<ModelException>(() => ModelLoader.Load(badDecoderDir));
        Assert.Equal(8, decEx.Line);
        Assert.Contains("undoes", decEx.Message);
    }

    /// A copy of the shipped models with the given files written over (or added).
    private string WriteModels(params (string Name, string Text)[] files)
    {
        var dir = TempDir();
        foreach (var f in Directory.GetFiles(ShippedModels(), "*.yml")) File.Copy(f, Path.Combine(dir, Path.GetFileName(f)));
        foreach (var (name, text) in files) File.WriteAllText(Path.Combine(dir, name), text, new UTF8Encoding(false));
        return dir;
    }
}

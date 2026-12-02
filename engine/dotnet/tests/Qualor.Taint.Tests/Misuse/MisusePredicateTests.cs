using System.Text;
using Qualor.Taint.Tests.Intraprocedural;
using static Qualor.Taint.Tests.Misuse.MisuseSnippet;

namespace Qualor.Taint.Tests.Misuse;

/// Tests for the extended `kind: misuse` capabilities:
/// - `values:` with `constant:`, `with-call:`, and `message:`;
/// - `calls:` with `non-constant-args:`, `outside-if:`, `with-call:`, and `message:` (methods, ctors, Razor views);
/// - `attributes:` with `type:`, `args:` (`constant:` / `matches:`), `named:`, and `message:`.
public sealed class MisusePredicateTests : TempDirs
{
    private AnalysisResult AnalyzeWith(string ruleFileName, string ruleYaml, string code, string path = "Snippet.cs")
    {
        var dir = TempDir();
        foreach (var f in Directory.GetFiles(ModelLoaderTests.ShippedModels(), "*.yml"))
            File.Copy(f, Path.Combine(dir, Path.GetFileName(f)));
        File.WriteAllText(Path.Combine(dir, ruleFileName), ruleYaml, new UTF8Encoding(false));
        var models = ModelLoader.Load(dir);
        var result = new TaintEngine(models, Snippet.Options).Analyze(Compile(code, path), CancellationToken.None);
        if (result.Stats.FailedMethods > 0) throw new InvalidOperationException("failed bodies: " + string.Join("; ", result.Stats.FirstErrors));
        return result;
    }

    private static IReadOnlyList<int> LinesFor(AnalysisResult result, string rule, string path = "Snippet.cs") =>
        result.Findings
            .Where(f => f.RuleId == rule && f.Sink.SourceTree!.FilePath == path)
            .Select(f => f.Sink.GetLineSpan().StartLinePosition.Line + 1)
            .OrderBy(l => l)
            .ToList();

    [Fact]
    public void Value_constant_check_follows_locals_conditionals_coalesce_and_uses_optional_message()
    {
        const string yaml = """
            rule: csharp.jwt-unverified
            kind: misuse
            misuse:
              test-code: ['tests/']
              values:
                - property-set: Microsoft.IdentityModel.Tokens.TokenValidationParameters.RequireSignedTokens
                  constant: false
                  message: "disables signature requirement"
                - property-set: Microsoft.AspNetCore.Http.CookieOptions.Secure
                  constant: false
                  at: object
            """;

        const string code = """
            using Microsoft.AspNetCore.Http;
            using Microsoft.IdentityModel.Tokens;

            public class SecurityConfig
            {
                private const bool Disabled = false;

                public TokenValidationParameters Direct() => new TokenValidationParameters { RequireSignedTokens = false }; /*sink*/
                public void Assigned(TokenValidationParameters p) { p.RequireSignedTokens = false; } /*sink*/
                public void FromLocal(TokenValidationParameters p) { var v = false; p.RequireSignedTokens = v; } /*sink*/
                public void FromConst(TokenValidationParameters p) { p.RequireSignedTokens = Disabled; } /*sink*/
                public void FromNegated(TokenValidationParameters p) { p.RequireSignedTokens = !true; } /*sink*/
                public void FromTernary(TokenValidationParameters p, bool dev) { p.RequireSignedTokens = dev ? false : true; } /*sink*/
                public void FromCoalesce(TokenValidationParameters p, bool? opt) { p.RequireSignedTokens = opt ?? false; } /*sink*/
                public void Safe(TokenValidationParameters p, bool flag)
                {
                    p.RequireSignedTokens = true;
                    p.RequireSignedTokens = flag;
                }
                public CookieOptions InsecureCookie() => new CookieOptions /*sink*/
                {
                    HttpOnly = true,
                    Secure = false,
                };
                public CookieOptions SafeCookie() => new CookieOptions { Secure = true };
            }
            """;

        var result = AnalyzeWith("jwt-unverified.yml", yaml, code);

        var ruleFindings = result.Findings.Where(f => f.RuleId == "csharp.jwt-unverified").ToList();
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.jwt-unverified"));
        var withCustom = ruleFindings.First(f => f.Sink.GetLineSpan().StartLinePosition.Line + 1 == Snippet.Marked(code)[0]);
        Assert.Equal("disables signature requirement", withCustom.Message);
        Assert.Contains("disables signature requirement", withCustom.Path[0].Message);

        var withDefault = ruleFindings.Last();
        Assert.Null(withDefault.Message);
        Assert.Contains("false", withDefault.Path[0].Message);
    }

    [Fact]
    public void Call_non_constant_args_checks_methods_constructors_dynamic_and_razor_views()
    {
        const string yaml = """
            rule: csharp.razor-raw-html
            kind: misuse
            misuse:
              test-code: ['tests/']
              calls:
                - method: Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper.Raw
                  non-constant-args: [0]
                  message: "renders unencoded HTML"
                - method: Microsoft.AspNetCore.Html.HtmlString..ctor
                  non-constant-args: [0]
                  message: "constructs raw HtmlString"
            """;

        const string code = """
            using Microsoft.AspNetCore.Html;
            using Microsoft.AspNetCore.Mvc.Rendering;

            public class ViewRenderer
            {
                private const string Banner = "<b>Welcome</b>";

                public void Cases(IHtmlHelper html, string bio, bool cond, dynamic bag)
                {
                    html.Raw("<b>ok</b>");
                    html.Raw("<b>" + "ok" + "</b>");
                    html.Raw(Banner);
                    html.Raw((string?)null);
                    var fixedHtml = "<i>hi</i>";
                    html.Raw(fixedHtml);

                    html.Raw(bio); /*sink*/
                    html.Raw($"<b>{bio}</b>"); /*sink*/
                    html.Raw(cond ? "<b>ok</b>" : bio); /*sink*/
                    html.Raw(bag.Bio); /*sink*/

                    _ = new HtmlString("<b>ok</b>");
                    _ = new HtmlString(bio); /*sink*/
                }
            }
            """;

        var result = AnalyzeWith("razor-raw-html.yml", yaml, code);

        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.razor-raw-html"));
        Assert.All(result.Findings.Where(f => f.RuleId == "csharp.razor-raw-html"), f =>
        {
            Assert.NotNull(f.Message);
            Assert.Contains(f.Message!, f.Path[0].Message);
        });

        // Razor-compiled view with #line directives mapping back to .cshtml
        const string razorGenerated = """
            using Microsoft.AspNetCore.Mvc.Rendering;

            public class ProfileVm { public string Bio { get; set; } = ""; }

            internal sealed class Views_Profile_Show : global::Microsoft.AspNetCore.Mvc.Razor.RazorPage<ProfileVm>
            {
                public override global::System.Threading.Tasks.Task ExecuteAsync()
                {
            #line (4,2)-(4,24) 6 "/src/App/Views/Profile/Show.cshtml"
            Write(Html.Raw("<b>ok</b>")
            #line default
            #line hidden
                    );
            #line (8,2)-(8,21) 6 "/src/App/Views/Profile/Show.cshtml"
            Write(Html.Raw(Model.Bio)
            #line default
            #line hidden
                    );
                    return global::System.Threading.Tasks.Task.CompletedTask;
                }
                public IHtmlHelper<ProfileVm> Html { get; set; } = default!;
            }
            """;

        var razorResult = AnalyzeWith("razor-raw-html.yml", yaml, razorGenerated, "/src/App/obj/Views_Profile_Show_cshtml.g.cs");
        var finding = Assert.Single(razorResult.Findings, f => f.RuleId == "csharp.razor-raw-html");
        Assert.Equal("/src/App/Views/Profile/Show.cshtml", finding.SinkSpan.Path);
        Assert.Equal(8, finding.SinkSpan.StartLinePosition.Line + 1);
        Assert.Equal("renders unencoded HTML", finding.Message);
    }

    [Fact]
    public void Call_outside_if_respects_if_branches_early_returns_throws_and_top_level_statements()
    {
        const string yaml = """
            rule: csharp.debug-enabled
            kind: misuse
            misuse:
              test-code: ['tests/']
              calls:
                - method: Microsoft.AspNetCore.Builder.DeveloperExceptionPageExtensions.UseDeveloperExceptionPage
                  outside-if:
                    - Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsDevelopment
                  message: "developer exception page enabled outside Development"
            """;

        const string code = """
            using Microsoft.AspNetCore.Builder;
            using Microsoft.Extensions.Hosting;

            public class Startup
            {
                public void Unguarded(IApplicationBuilder app)
                {
                    app.UseDeveloperExceptionPage(); /*sink*/
                }

                public void GuardedIfBlock(IApplicationBuilder app, IHostEnvironment env)
                {
                    if (env.IsDevelopment())
                    {
                        app.UseDeveloperExceptionPage();
                    }
                }

                public void GuardedSingleStatement(IApplicationBuilder app, IHostEnvironment env)
                {
                    if (env.IsDevelopment())
                        app.UseDeveloperExceptionPage();
                }

                public void GuardedAndCondition(IApplicationBuilder app, IHostEnvironment env, bool flag)
                {
                    if (env.IsDevelopment() && flag)
                    {
                        app.UseDeveloperExceptionPage();
                    }
                }

                public void GuardedEarlyReturn(IApplicationBuilder app, IHostEnvironment env)
                {
                    if (!env.IsDevelopment()) return;
                    app.UseDeveloperExceptionPage();
                }

                public void GuardedEarlyThrow(IApplicationBuilder app, IHostEnvironment env)
                {
                    if (!env.IsDevelopment())
                    {
                        throw new InvalidOperationException();
                    }
                    app.UseDeveloperExceptionPage();
                }

                public void GuardedElseBranch(IApplicationBuilder app, IHostEnvironment env)
                {
                    if (!env.IsDevelopment())
                    {
                        app.UseHsts();
                    }
                    else
                    {
                        app.UseDeveloperExceptionPage();
                    }
                }

                public void GuardedBoolLocal(IApplicationBuilder app, IHostEnvironment env)
                {
                    var isDev = env.IsDevelopment();
                    if (isDev)
                    {
                        app.UseDeveloperExceptionPage();
                    }
                }

                public void InvertedGuardReports(IApplicationBuilder app, IHostEnvironment env)
                {
                    if (!env.IsDevelopment())
                    {
                        app.UseDeveloperExceptionPage(); /*sink*/
                    }
                }

                public void NonExitingIfReports(IApplicationBuilder app, IHostEnvironment env)
                {
                    if (!env.IsDevelopment())
                    {
                        app.UseHsts();
                    }
                    app.UseDeveloperExceptionPage(); /*sink*/
                }

                public void OrConditionReports(IApplicationBuilder app, IHostEnvironment env)
                {
                    if (env.IsDevelopment() || env.IsStaging())
                    {
                        app.UseDeveloperExceptionPage(); /*sink*/
                    }
                }
            }
            """;

        var result = AnalyzeWith("debug-enabled.yml", yaml, code);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.debug-enabled"));

        // Top-level Program.cs: early return guard vs unguarded call
        const string topLevelGuarded = """
            using Microsoft.AspNetCore.Builder;
            using Microsoft.Extensions.Hosting;
            var builder = WebApplication.CreateBuilder(args);
            var app = builder.Build();
            if (!app.Environment.IsDevelopment()) return;
            app.UseDeveloperExceptionPage();
            """;
        Assert.Empty(LinesFor(AnalyzeWith("debug-enabled.yml", yaml, topLevelGuarded, "Program.cs"), "csharp.debug-enabled", "Program.cs"));

        const string topLevelGuardedLocal = """
            using Microsoft.AspNetCore.Builder;
            using Microsoft.Extensions.Hosting;
            var builder = WebApplication.CreateBuilder(args);
            var app = builder.Build();
            var isDev = app.Environment.IsDevelopment();
            if (isDev)
            {
                app.UseDeveloperExceptionPage();
            }
            """;
        Assert.Empty(LinesFor(AnalyzeWith("debug-enabled.yml", yaml, topLevelGuardedLocal, "Program.cs"), "csharp.debug-enabled", "Program.cs"));

        const string topLevelUnguarded = """
            using Microsoft.AspNetCore.Builder;
            var builder = WebApplication.CreateBuilder(args);
            var app = builder.Build();
            app.UseDeveloperExceptionPage(); /*sink*/
            """;
        Assert.Equal(Snippet.Marked(topLevelUnguarded), LinesFor(AnalyzeWith("debug-enabled.yml", yaml, topLevelUnguarded, "Program.cs"), "csharp.debug-enabled", "Program.cs"));

        // ValueCheck also supports outside-if: (e.g. EnableDetailedErrors = true outside Development)
        const string valueOutsideIfYaml = """
            rule: csharp.debug-enabled
            kind: misuse
            misuse:
              test-code: ['tests/']
              values:
                - property-set: Demo.DebugOptions.EnableDetailedErrors
                  constant: true
                  outside-if:
                    - Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsDevelopment
                  message: "detailed errors enabled outside Development"
            """;
        const string valueOutsideIfCode = """
            using Microsoft.Extensions.Hosting;

            namespace Demo
            {
                public class DebugOptions { public bool EnableDetailedErrors { get; set; } }

                public class Config
                {
                    public void Configure(DebugOptions o, IHostEnvironment env)
                    {
                        if (env.IsDevelopment())
                        {
                            o.EnableDetailedErrors = true;
                        }
                        o.EnableDetailedErrors = true; /*sink*/
                    }
                }
            }
            """;
        Assert.Equal(Snippet.Marked(valueOutsideIfCode), LinesFor(AnalyzeWith("debug-enabled.yml", valueOutsideIfYaml, valueOutsideIfCode), "csharp.debug-enabled"));
    }

    [Fact]
    public void With_call_matches_fluent_chains_and_same_receiver_statements_for_calls_and_values()
    {
        const string yaml = """
            rule: csharp.cors-credentials
            kind: misuse
            misuse:
              test-code: ['tests/']
              calls:
                - method: Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowAnyOrigin
                  with-call:
                    - Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials
                  message: "allows any origin with credentials"
              values:
                - method: Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.SetIsOriginAllowed
                  args: [0]
                  accepts-all: true
                  with-call:
                    - Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials
                  message: "a callback accepting every origin"
                - method: Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.WithOrigins
                  args: [0]
                  constant: "*"
                  with-call:
                    - Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials
                  message: "wildcard origin with credentials"
            """;

        const string code = """
            using Microsoft.AspNetCore.Cors.Infrastructure;

            public class CorsSetup
            {
                private static CorsPolicyBuilder GetBuilder() => new();

                public void BadCases(CorsPolicyBuilder policy)
                {
                    policy.AllowAnyOrigin().AllowCredentials(); /*sink*/
                    policy.AllowCredentials().AllowAnyOrigin(); /*sink*/
                    policy.AllowAnyOrigin().AllowAnyHeader().AllowCredentials(); /*sink*/
                    new CorsPolicyBuilder().AllowAnyOrigin().AllowCredentials(); /*sink*/
                    GetBuilder().AllowAnyOrigin().AllowCredentials(); /*sink*/
                    policy.SetIsOriginAllowed(_ => true).AllowCredentials(); /*sink*/
                    policy.WithOrigins("*").AllowCredentials(); /*sink*/
                    policy.WithOrigins("https://a.com", "*").AllowCredentials(); /*sink*/
                }

                public void BadSeparateStatements(CorsPolicyBuilder policy)
                {
                    policy.AllowAnyOrigin(); /*sink*/
                    policy.AllowCredentials();
                }

                public void BadReverseStatements(CorsPolicyBuilder policy)
                {
                    policy.AllowCredentials();
                    policy.SetIsOriginAllowed(origin => true); /*sink*/
                }

                public void BadLocalFluent()
                {
                    var b = new CorsPolicyBuilder().AllowAnyOrigin(); /*sink*/
                    b.AllowCredentials();
                }

                public void BadLocalFromParam(CorsPolicyBuilder policy)
                {
                    var p = policy.AllowAnyOrigin(); /*sink*/
                    p.AllowCredentials();
                }

                public void SafeCases(CorsOptions options)
                {
                    var a = new CorsPolicyBuilder();
                    a.AllowAnyOrigin();
                    var b = new CorsPolicyBuilder();
                    b.AllowCredentials();

                    options.AddPolicy("open", p => p.AllowAnyOrigin());
                    options.AddPolicy("cred", p => p.WithOrigins("https://trusted.example").AllowCredentials());
                    options.AddPolicy("checked", p => p.SetIsOriginAllowed(o => o == "https://trusted.example").AllowCredentials());

                    GetBuilder().AllowAnyOrigin();
                    GetBuilder().AllowCredentials();
                }
            }
            """;

        var result = AnalyzeWith("cors-credentials.yml", yaml, code);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.cors-credentials"));

        // Separate top-level statements in Program.cs share the same BodyFacts
        const string topLevelCors = """
            using Microsoft.AspNetCore.Cors.Infrastructure;
            var policy = new CorsPolicyBuilder();
            policy.AllowAnyOrigin(); /*sink*/
            policy.AllowCredentials();
            """;
        Assert.Equal(Snippet.Marked(topLevelCors), LinesFor(AnalyzeWith("cors-credentials.yml", yaml, topLevelCors, "Program.cs"), "csharp.cors-credentials", "Program.cs"));
    }

    [Fact]
    public void Attributes_check_matches_exact_derived_positional_args_regex_and_named_args()
    {
        const string yaml = """
            rule: csharp.csrf-disabled
            kind: misuse
            misuse:
              test-code: ['tests/']
              attributes:
                - type: Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute
                  message: "disables antiforgery validation"
                - type: System.Web.Http.Cors.EnableCorsAttribute
                  args:
                    - { arg: 0, constant: "*" }
                  named:
                    SupportsCredentials: true
                  message: "enables wildcard CORS with credentials"
                - type: System.Web.Http.Cors.EnableCorsAttribute
                  args:
                    - { arg: 0, matches: '(^|,)\s*\*\s*(,|$)' }
                  named:
                    SupportsCredentials: true
                  message: "enables wildcard list CORS with credentials"
            """;

        const string code = """
            using Microsoft.AspNetCore.Mvc;
            using System.Web.Http.Cors;

            namespace System.Web.Http.Cors
            {
                [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
                public class EnableCorsAttribute : Attribute
                {
                    public EnableCorsAttribute(string origins, string headers, string methods) { }
                    public bool SupportsCredentials { get; set; }
                }
            }

            public class CustomIgnoreTokenAttribute : IgnoreAntiforgeryTokenAttribute { }

            [IgnoreAntiforgeryToken] /*sink*/
            public class UnsafeController : ControllerBase
            {
                private const string Any = "*";

                [HttpPost]
                [IgnoreAntiforgeryTokenAttribute] /*sink*/
                public void PostRaw() { }

                [CustomIgnoreToken] /*sink*/
                public void PostDerived() { }

                [EnableCors("*", "*", "*", SupportsCredentials = true)] /*sink*/
                public void CorsWildcard() { }

                [EnableCors(origins: Any, headers: "*", methods: "*", SupportsCredentials = true)] /*sink*/
                public void CorsNamedParam() { }

                [EnableCors("https://a.com, *", "*", "*", SupportsCredentials = true)] /*sink*/
                public void CorsRegexList() { }

                [EnableCors("https://a.com", "*", "*", SupportsCredentials = true)]
                public void CorsSafeOrigin() { }

                [EnableCors("*", "*", "*", SupportsCredentials = false)]
                public void CorsNoCredentialsFlag() { }

                [EnableCors("*", "*", "*")]
                public void CorsDefaultNoCredentials() { }
            }
            """;

        var result = AnalyzeWith("csrf-disabled.yml", yaml, code);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.csrf-disabled"));
        Assert.All(result.Findings.Where(f => f.RuleId == "csharp.csrf-disabled"), f =>
        {
            Assert.NotNull(f.Message);
            Assert.Contains(f.Message!, f.Path[0].Message);
        });
    }

    [Fact]
    public void Attributes_match_on_properties_and_parameters_and_property_set_value_supports_with_call()
    {
        const string yaml = """
            rule: csharp.cors-credentials
            kind: misuse
            misuse:
              test-code: ['tests/']
              values:
                - property-set: Demo.PolicyConfig.AllowAnyOrigin
                  constant: true
                  with-call:
                    - Demo.PolicyConfig.EnableCredentials
                  at: object
                  message: "enables wildcard origin with credentials"
              attributes:
                - type: Demo.SkipCheckAttribute
            """;

        const string code = """
            namespace Demo
            {
                [AttributeUsage(AttributeTargets.Property | AttributeTargets.Parameter)]
                public class SkipCheckAttribute : Attribute { }

                public class PolicyConfig
                {
                    public bool AllowAnyOrigin { get; set; }
                    public PolicyConfig EnableCredentials() => this;
                }

                public class Usage
                {
                    [SkipCheck] /*sink*/
                    public string Prop { get; set; } = "";

                    public void Action([SkipCheck] string p) /*sink*/
                    {
                        new PolicyConfig { AllowAnyOrigin = true }.EnableCredentials(); /*sink*/

                        var cfg = new PolicyConfig /*sink*/
                        {
                            AllowAnyOrigin = true,
                        };
                        cfg.EnableCredentials();

                        var safe = new PolicyConfig { AllowAnyOrigin = true };
                        var other = new PolicyConfig();
                        other.EnableCredentials();
                    }
                }
            }
            """;

        var result = AnalyzeWith("cors-credentials.yml", yaml, code);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.cors-credentials"));
    }

    [Fact]
    public void Value_is_matches_and_call_param_count_narrow_misuse_checks_precisely()
    {
        const string yaml = """
            rule: csharp.hash-check
            kind: misuse
            misuse:
              test-code: ['tests/']
              calls:
                - method: System.Security.Cryptography.HashAlgorithm.Create
                  param-count: 0
                  message: "parameterless HashAlgorithm.Create defaults to SHA-1"
              values:
                - method: System.Security.Cryptography.HashAlgorithm.Create
                  args: [0]
                  matches: '(?i)^(MD5|SHA-?1)$'
                - method: System.Security.Cryptography.IncrementalHash.CreateHash
                  args: [0]
                  is: System.Security.Cryptography.HashAlgorithmName.MD5
                - method: System.Security.Cryptography.IncrementalHash.CreateHash
                  args: [0]
                  is: System.Security.Cryptography.HashAlgorithmName.SHA1
            """;

        const string code = """
            using System;
            using System.Security.Cryptography;

            public class DigestUsage
            {
                public void Cases(byte[] key, byte[] password, byte[] salt, HashAlgorithmName alg, bool legacy)
                {
                    using var def = HashAlgorithm.Create(); /*sink*/
                    using var mixed = HashAlgorithm.Create("Sha-1"); /*sink*/
                    var algName = "Md5";
                    using var fromLocal = HashAlgorithm.Create(algName); /*sink*/
                    using var safe256 = HashAlgorithm.Create("SHA256");

                    using var incMd5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5); /*sink*/
                    var chosen = HashAlgorithmName.SHA1;
                    using var incLocal = IncrementalHash.CreateHash(chosen); /*sink*/
                    using var incTernary = IncrementalHash.CreateHash(legacy ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA256); /*sink*/

                    // Safe uses of HashAlgorithmName.MD5 / SHA1 must stay quiet.
                    using var inc256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    using var hmacSha1 = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA1, key);
                    using var hmacMd5 = IncrementalHash.CreateHMAC(HashAlgorithmName.MD5, key);
                    var pbkdf2 = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600_000, HashAlgorithmName.SHA1, 32);
                    if (alg == HashAlgorithmName.MD5 || alg == HashAlgorithmName.SHA1)
                        throw new NotSupportedException();
                    _ = (def, mixed, fromLocal, safe256, incMd5, incLocal, incTernary, inc256, hmacSha1, hmacMd5, pbkdf2);
                }
            }
            """;

        var result = AnalyzeWith("hash-check.yml", yaml, code);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.hash-check"));
    }

    [Fact]
    public void Value_returns_only_and_call_without_call_detect_unverified_jwt_delegates_and_reads()
    {
        const string yaml = """
            rule: csharp.jwt-check
            kind: misuse
            misuse:
              test-code: ['tests/']
              calls:
                - method: System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler.ReadJwtToken
                  without-call:
                    - System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler.ValidateToken
                    - Microsoft.IdentityModel.Tokens.TokenHandler.ValidateTokenAsync
                  message: "reads JWT without validating signature"
              values:
                - property-set: Microsoft.IdentityModel.Tokens.TokenValidationParameters.SignatureValidator
                  returns-only:
                    - System.IdentityModel.Tokens.Jwt.JwtSecurityToken..ctor
                    - Microsoft.IdentityModel.JsonWebTokens.JsonWebToken..ctor
                    - System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler.ReadJwtToken
                  message: "replaces signature validation with a parse-only delegate"
                - method: Microsoft.IdentityModel.Tokens.SignatureValidator..ctor
                  args: [0]
                  returns-only:
                    - System.IdentityModel.Tokens.Jwt.JwtSecurityToken..ctor
                    - Microsoft.IdentityModel.JsonWebTokens.JsonWebToken..ctor
                    - System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler.ReadJwtToken
                  message: "creates a parse-only SignatureValidator delegate"
            """;

        const string code = """
            using System.IdentityModel.Tokens.Jwt;
            using Microsoft.IdentityModel.JsonWebTokens;
            using Microsoft.IdentityModel.Tokens;

            public class JwtUsage
            {
                private static SecurityToken ParseGroup(string token, TokenValidationParameters _) => new JwtSecurityToken(token);
                private static SecurityToken ParseViaHandler(string token, TokenValidationParameters _) => new JwtSecurityTokenHandler().ReadJwtToken(token);
                private static SecurityToken VerifyAndRead(string token, TokenValidationParameters p)
                {
                    VerifyOrThrow(token, p);
                    return new JwtSecurityTokenHandler().ReadJwtToken(token);
                }
                private static void VerifyOrThrow(string token, TokenValidationParameters p) { }

                public void BadCases(TokenValidationParameters tvp, JwtSecurityTokenHandler handler, string raw)
                {
                    tvp.SignatureValidator = (t, _) => new JwtSecurityToken(t); /*sink*/
                    tvp.SignatureValidator = (t, _) => new JsonWebToken(t); /*sink*/
                    tvp.SignatureValidator = (t, _) => /*sink*/
                    {
                        return handler.ReadJwtToken(t);
                    };
                    tvp.SignatureValidator = (t, _) => new JwtSecurityTokenHandler().ReadJwtToken(t); /*sink*/
                    tvp.SignatureValidator = delegate (string t, TokenValidationParameters p) { var jwt = new JwtSecurityToken(t); return jwt; }; /*sink*/
                    tvp.SignatureValidator = ParseGroup; /*sink*/
                    tvp.SignatureValidator = ParseViaHandler; /*sink*/
                    SignatureValidator unsafeLocal = (t, _) => handler.ReadJwtToken(t);
                    tvp.SignatureValidator = unsafeLocal; /*sink*/
                    tvp.SignatureValidator = /*sink*/
                        new SignatureValidator((t, _) => new JwtSecurityToken(t));
                    _ = handler.ReadJwtToken(raw); /*sink*/
                }

                public void SafeCases(TokenValidationParameters tvp, JwtSecurityTokenHandler handler, string raw)
                {
                    tvp.SignatureValidator = (t, p) =>
                    {
                        VerifyOrThrow(t, p);
                        return new JwtSecurityToken(t);
                    };
                    tvp.SignatureValidator = (t, p) =>
                    {
                        VerifyOrThrow(t, p);
                        return handler.ReadJwtToken(t);
                    };
                    SignatureValidator safeLocal = (t, p) =>
                    {
                        VerifyOrThrow(t, p);
                        return handler.ReadJwtToken(t);
                    };
                    tvp.SignatureValidator = safeLocal;
                    tvp.SignatureValidator = VerifyAndRead;
                    tvp.SignatureValidator = (t, p) =>
                    {
                        if (string.IsNullOrEmpty(t)) throw new SecurityTokenException();
                        return new JwtSecurityToken(t);
                    };
                    var preview = handler.ReadJwtToken(raw);
                    handler.ValidateToken(raw, tvp, out _);
                    _ = preview;
                }
            }
            """;

        var result = AnalyzeWith("jwt-check.yml", yaml, code);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.jwt-check"));
    }

    [Fact]
    public void Missing_properties_unless_deleted_cookie_and_unless_passed_to_check_cookie_options()
    {
        const string yaml = """
            rule: csharp.cookie-check
            kind: misuse
            misuse:
              test-code: ['tests/']
              calls:
                - method: Microsoft.AspNetCore.Http.CookieOptions..ctor
                  param-count: 0
                  missing-properties: [Secure, HttpOnly]
                  unless-deleted-cookie: true
                  unless-passed-to:
                    - Microsoft.AspNetCore.Http.IResponseCookies.Delete
                  message: "creates CookieOptions without Secure and HttpOnly"
              values:
                - property-set: Microsoft.AspNetCore.Http.CookieOptions.Secure
                  constant: false
                  at: object
                  unless-deleted-cookie: true
                  unless-passed-to:
                    - Microsoft.AspNetCore.Http.IResponseCookies.Delete
            """;

        const string code = """
            using System;
            using Microsoft.AspNetCore.Http;

            public class CookieUsage
            {
                public void Cases(IResponseCookies cookies, CookieOptions existing, bool isHttps)
                {
                    var bare = new CookieOptions(); /*sink*/
                    var onlySecure = new CookieOptions { Secure = true }; /*sink*/
                    var explicitFalse = new CookieOptions /*sink*/
                    {
                        Secure = false,
                        HttpOnly = true,
                    };

                    var assignedLater = new CookieOptions();
                    assignedLater.Secure = true;
                    assignedLater.HttpOnly = true;

                    var dynamicFlag = new CookieOptions { Secure = isHttps, HttpOnly = true };
                    var copied = new CookieOptions(existing);
                    var epochDelete = new CookieOptions { Expires = DateTimeOffset.UnixEpoch };
                    var pastDelete = new CookieOptions { Expires = DateTimeOffset.UtcNow.AddDays(-1) };
                    var zeroMaxAge = new CookieOptions { MaxAge = TimeSpan.Zero };

                    var deleteOpts = new CookieOptions { Path = "/" };
                    cookies.Delete("sid", deleteOpts);
                    cookies.Delete("sid", new CookieOptions { Path = "/", Secure = false });

                    _ = (bare, onlySecure, explicitFalse, assignedLater, dynamicFlag, copied, epochDelete, pastDelete, zeroMaxAge);
                }
            }
            """;

        var result = AnalyzeWith("cookie-check.yml", yaml, code);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.cookie-check"));
    }

    [Fact]
    public void Cookie_deletion_distinguishes_DateTime_MinValue_and_handles_DateTimeOffset_and_mixed_TimeSpan()
    {
        const string yaml = """
            rule: csharp.cookie-deletion-check
            kind: misuse
            misuse:
              test-code: ['tests/']
              calls:
                - method: Microsoft.AspNetCore.Http.CookieOptions..ctor
                  param-count: 0
                  missing-properties: [Secure, HttpOnly]
                  unless-deleted-cookie: true
                - method: System.Web.HttpCookie..ctor
                  missing-properties: [Secure, HttpOnly]
                  unless-deleted-cookie: true
            """;

        const string code = """
            using System;
            using System.Web;
            using Microsoft.AspNetCore.Http;

            namespace System.Web
            {
                public sealed class HttpCookie
                {
                    public HttpCookie(string name) { }
                    public DateTime Expires { get; set; }
                    public bool Secure { get; set; }
                    public bool HttpOnly { get; set; }
                }
            }

            public class CookieDeletionCases
            {
                public void Cases()
                {
                    // CookieOptions (Nullable<DateTimeOffset>): MinValue, UnixEpoch, DateTimeOffset(DateTime), negative TimeSpan delete.
                    var optMin = new CookieOptions { Expires = DateTimeOffset.MinValue };
                    var optDtoEpoch = new CookieOptions { Expires = new DateTimeOffset(DateTime.UnixEpoch) };
                    var optDtoPast = new CookieOptions { Expires = new DateTimeOffset(DateTime.UtcNow.AddDays(-1)) };
                    var optMixedNeg = new CookieOptions { MaxAge = new TimeSpan(0, 1, -120) };
                    var optMixedPos = new CookieOptions { MaxAge = new TimeSpan(1, -30, 0) }; /*sink*/

                    // HttpCookie (System.DateTime): DateTime.MinValue and new DateTime() create a session cookie, NOT deletion.
                    var httpMin = new HttpCookie("sid") { Expires = DateTime.MinValue }; /*sink*/
                    var httpDefaultCtor = new HttpCookie("sid") { Expires = new DateTime() }; /*sink*/
                    var httpEpoch = new HttpCookie("sid") { Expires = DateTime.UnixEpoch };
                    var httpPast = new HttpCookie("sid") { Expires = DateTime.UtcNow.AddDays(-1) };

                    _ = (optMin, optDtoEpoch, optDtoPast, optMixedNeg, optMixedPos, httpMin, httpDefaultCtor, httpEpoch, httpPast);
                }
            }
            """;

        var result = AnalyzeWith("cookie-deletion-check.yml", yaml, code);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.cookie-deletion-check"));
    }

    [Fact]
    public void Type_args_typeof_with_matches_accepts_all_method_group_and_opposite_if_branch_work()
    {
        const string yaml = """
            rule: csharp.extended-check
            kind: misuse
            misuse:
              test-code: ['tests/']
              calls:
                - method: Microsoft.AspNetCore.Mvc.Filters.FilterCollection.Add
                  type-args:
                    - { arg: 0, type: Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute }
                - method: Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowAnyOrigin
                  with-call:
                    - Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials
              values:
                - method: Microsoft.AspNetCore.Mvc.Filters.FilterCollection.Add
                  args: [0]
                  typeof: [Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryTokenAttribute]
                - method: Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.SetIsOriginAllowed
                  args: [0]
                  accepts-all: true
                  with-call:
                    - Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder.AllowCredentials
                - property-set: FakeCors.EnableCorsObj.SupportsCredentials
                  constant: true
                  with: { property: Origins, matches: '(^|,)\s*\*\s*(,|$)' }
                  at: object
            """;

        const string code = """
            using System;
            using Microsoft.AspNetCore.Cors.Infrastructure;
            using Microsoft.AspNetCore.Mvc;
            using Microsoft.AspNetCore.Mvc.Filters;

            namespace FakeCors
            {
                public sealed class EnableCorsObj
                {
                    public EnableCorsObj(string origins) { Origins = origins; }
                    public string Origins { get; }
                    public bool SupportsCredentials { get; set; }
                }
            }

            public class DerivedIgnoreAttribute : IgnoreAntiforgeryTokenAttribute { }

            public class ExtendedCases
            {
                private static bool AlwaysAllow(string origin) => true;
                private static bool CheckOrigin(string origin) => origin == "https://app.example";

                public void Cases(FilterCollection filters, CorsPolicyBuilder policy, bool allowCreds)
                {
                    filters.Add<IgnoreAntiforgeryTokenAttribute>(); /*sink*/
                    filters.Add<DerivedIgnoreAttribute>(); /*sink*/
                    filters.Add<ValidateAntiForgeryTokenAttribute>();

                    filters.Add(typeof(IgnoreAntiforgeryTokenAttribute)); /*sink*/
                    var t = typeof(DerivedIgnoreAttribute);
                    filters.Add(t); /*sink*/
                    filters.Add(typeof(ValidateAntiForgeryTokenAttribute));

                    policy.SetIsOriginAllowed(AlwaysAllow).AllowCredentials(); /*sink*/
                    policy.SetIsOriginAllowed(CheckOrigin).AllowCredentials();

                    var badCors = new FakeCors.EnableCorsObj("*") { SupportsCredentials = true }; /*sink*/
                    var badCorsSep = new FakeCors.EnableCorsObj("https://a.example, *");
                    badCorsSep.SupportsCredentials = true; /*sink*/
                    var safeCors = new FakeCors.EnableCorsObj("https://app.example") { SupportsCredentials = true };
                    _ = (badCors, badCorsSep, safeCors);
                }

                public void OppositeBranchSafe(CorsPolicyBuilder policy, bool allowCreds)
                {
                    if (allowCreds)
                        policy.WithOrigins("https://app.example").AllowCredentials();
                    else
                        policy.AllowAnyOrigin();
                }
            }
            """;

        var result = AnalyzeWith("extended-check.yml", yaml, code);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.extended-check"));
    }

    [Fact]
    public void Safe_arg_calls_skips_encoded_values_string_empty_combinators_and_razor_tag_helper_buffer()
    {
        const string yaml = """
            rule: csharp.raw-html-check
            kind: misuse
            misuse:
              test-code: ['tests/']
              calls:
                - method: Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper.Raw
                  non-constant-args: [0]
                  safe-arg-calls:
                    - System.Text.Encodings.Web.TextEncoder.Encode
                    - System.Net.WebUtility.HtmlEncode
                    - System.Web.HttpUtility.HtmlEncode
                    - Microsoft.AspNetCore.Mvc.Rendering.IHtmlHelper.Encode
                    - Microsoft.AspNetCore.Mvc.Razor.RazorPageBase.EndWriteTagHelperAttribute
                  message: "renders unencoded HTML"
                - method: Microsoft.AspNetCore.Html.HtmlString..ctor
                  non-constant-args: [0]
                  safe-arg-calls:
                    - System.Text.Encodings.Web.TextEncoder.Encode
                    - System.Net.WebUtility.HtmlEncode
                    - System.Web.HttpUtility.HtmlEncode
                  message: "constructs raw HtmlString"
            """;

        const string code = """
            using System.Globalization;
            using System.Net;
            using System.Text.Encodings.Web;
            using System.Web;
            using Microsoft.AspNetCore.Html;
            using Microsoft.AspNetCore.Mvc.Rendering;

            public class SafeRawCases
            {
                private string _field = "";

                public void Cases(IHtmlHelper html, string bio, bool cond, dynamic bag)
                {
                    html.Raw(string.Empty);
                    html.Raw(HtmlEncoder.Default.Encode(bio));
                    html.Raw(WebUtility.HtmlEncode(bio));
                    html.Raw(HttpUtility.HtmlEncode(bio));
                    html.Raw(html.Encode(bio));
                    var encoded = HtmlEncoder.Default.Encode(bio);
                    html.Raw(encoded);
                    html.Raw("<b>" + WebUtility.HtmlEncode(bio) + "</b>");
                    html.Raw($"<b>{HtmlEncoder.Default.Encode(bio)}</b>");
                    html.Raw(string.Format(CultureInfo.InvariantCulture, "<b>{0}</b>", HttpUtility.HtmlEncode(bio)));
                    html.Raw(string.Concat("<i>", WebUtility.HtmlEncode(bio), "</i>"));
                    html.Raw(string.Join(", ", new[] { WebUtility.HtmlEncode(bio), "ok" }));
                    html.Raw(cond ? "<b>ok</b>" : WebUtility.HtmlEncode(bio));
                    var prefix = "<b>";
                    html.Raw(prefix + "ok</b>");
                    _ = new HtmlString(string.Empty);
                    _ = new HtmlString(HtmlEncoder.Default.Encode(bio));

                    // Dynamic arguments to constructors (IDynamicObjectCreationOperation) and mutated local arrays still report.
                    _ = new HtmlString(bag.Bio); /*sink*/
                    HtmlString dynTarget = new(bag.Bio); /*sink*/
                    _ = dynTarget;
                    var arr = new[] { WebUtility.HtmlEncode(bio) };
                    arr[0] = bio;
                    html.Raw(string.Concat(arr)); /*sink*/

                    // Reassigned local or mixed raw value still reports.
                    var mixed = HtmlEncoder.Default.Encode(bio);
                    if (cond) mixed = bio;
                    html.Raw(mixed); /*sink*/
                    html.Raw("<b>" + bio + "</b>"); /*sink*/
                    html.Raw(string.Format("<b>{0}</b>", bio)); /*sink*/
                    html.Raw(cond ? WebUtility.HtmlEncode(bio) : bio); /*sink*/
                    if (cond) _field = WebUtility.HtmlEncode(bio);
                    html.Raw(_field); /*sink*/
                }
            }
            """;

        var result = AnalyzeWith("raw-html-check.yml", yaml, code);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.raw-html-check"));

        // Razor-generated tag helper attribute buffer must stay quiet while real @Html.Raw(Model.Bio) reports at .cshtml.
        const string razorGenerated = """
            using Microsoft.AspNetCore.Mvc.Rendering;

            public class ItemVm { public string Bio { get; set; } = ""; }

            internal sealed class Views_Item_Show : global::Microsoft.AspNetCore.Mvc.Razor.RazorPage<ItemVm>
            {
                private string __tagHelperStringValueBuffer = "";
                private string __unboundValue = "";
                public override global::System.Threading.Tasks.Task ExecuteAsync()
                {
                    BeginWriteTagHelperAttribute();
            #line (2,20)-(2,29) 6 "/src/App/Views/Item/Show.cshtml"
            Write(Model.Bio
            #line default
            #line hidden
                    );
                    __tagHelperStringValueBuffer = EndWriteTagHelperAttribute();
                    __unboundValue = Html.Raw(__tagHelperStringValueBuffer).ToString()!;
            #line (5,2)-(5,21) 6 "/src/App/Views/Item/Show.cshtml"
            Write(Html.Raw(Model.Bio)
            #line default
            #line hidden
                    );
                    return global::System.Threading.Tasks.Task.CompletedTask;
                }
                public IHtmlHelper<ItemVm> Html { get; set; } = default!;
            }
            """;

        var razorResult = AnalyzeWith("raw-html-check.yml", yaml, razorGenerated, "/src/App/obj/Views_Item_Show_cshtml.g.cs");
        var finding = Assert.Single(razorResult.Findings, f => f.RuleId == "csharp.raw-html-check");
        Assert.Equal("/src/App/Views/Item/Show.cshtml", finding.SinkSpan.Path);
        Assert.Equal(5, finding.SinkSpan.StartLinePosition.Line + 1);
    }

    [Fact]
    public void Outside_if_supports_method_args_property_checks_and_preprocessor_debug_guards()
    {
        const string yaml = """
            rule: csharp.debug-check
            kind: misuse
            misuse:
              test-code: ['tests/']
              calls:
                - method: Microsoft.AspNetCore.Builder.DeveloperExceptionPageExtensions.UseDeveloperExceptionPage
                  outside-if:
                    - Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsDevelopment
                    - { method: Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsEnvironment, arg: 1, matches: '(?i)^(dev(elopment)?|local)$' }
                    - { method: Microsoft.Extensions.Hosting.HostEnvironmentEnvExtensions.IsEnvironment, arg: 1, is: Microsoft.Extensions.Hosting.Environments.Development }
                    - { property: Microsoft.Extensions.Hosting.IHostEnvironment.EnvironmentName, matches: '(?i)^(dev(elopment)?|local)$' }
                    - { property: Microsoft.Extensions.Hosting.IHostEnvironment.EnvironmentName, is: Microsoft.Extensions.Hosting.Environments.Development }
                    - { preprocessor: DEBUG }
                  message: "developer exception page enabled outside Development"
            """;

        const string code = """
            using System;
            using Microsoft.AspNetCore.Builder;
            using Microsoft.Extensions.Hosting;

            public class DebugGuards
            {
                public void Cases(IApplicationBuilder app, IHostEnvironment env, bool flag)
                {
                    if (env.IsEnvironment("Development")) app.UseDeveloperExceptionPage();
                    if (env.IsEnvironment("Local")) app.UseDeveloperExceptionPage();
                    if (env.IsEnvironment(Environments.Development)) app.UseDeveloperExceptionPage();
                    if (env.IsDevelopment() || env.IsEnvironment("Local")) app.UseDeveloperExceptionPage();
                    if (env.EnvironmentName == "Development") app.UseDeveloperExceptionPage();
                    if (env.EnvironmentName == Environments.Development) app.UseDeveloperExceptionPage();
                    if (string.Equals(env.EnvironmentName, Environments.Development, StringComparison.OrdinalIgnoreCase))
                        app.UseDeveloperExceptionPage();
                    if (env.EnvironmentName is "Development" or "Local") app.UseDeveloperExceptionPage();

                    if (env.IsEnvironment("Staging")) app.UseDeveloperExceptionPage(); /*sink*/
                    if (env.IsEnvironment(flag ? "Development" : "Production")) app.UseDeveloperExceptionPage(); /*sink*/
                    if (env.EnvironmentName == "Production") app.UseDeveloperExceptionPage(); /*sink*/
                    if (env.EnvironmentName != "Development") app.UseDeveloperExceptionPage(); /*sink*/
                    if (env.EnvironmentName is "Development" or "Staging") app.UseDeveloperExceptionPage(); /*sink*/

            #if DEBUG
                    app.UseDeveloperExceptionPage();
            #endif

            #if DEBUG && TRACE
                    app.UseDeveloperExceptionPage();
            #endif

            #if DEBUG || OTHER
                    app.UseDeveloperExceptionPage(); /*sink*/
            #endif

            #if !DEBUG
                    app.UseHsts();
            #else
                    app.UseDeveloperExceptionPage();
            #endif

                    app.UseDeveloperExceptionPage(); /*sink*/
                }

                public void EarlyReturnProp(IApplicationBuilder app, IHostEnvironment env)
                {
                    if (env.EnvironmentName != Environments.Development) return;
                    app.UseDeveloperExceptionPage();
                }

                public void EarlyReturnIsNot(IApplicationBuilder app, IHostEnvironment env)
                {
                    if (env.EnvironmentName is not "Development") return;
                    app.UseDeveloperExceptionPage();
                }
            }
            """;

        // Compile WITH DEBUG and TRACE defined to verify active #if DEBUG branches are recognised as guarded.
        var dir = TempDir();
        foreach (var f in Directory.GetFiles(ModelLoaderTests.ShippedModels(), "*.yml"))
            File.Copy(f, Path.Combine(dir, Path.GetFileName(f)));
        File.WriteAllText(Path.Combine(dir, "debug-check.yml"), yaml, new UTF8Encoding(false));
        var models = ModelLoader.Load(dir);

        var parse = new Microsoft.CodeAnalysis.CSharp.CSharpParseOptions(
            Microsoft.CodeAnalysis.CSharp.LanguageVersion.CSharp12,
            preprocessorSymbols: new[] { "DEBUG", "TRACE" });
        var trees = new[]
        {
            Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree.ParseText(code, parse, "Snippet.cs"),
            Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree.ParseText(Qualor.Taint.Tests.Fixtures.FixtureRunner.ImplicitUsings, parse, "GlobalUsings.g.cs"),
        };
        var compilation = Microsoft.CodeAnalysis.CSharp.CSharpCompilation.Create(
            "DebugCheck", trees, Qualor.Taint.Tests.Fixtures.FixtureReferences.All,
            new Microsoft.CodeAnalysis.CSharp.CSharpCompilationOptions(Microsoft.CodeAnalysis.OutputKind.DynamicallyLinkedLibrary));
        var errors = compilation.GetDiagnostics().Where(d => d.Severity == Microsoft.CodeAnalysis.DiagnosticSeverity.Error).ToList();
        Assert.Empty(errors);
        var input = new CompilationInput(
            "DebugCheck.csproj", "net8.0", "DebugCheck", Microsoft.CodeAnalysis.OutputKind.DynamicallyLinkedLibrary,
            Microsoft.CodeAnalysis.CSharp.LanguageVersion.CSharp12, Microsoft.CodeAnalysis.NullableContextOptions.Disable,
            new[] { "DEBUG", "TRACE" }, true, null, new[] { "Snippet.cs" }, Array.Empty<string>(), Array.Empty<string>(), "DebugCheck.csproj");
        var solution = new LoadedSolution(new[] { new ProjectCompilation(input, compilation, errors) });
        var result = new TaintEngine(models, Snippet.Options).Analyze(solution, CancellationToken.None);
        Assert.Equal(Snippet.Marked(code), LinesFor(result, "csharp.debug-check"));
    }
}

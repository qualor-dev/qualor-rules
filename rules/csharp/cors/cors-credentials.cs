using System;
using System.Collections.Generic;
using System.Web.Http.Cors;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

public class UnsafeCorsConfigurations
{
    public void ConfigureChains(IServiceCollection services)
    {
        services.AddCors(options =>
        {
            options.AddPolicy("any-then-cred", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.AllowAnyOrigin().AllowCredentials();
            });

            options.AddPolicy("cred-then-any", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.AllowCredentials().AllowAnyOrigin();
            });

            options.AddPolicy("any-middle-cred", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod().AllowCredentials();
            });

            options.AddPolicy("set-origin-discard-true", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.SetIsOriginAllowed(_ => true).AllowCredentials();
            });

            options.AddPolicy("set-origin-named-true", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.SetIsOriginAllowed(origin => true).AllowAnyHeader().AllowCredentials();
            });

            options.AddPolicy("set-origin-cred-first", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.AllowCredentials().SetIsOriginAllowed(_ => true);
            });

            options.AddPolicy("set-origin-block-true", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.SetIsOriginAllowed(origin => { return true; }).AllowCredentials();
            });

            options.AddPolicy("set-origin-delegate-true", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.SetIsOriginAllowed(delegate { return true; }).AllowCredentials();
            });

            options.AddPolicy("with-origins-star", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.WithOrigins("*").AllowCredentials();
            });

            options.AddPolicy("with-origins-list-star", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.WithOrigins("https://app.example.com", "*").AllowAnyHeader().AllowCredentials();
            });

            options.AddPolicy("with-origins-cred-first", policy =>
            {
                // ruleid: csharp.cors-credentials
                policy.AllowCredentials().WithOrigins("*");
            });
        });
    }

    public void SeparateStatementsAnyThenCred(CorsPolicyBuilder policy)
    {
        // ruleid: csharp.cors-credentials
        policy.AllowAnyOrigin();
        policy.AllowAnyHeader();
        policy.AllowCredentials();
    }

    public void SeparateStatementsCredThenAny(CorsPolicyBuilder policy)
    {
        policy.AllowCredentials();
        // ruleid: csharp.cors-credentials
        policy.AllowAnyOrigin();
    }

    public void SeparateStatementsSetOrigin(CorsPolicyBuilder policy)
    {
        // ruleid: csharp.cors-credentials
        policy.SetIsOriginAllowed(_ => true);
        policy.AllowCredentials();
    }

    public void SeparateStatementsCredThenSetOrigin(CorsPolicyBuilder policy)
    {
        policy.AllowCredentials();
        // ruleid: csharp.cors-credentials
        policy.SetIsOriginAllowed(_ => true);
    }

    public void SeparateStatementsWithOrigins(CorsPolicyBuilder policy)
    {
        policy.AllowCredentials();
        // ruleid: csharp.cors-credentials
        policy.WithOrigins("*");

        var wildcard = "*";
        // ruleid: csharp.cors-credentials
        policy.WithOrigins(wildcard).AllowCredentials();
    }

    public void SeparateStatementsWithOriginsThenCred(CorsPolicyBuilder policy)
    {
        // ruleid: csharp.cors-credentials
        policy.WithOrigins("*");
        policy.AllowCredentials();
    }

    public void WithOriginsArrayAndCollectionExpr(CorsPolicyBuilder policy)
    {
        // ruleid: csharp.cors-credentials
        policy.WithOrigins(new[] { "*" }).AllowCredentials();
        // ruleid: csharp.cors-credentials
        policy.WithOrigins(new string[] { "https://app.example.com", "*" }).AllowCredentials();
        // ruleid: csharp.cors-credentials
        policy.WithOrigins(["*"]).AllowCredentials();
    }

    public void ChainedThenSeparateStatements(
        CorsPolicyBuilder p1,
        CorsPolicyBuilder p2,
        CorsPolicyBuilder p3,
        CorsPolicyBuilder p4,
        CorsPolicyBuilder p5,
        CorsPolicyBuilder p6,
        CorsPolicyBuilder p7,
        CorsPolicyBuilder p8,
        CorsPolicyBuilder p9,
        CorsPolicyBuilder p10)
    {
        // ruleid: csharp.cors-credentials
        p1.AllowAnyHeader().AllowAnyOrigin();
        p1.AllowCredentials();

        p2.AllowCredentials();
        // ruleid: csharp.cors-credentials
        p2.AllowAnyHeader().AllowAnyOrigin();

        // ruleid: csharp.cors-credentials
        p3.AllowAnyOrigin();
        p3.AllowAnyHeader().AllowCredentials();

        p4.AllowAnyHeader().AllowCredentials();
        // ruleid: csharp.cors-credentials
        p4.AllowAnyOrigin();

        // ruleid: csharp.cors-credentials
        p5.AllowAnyHeader().AllowAnyOrigin();
        p5.AllowAnyMethod().AllowCredentials();

        p6.AllowAnyHeader().AllowCredentials();
        // ruleid: csharp.cors-credentials
        p6.AllowAnyMethod().AllowAnyOrigin();

        // ruleid: csharp.cors-credentials
        p7.AllowAnyOrigin().AllowAnyHeader();
        p7.AllowCredentials();

        p8.AllowCredentials();
        // ruleid: csharp.cors-credentials
        p8.AllowAnyOrigin().AllowAnyHeader();

        // ruleid: csharp.cors-credentials
        p9.AllowAnyOrigin();
        p9.AllowCredentials().AllowAnyHeader();

        p10.AllowCredentials().AllowAnyHeader();
        // ruleid: csharp.cors-credentials
        p10.AllowAnyOrigin();
    }

    public void WebApiGlobalEnableCorsCtor()
    {
        // ruleid: csharp.cors-credentials
        var inlinePos = new EnableCorsAttribute("*", "*", "*") { SupportsCredentials = true };
        // ruleid: csharp.cors-credentials
        var inlineNamed = new EnableCorsAttribute(origins: "https://app.example.com, *", headers: "*", methods: "*") { SupportsCredentials = true };

        var sepPos = new EnableCorsAttribute("*", "*", "*");
        // ruleid: csharp.cors-credentials
        sepPos.SupportsCredentials = true;

        var sepNamed = new EnableCorsAttribute(origins: "*", headers: "*", methods: "*");
        // ruleid: csharp.cors-credentials
        sepNamed.SupportsCredentials = true;

        _ = (inlinePos, inlineNamed, sepPos, sepNamed);
    }

    public CorsPolicy NewBuilderChain()
    {
        // ruleid: csharp.cors-credentials
        return new CorsPolicyBuilder().AllowAnyOrigin().AllowCredentials().Build();
    }
}

// ruleid: csharp.cors-credentials
[EnableCors("*", "*", "*", SupportsCredentials = true)]
public class UnsafeWebApiPositionalController
{
}

// ruleid: csharp.cors-credentials
[EnableCors(origins: "*", headers: "*", methods: "*", SupportsCredentials = true)]
public class UnsafeWebApiNamedController
{
    // ruleid: csharp.cors-credentials
    [EnableCors("*", "*", "*", SupportsCredentials = true)]
    public string GetPositional() => "ok";

    // ruleid: csharp.cors-credentials
    [EnableCors("https://app.example.com, *", "*", "*", SupportsCredentials = true)]
    public string GetWildcardList() => "ok";

    [Obsolete]
    // ruleid: csharp.cors-credentials
    [EnableCorsAttribute("*", "*", "*", SupportsCredentials = true)]
    public string GetExplicitAttributeSuffix() => "ok";

    // ruleid: csharp.cors-credentials
    [EnableCors(origins: "*", headers: "*", methods: "*", SupportsCredentials = true)]
    public string GetNamedOnMethod()
    {
        return "ok";
    }
}

public class SafeCorsConfigurations
{
    private static readonly HashSet<string> AllowedHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "app.example.com",
    };

    public void ConfigureSafePolicies(IServiceCollection services)
    {
        services.AddCors(options =>
        {
            options.AddPolicy("explicit-origin-with-creds", policy =>
            {
                // ok: csharp.cors-credentials
                policy.WithOrigins("https://app.example.com").AllowCredentials();
            });

            options.AddPolicy("any-origin-no-creds", policy =>
            {
                // ok: csharp.cors-credentials
                policy.AllowAnyOrigin().AllowAnyHeader().AllowAnyMethod();
            });

            options.AddPolicy("wildcard-no-creds", policy =>
            {
                // ok: csharp.cors-credentials
                policy.WithOrigins("*").AllowAnyMethod();
                // ok: csharp.cors-credentials
                policy.WithOrigins(new[] { "*" }).AllowAnyHeader();
                // ok: csharp.cors-credentials
                policy.WithOrigins(new string[] { "*" }).AllowAnyHeader();
                // ok: csharp.cors-credentials
                policy.WithOrigins(["*"]).AllowAnyHeader();
            });

            options.AddPolicy("set-origin-true-no-creds", policy =>
            {
                // ok: csharp.cors-credentials
                policy.SetIsOriginAllowed(_ => true).AllowAnyHeader();
            });

            options.AddPolicy("set-origin-checked-with-creds", policy =>
            {
                // ok: csharp.cors-credentials
                policy.SetIsOriginAllowed(origin => AllowedHosts.Contains(new Uri(origin).Host)).AllowCredentials();
            });

            options.AddPolicy("set-origin-equals-with-creds", policy =>
            {
                // ok: csharp.cors-credentials
                policy.SetIsOriginAllowed(origin => origin == "https://app.example.com").AllowCredentials();
            });
        });
    }

    public void SeparateBuildersSafe(string method)
    {
        var publicPolicy = new CorsPolicyBuilder();
        // ok: csharp.cors-credentials
        publicPolicy.WithMethods(method).AllowAnyOrigin();

        var authPolicy = new CorsPolicyBuilder();
        // ok: csharp.cors-credentials
        authPolicy.WithOrigins("https://app.example.com");
        authPolicy.WithMethods(method).AllowCredentials();
    }

    public void SafeWebApiGlobalEnableCorsCtor()
    {
        // ok: csharp.cors-credentials
        var explicitOrigin = new EnableCorsAttribute("https://app.example.com", "*", "*") { SupportsCredentials = true };
        var explicitSep = new EnableCorsAttribute("https://app.example.com", "*", "*");
        // ok: csharp.cors-credentials
        explicitSep.SupportsCredentials = true;
        // ok: csharp.cors-credentials
        var credsFalse = new EnableCorsAttribute("*", "*", "*") { SupportsCredentials = false };
        // ok: csharp.cors-credentials
        var noCreds = new EnableCorsAttribute("*", "*", "*");
        _ = (explicitOrigin, explicitSep, credsFalse, noCreds);
    }

    private static bool AlwaysAllow(string origin) => true;

    // Known limits.
    public void Limits(CorsPolicyBuilder policy, bool isDev)
    {
        // A predicate stored in a local variable or method group before SetIsOriginAllowed is
        // missed by OpenGrep (the Roslyn engine follows both).
        Func<string, bool> allowAll = _ => true;
        // todoruleid: csharp.cors-credentials
        policy.SetIsOriginAllowed(allowAll).AllowCredentials();

        // todoruleid: csharp.cors-credentials
        policy.SetIsOriginAllowed(AlwaysAllow).AllowCredentials();

        // A conditional expression yielding "*" passed to WithOrigins is missed by OpenGrep
        // (the Roslyn engine inspects conditional branches).
        // todoruleid: csharp.cors-credentials
        policy.WithOrigins(isDev ? "*" : "https://app.example.com").AllowCredentials();
    }

    private const string AnyOrigin = "*";

    // Web API 2 [EnableCors] using a const wildcard is missed by OpenGrep (the Roslyn engine resolves consts).
    // todoruleid: csharp.cors-credentials
    [EnableCors(AnyOrigin, "*", "*", SupportsCredentials = true)]
    public string ConstOriginAttribute() => "ok";

    // Unrelated builder with AllowAnyOrigin/AllowCredentials is reported by OpenGrep
    // (the Roslyn engine binds to CorsPolicyBuilder by type).
    public void LookAlike(AcmeCorsBuilder custom)
    {
        // todook: csharp.cors-credentials
        custom.AllowAnyOrigin().AllowCredentials();
    }
}

// ok: csharp.cors-credentials
[EnableCors(origins: "https://app.example.com", headers: "*", methods: "*", SupportsCredentials = true)]
public class SafeWebApiExplicitOriginController
{
    // ok: csharp.cors-credentials
    [EnableCors(origins: "*", headers: "*", methods: "*")]
    public string PublicWildcardNoCredentials() => "ok";

    // ok: csharp.cors-credentials
    [EnableCors("*", "*", "*", SupportsCredentials = false)]
    public string WildcardCredentialsFalse() => "ok";
}

// ok: csharp.cors-credentials
[AcmeCors("*", SupportsCredentials = true)]
public class SafeLookAlikeAttributeController
{
}

public class AcmeCorsBuilder
{
    public AcmeCorsBuilder AllowAnyOrigin() => this;
    public AcmeCorsBuilder AllowCredentials() => this;
}

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public class AcmeCorsAttribute : Attribute
{
    public AcmeCorsAttribute(string origins) { }
    public bool SupportsCredentials { get; set; }
}

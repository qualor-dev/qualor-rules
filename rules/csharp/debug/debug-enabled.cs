using System;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Hosting;

#pragma warning disable CS0618 // Legacy ASP.NET Core 2.x IHostingEnvironment and UseDatabaseErrorPage

public class UnsafeDebugStartup
{
    public void UnconditionalDevPage(IApplicationBuilder app)
    {
        // ruleid: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
    }

    public void UnconditionalDevPageWithOptions(IApplicationBuilder app)
    {
        // ruleid: csharp.debug-enabled
        app.UseDeveloperExceptionPage(new DeveloperExceptionPageOptions { SourceCodeLineCount = 10 });
    }

    public void UnconditionalStaticDevPage(IApplicationBuilder app)
    {
        // ruleid: csharp.debug-enabled
        DeveloperExceptionPageExtensions.UseDeveloperExceptionPage(app);
    }

    public void UnconditionalMiddlewareGeneric(IApplicationBuilder app)
    {
        // ruleid: csharp.debug-enabled
        app.UseMiddleware<DeveloperExceptionPageMiddleware>();
    }

    public void UnconditionalMiddlewareTypeOf(IApplicationBuilder app)
    {
        // ruleid: csharp.debug-enabled
        app.UseMiddleware(typeof(DeveloperExceptionPageMiddleware));
        // ruleid: csharp.debug-enabled
        UseMiddlewareExtensions.UseMiddleware(app, typeof(DeveloperExceptionPageMiddleware));
    }

    public void UnconditionalMigrationsEndPoint(IApplicationBuilder app)
    {
        // ruleid: csharp.debug-enabled
        app.UseMigrationsEndPoint();
        // ruleid: csharp.debug-enabled
        app.UseMigrationsEndPoint(new MigrationsEndPointOptions { Path = "/ApplyDatabaseMigrations" });
        // ruleid: csharp.debug-enabled
        MigrationsEndPointExtensions.UseMigrationsEndPoint(app);
    }

    public void UnconditionalDatabaseErrorPage(IApplicationBuilder app)
    {
        // ruleid: csharp.debug-enabled
        app.UseDatabaseErrorPage();
        // ruleid: csharp.debug-enabled
        DatabaseErrorPageExtensions.UseDatabaseErrorPage(app);
    }

    public void UnconditionalMinimalApp(WebApplication app)
    {
        // ruleid: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
    }

    public void InvertedGuard(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }

    public void WrongElseBranch(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (env.IsDevelopment())
        {
            app.UseHsts();
        }
        else
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }

    public void NonExitingIf(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            app.UseExceptionHandler("/Error");
        }
        // ruleid: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
    }

    public void DisjunctionWithStaging(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (env.IsDevelopment() || env.IsStaging())
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }

    public void NonDevIsEnvironment(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (env.IsEnvironment("Staging"))
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (env.IsEnvironment("Production"))
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }

    public void NonDevEnvironmentName(IApplicationBuilder app, IHostEnvironment env)
    {
        if (env.EnvironmentName == "Production")
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (env.EnvironmentName != "Development")
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }

    public void UnsafeInsideEarlyReturnBlock(IApplicationBuilder app, IHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
            return;
        }
        // ok: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
    }

    public IApplicationBuilder UnsafeInsideEarlyReturnExpr(IApplicationBuilder app, IHostEnvironment env)
    {
        if (!env.IsDevelopment())
            // ruleid: csharp.debug-enabled
            return app.UseDeveloperExceptionPage();
        return app;
    }

    public void ConditionalEarlyReturnDoesNotGuard(IApplicationBuilder app, IHostEnvironment env, bool flag)
    {
        if (!env.IsDevelopment())
        {
            if (flag) return;
        }
        // ruleid: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
    }

    public void ReassignedBoolLocal(IApplicationBuilder app, IHostEnvironment env, bool flag)
    {
        var isDev1 = env.IsDevelopment();
        isDev1 = true;
        if (isDev1)
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        var isDev2 = env.IsDevelopment();
        isDev2 |= flag;
        if (isDev2)
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        var isDev3 = env.IsDevelopment();
        if (flag) isDev3 = true;
        if (isDev3)
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        var isDev4 = env.IsDevelopment();
        if (flag)
        {
            app.UseHsts();
            isDev4 = true;
        }
        if (isDev4)
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        var isDev5 = env.IsDevelopment();
        if (flag) isDev5 |= true;
        if (isDev5)
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        var isDev6 = env.IsDevelopment();
        if (flag)
        {
            app.UseHsts();
            isDev6 |= true;
        }
        if (isDev6)
        {
            // ruleid: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }
}

public class SafeDebugStartup
{
    public void GuardedMinimalApp(WebApplication app)
    {
        if (app.Environment.IsDevelopment())
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
        else
        {
            // ok: csharp.debug-enabled
            app.UseExceptionHandler("/Error");
            // ok: csharp.debug-enabled
            app.UseHsts();
        }
    }

    public void GuardedWebHostEnv(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (env.IsDevelopment())
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage(new DeveloperExceptionPageOptions());
            // ok: csharp.debug-enabled
            app.UseMigrationsEndPoint();
            // ok: csharp.debug-enabled
            app.UseDatabaseErrorPage();
            // ok: csharp.debug-enabled
            app.UseMiddleware<DeveloperExceptionPageMiddleware>();
            // ok: csharp.debug-enabled
            app.UseMiddleware(typeof(DeveloperExceptionPageMiddleware));
        }
    }

    public void GuardedSingleStatement(IApplicationBuilder app, IHostEnvironment env)
    {
        if (env.IsDevelopment())
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
    }

    public void GuardedConjunction(IApplicationBuilder app, IHostEnvironment env, bool showDetails)
    {
        if (env.IsDevelopment() && showDetails)
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (showDetails && env.IsDevelopment())
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }

    public void GuardedStaticIsDevelopment(IApplicationBuilder app, IHostEnvironment env, Microsoft.AspNetCore.Hosting.IHostingEnvironment legacyEnv)
    {
        if (HostEnvironmentEnvExtensions.IsDevelopment(env))
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (Microsoft.AspNetCore.Hosting.HostingEnvironmentExtensions.IsDevelopment(legacyEnv))
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }

    public void GuardedLegacyHostingEnv(IApplicationBuilder app, Microsoft.AspNetCore.Hosting.IHostingEnvironment env)
    {
        if (env.IsDevelopment())
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }

    public void GuardedElseOfNotDev(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            app.UseExceptionHandler("/Error");
            app.UseHsts();
        }
        else
        {
            app.UseStatusCodePages();
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (!env.IsDevelopment())
        {
            app.UseExceptionHandler("/Error");
        }
        else
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
    }

    public void GuardedEarlyReturnSingle(IApplicationBuilder app, IHostEnvironment env)
    {
        if (!env.IsDevelopment()) return;
        // ok: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
    }

    public IApplicationBuilder GuardedEarlyReturnValue(IApplicationBuilder app, IHostEnvironment env)
    {
        if (!env.IsDevelopment()) return app;
        // ok: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
        return app;
    }

    public void GuardedEarlyReturnBlock(IApplicationBuilder app, IHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            app.UseExceptionHandler("/Error");
            return;
        }
        // ok: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
    }

    public void GuardedEarlyReturnTwoStmtBlock(IApplicationBuilder app, IHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            app.UseExceptionHandler("/Error");
            app.UseHsts();
            return;
        }
        // ok: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
    }

    public IApplicationBuilder GuardedEarlyReturnValueBlock(IApplicationBuilder app, IHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            app.UseExceptionHandler("/Error");
            return app;
        }
        // ok: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
        return app;
    }

    public void GuardedEarlyThrow(IApplicationBuilder app, IHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            throw new InvalidOperationException();
        }
        // ok: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
    }

    public void GuardedEarlyThrowBlock(IApplicationBuilder app, IHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            app.UseExceptionHandler("/Error");
            throw new InvalidOperationException();
        }
        // ok: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
    }

    public void GuardedBoolLocal(IApplicationBuilder app, IHostEnvironment env)
    {
        var isDev = env.IsDevelopment();
        if (isDev)
        {
            app.UseStatusCodePages();
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        bool devFlag = env.IsDevelopment();
        if (devFlag)
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
    }

    public void GuardedIsEnvironment(IApplicationBuilder app, IHostEnvironment env, Microsoft.AspNetCore.Hosting.IHostingEnvironment legacyEnv)
    {
        if (env.IsEnvironment("Development"))
        {
            app.UseStatusCodePages();
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (env.IsEnvironment("Local"))
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();

        if (env.IsEnvironment(Environments.Development))
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (legacyEnv.IsEnvironment(Microsoft.AspNetCore.Hosting.EnvironmentName.Development))
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (env.IsDevelopment() || env.IsEnvironment("Local"))
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }

    public void GuardedEnvironmentName(IApplicationBuilder app, IHostEnvironment env, Microsoft.Extensions.Hosting.IHostingEnvironment extLegacyEnv)
    {
        if (env.EnvironmentName == "Development")
        {
            app.UseStatusCodePages();
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (env.EnvironmentName == "Local")
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();

        if ("Development" == env.EnvironmentName)
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (env.EnvironmentName is "Development")
        {
            app.UseStatusCodePages();
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (env.EnvironmentName is "Local")
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();

        if (env.EnvironmentName == Environments.Development)
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (string.Equals(env.EnvironmentName, "Development", StringComparison.OrdinalIgnoreCase))
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (env.EnvironmentName.Equals("Development", StringComparison.OrdinalIgnoreCase))
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (string.Equals(env.EnvironmentName, Environments.Development, StringComparison.OrdinalIgnoreCase))
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (extLegacyEnv.EnvironmentName == "Development")
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }

        if (extLegacyEnv.EnvironmentName == Microsoft.Extensions.Hosting.EnvironmentName.Development)
        {
            // ok: csharp.debug-enabled
            app.UseDeveloperExceptionPage();
        }
    }

    public void SafeAlternatives(IApplicationBuilder app)
    {
        // ok: csharp.debug-enabled
        app.UseExceptionHandler("/Error");
        // ok: csharp.debug-enabled
        app.UseStatusCodePages();
    }
}

public class DebugEnabledLimits
{
    // A typeof(DeveloperExceptionPageMiddleware) held in a local variable is missed by OpenGrep
    // (the Roslyn engine tracks local variables in values: typeof checks).
    public void MiddlewareFromLocal(IApplicationBuilder app)
    {
        var middlewareType = typeof(DeveloperExceptionPageMiddleware);
        // todoruleid: csharp.debug-enabled
        app.UseMiddleware(middlewareType);
    }

    // Preprocessor #if DEBUG blocks are stripped by OpenGrep's C# parser, so OpenGrep reports them
    // (the Roslyn engine skips #if DEBUG blocks in both Debug and Release builds).
    public void PreprocessorDebugGuard(IApplicationBuilder app)
    {
#if DEBUG
        // todook: csharp.debug-enabled
        app.UseDeveloperExceptionPage();
#endif
    }

    // An unrelated type declaring UseDeveloperExceptionPage() is reported by OpenGrep
    // (the Roslyn engine binds to DeveloperExceptionPageExtensions).
    public void LookAlikeBuilder(AcmePipelineBuilder custom)
    {
        // todook: csharp.debug-enabled
        custom.UseDeveloperExceptionPage();
    }
}

public class AcmePipelineBuilder
{
    public AcmePipelineBuilder UseDeveloperExceptionPage() => this;
}

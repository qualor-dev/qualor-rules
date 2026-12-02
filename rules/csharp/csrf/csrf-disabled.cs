using System;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

// ruleid: csharp.csrf-disabled
[IgnoreAntiforgeryToken]
public class UnsafeIgnoredController : Controller
{
    [HttpPost]
    public IActionResult Transfer(decimal amount) => Ok(amount);
}

// ruleid: csharp.csrf-disabled
[IgnoreAntiforgeryTokenAttribute]
public class UnsafeExplicitSuffixController : Controller
{
    [HttpPost]
    public IActionResult Update() => Ok();
}

// ruleid: csharp.csrf-disabled
[Microsoft.AspNetCore.Mvc.IgnoreAntiforgeryToken]
public class UnsafeQualifiedController : Controller
{
    [HttpPost]
    public IActionResult Save() => Ok();
}

// ruleid: csharp.csrf-disabled
[IgnoreAntiforgeryToken(Order = 1001)]
public class UnsafeRazorPageModel : PageModel
{
    public void OnPost() { }
}

public class UnsafeMethodActionsController : Controller
{
    [HttpPost]
    // ruleid: csharp.csrf-disabled
    [IgnoreAntiforgeryToken]
    public IActionResult Webhook() => Ok();

    [HttpPost]
    // ruleid: csharp.csrf-disabled
    [IgnoreAntiforgeryTokenAttribute]
    public IActionResult Callback() => Ok();

    [HttpPost]
    // ruleid: csharp.csrf-disabled
    [IgnoreAntiforgeryToken(Order = 2000)]
    public IActionResult OrderedOptOut() => Ok();
}

public class UnsafeGlobalFilterAndMinimalApi
{
    public void AddGlobalIgnoreFilter(IServiceCollection services)
    {
        services.AddControllersWithViews(options =>
        {
            // ruleid: csharp.csrf-disabled
            options.Filters.Add(new IgnoreAntiforgeryTokenAttribute());
            // ruleid: csharp.csrf-disabled
            options.Filters.Add<IgnoreAntiforgeryTokenAttribute>();
            // ruleid: csharp.csrf-disabled
            options.Filters.AddService<IgnoreAntiforgeryTokenAttribute>();
            // ruleid: csharp.csrf-disabled
            options.Filters.Add(typeof(IgnoreAntiforgeryTokenAttribute));
            // ruleid: csharp.csrf-disabled
            options.Filters.AddService(typeof(IgnoreAntiforgeryTokenAttribute));
        });
    }

    public void MapUnsafeEndpoints(WebApplication app)
    {
        // ruleid: csharp.csrf-disabled
        app.MapPost("/webhook", (IFormFile file) => Results.Ok()).DisableAntiforgery();

        var group = app.MapGroup("/hooks");
        // ruleid: csharp.csrf-disabled
        group.DisableAntiforgery();

        var endpoint = app.MapPost("/upload", (IFormFile file) => Results.Ok());
        // ruleid: csharp.csrf-disabled
        RoutingEndpointConventionBuilderExtensions.DisableAntiforgery(endpoint);
    }
}

// ok: csharp.csrf-disabled
[AutoValidateAntiforgeryToken]
public class SafeAutoValidatedController : Controller
{
    [HttpPost]
    public IActionResult Create(string title) => Ok(title);
}

public class SafeExplicitValidatedController : Controller
{
    [HttpPost]
    // ok: csharp.csrf-disabled
    [ValidateAntiForgeryToken]
    public IActionResult Submit(string title) => Ok(title);

    [HttpGet]
    public IActionResult Index() => Ok();
}

public class SafeGlobalAndMinimalApi
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddControllersWithViews(options =>
        {
            // ok: csharp.csrf-disabled
            options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());
            // ok: csharp.csrf-disabled
            options.Filters.Add(new ValidateAntiForgeryTokenAttribute());
            // ok: csharp.csrf-disabled
            options.Filters.Add<AutoValidateAntiforgeryTokenAttribute>();
            // ok: csharp.csrf-disabled
            options.Filters.Add(typeof(ValidateAntiForgeryTokenAttribute));
        });
    }

    public void ConfigureApp(WebApplication app)
    {
        // ok: csharp.csrf-disabled
        app.UseAntiforgery();
        // ok: csharp.csrf-disabled
        app.MapPost("/submit", (IFormFile file) => Results.Ok());
    }

    // ok: csharp.csrf-disabled
    [AcmeSkipToken]
    public void LookAlikeAttribute() { }

    public void LookAlikeMethod(AcmeEndpointBuilder custom)
    {
        // ok: csharp.csrf-disabled
        custom.SkipAntiforgery();
    }
}

public class CustomIgnoreAntiforgeryAttribute : IgnoreAntiforgeryTokenAttribute { }

public class CsrfLimits
{
    // A derived attribute subclassing IgnoreAntiforgeryTokenAttribute is missed by OpenGrep
    // (the Roslyn engine resolves inheritance).
    // todoruleid: csharp.csrf-disabled
    [CustomIgnoreAntiforgery]
    public void DerivedAttributeAction() { }

    // C# 10 attributes on Minimal API lambda handlers are dropped by OpenGrep 1.30's C# parser
    // (the Roslyn engine finds them).
    public void LambdaAttributeHandler(WebApplication app)
    {
        app.MapPost("/lambda-hook",
            // todoruleid: csharp.csrf-disabled
            [IgnoreAntiforgeryToken] () => Results.Ok());
    }

    // A non-ASP.NET method named DisableAntiforgery is reported by OpenGrep
    // (the Roslyn engine binds to RoutingEndpointConventionBuilderExtensions).
    public void LookAlikeDisable(AcmeEndpointBuilder custom)
    {
        // todook: csharp.csrf-disabled
        custom.DisableAntiforgery();
    }
}

[AttributeUsage(AttributeTargets.Method)]
public class AcmeSkipTokenAttribute : Attribute { }

public class AcmeEndpointBuilder
{
    public AcmeEndpointBuilder SkipAntiforgery() => this;
    public AcmeEndpointBuilder DisableAntiforgery() => this;
}

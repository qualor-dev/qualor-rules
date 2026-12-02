using System;
using System.Globalization;
using System.Net;
using System.Text.Encodings.Web;
using System.Web;
using System.Web.Mvc;
using System.Web.Security.AntiXss;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Mvc.Rendering;
using AspNetHtmlString = Microsoft.AspNetCore.Html.HtmlString;

public class ProfileVm
{
    public string Bio { get; set; } = "";
}

public static class SharedHtmlConstants
{
    public const string SafeFooter = "<footer>Copyright</footer>";
}

public class InheritedWebViewPage : WebViewPage
{
    public void Render(string bio)
    {
        // ruleid: csharp.razor-raw-html
        Html.Raw(bio);
        // ruleid: csharp.razor-raw-html
        this.Html.Raw(bio);
    }
}

public class UnsafeRazorRawHtml
{
    public IHtmlHelper<ProfileVm> Html { get; set; } = default!;

    private static string GetMarkup() => "<div>dynamic</div>";

    public void UnsafeCoreHelper(string bio, bool cond, dynamic bag, IHtmlHelper helper, IHtmlHelper<ProfileVm> typedHelper)
    {
        // ruleid: csharp.razor-raw-html
        Html.Raw(bio);
        // ruleid: csharp.razor-raw-html
        this.Html.Raw(bio);
        // ruleid: csharp.razor-raw-html
        Html.Raw((object)bio);
        // ruleid: csharp.razor-raw-html
        Html.Raw($"<p>{bio}</p>");
        // ruleid: csharp.razor-raw-html
        Html.Raw("<p>" + bio + "</p>");
        // ruleid: csharp.razor-raw-html
        Html.Raw(GetMarkup());
        // ruleid: csharp.razor-raw-html
        Html.Raw(cond ? "<b>ok</b>" : bio);
        // ruleid: csharp.razor-raw-html
        Html.Raw(bag.Bio);
        // ruleid: csharp.razor-raw-html
        helper.Raw(bio);
        // ruleid: csharp.razor-raw-html
        typedHelper.Raw(bio);

        var mixed = HtmlEncoder.Default.Encode(bio);
        if (cond)
        {
            mixed = bio;
        }
        // ruleid: csharp.razor-raw-html
        Html.Raw(mixed);

        var overwritten = WebUtility.HtmlEncode(bio);
        overwritten = bio;
        // ruleid: csharp.razor-raw-html
        Html.Raw(overwritten);

        // ruleid: csharp.razor-raw-html
        Html.Raw("<b>" + WebUtility.HtmlEncode(bio) + "</b>" + bio);
        // ruleid: csharp.razor-raw-html
        Html.Raw($"<b>{HtmlEncoder.Default.Encode(bio)}</b>{bio}");
    }

    public void UnsafeClassicAndHtmlStrings(string bio, HtmlHelper classicHtml, HtmlHelper<ProfileVm> classicTyped)
    {
        // ruleid: csharp.razor-raw-html
        classicHtml.Raw(bio);
        // ruleid: csharp.razor-raw-html
        classicTyped.Raw(bio);

        // ruleid: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(bio);
        // ruleid: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString($"<div>{bio}</div>");
        // ruleid: csharp.razor-raw-html
        _ = new System.Web.HtmlString(bio);
        // ruleid: csharp.razor-raw-html
        _ = new MvcHtmlString(bio);
        // ruleid: csharp.razor-raw-html
        _ = MvcHtmlString.Create(bio);
        // ruleid: csharp.razor-raw-html
        _ = MvcHtmlString.Create(string.Format(CultureInfo.InvariantCulture, "<strong>{0}</strong>", bio));
        // ruleid: csharp.razor-raw-html
        _ = MvcHtmlString.Create(string.Format("<strong>{0}</strong>{1}", HttpUtility.HtmlEncode(bio), bio));
    }
}

public class SafeRazorRawHtml
{
    private const string Banner = "<b>Welcome</b>";
    private readonly HtmlEncoder _htmlEncoder = HtmlEncoder.Default;

    public IHtmlHelper<ProfileVm> Html { get; set; } = default!;

    public void SafeConstants(HtmlHelper classicHtml)
    {
        // ok: csharp.razor-raw-html
        Html.Raw("<br/>");
        // ok: csharp.razor-raw-html
        Html.Raw("<b>" + "OK" + "</b>");
        // ok: csharp.razor-raw-html
        Html.Raw(Banner);
        // ok: csharp.razor-raw-html
        Html.Raw((string?)null);
        // ok: csharp.razor-raw-html
        Html.Raw(string.Empty);
        // ok: csharp.razor-raw-html
        Html.Raw(nameof(ProfileVm));
        // ok: csharp.razor-raw-html
        Html.Raw(42);

        var fixedHtml = "<i>ok</i>";
        // ok: csharp.razor-raw-html
        Html.Raw(fixedHtml);

        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString("<b>OK</b>");
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString((string?)null);
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(string.Empty);
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(String.Empty);
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(nameof(ProfileVm));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(Banner);
        // ok: csharp.razor-raw-html
        _ = AspNetHtmlString.Empty;
        // ok: csharp.razor-raw-html
        _ = new System.Web.HtmlString("<hr/>");
        // ok: csharp.razor-raw-html
        _ = new MvcHtmlString("<span>ok</span>");
        // ok: csharp.razor-raw-html
        _ = MvcHtmlString.Create("&copy; 2026");
        // ok: csharp.razor-raw-html
        _ = MvcHtmlString.Empty;
        // ok: csharp.razor-raw-html
        classicHtml.Raw("<hr/>");
    }

    public void SafeEncodedValues(string bio, HtmlHelper classicHtml)
    {
        // ok: csharp.razor-raw-html
        Html.Raw(HtmlEncoder.Default.Encode(bio));
        // ok: csharp.razor-raw-html
        Html.Raw(_htmlEncoder.Encode(bio));
        // ok: csharp.razor-raw-html
        Html.Raw(WebUtility.HtmlEncode(bio));
        // ok: csharp.razor-raw-html
        Html.Raw(HttpUtility.HtmlEncode(bio));
        // ok: csharp.razor-raw-html
        Html.Raw(JavaScriptEncoder.Default.Encode(bio));
        // ok: csharp.razor-raw-html
        Html.Raw(UrlEncoder.Default.Encode(bio));
        // ok: csharp.razor-raw-html
        Html.Raw(Uri.EscapeDataString(bio));
        // ok: csharp.razor-raw-html
        Html.Raw(WebUtility.UrlEncode(bio));
        // ok: csharp.razor-raw-html
        Html.Raw(Html.Encode(bio));
        // ok: csharp.razor-raw-html
        Html.Raw(AntiXssEncoder.HtmlEncode(bio, false));
        // ok: csharp.razor-raw-html
        classicHtml.Raw(classicHtml.Encode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(HtmlEncoder.Default.Encode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(WebUtility.HtmlEncode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(HttpUtility.HtmlEncode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(_htmlEncoder.Encode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString($"<b>{WebUtility.HtmlEncode(bio)}</b>");

        var safe = HtmlEncoder.Default.Encode(bio);
        // ok: csharp.razor-raw-html
        Html.Raw(safe);

        var safeWeb = WebUtility.HtmlEncode(bio);
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(safeWeb);

        var safeHttp = HttpUtility.HtmlEncode(bio);
        // ok: csharp.razor-raw-html
        _ = MvcHtmlString.Create(safeHttp);

        // ok: csharp.razor-raw-html
        Html.Raw("<b>" + WebUtility.HtmlEncode(bio) + "</b>");
        // ok: csharp.razor-raw-html
        Html.Raw($"<b>{HtmlEncoder.Default.Encode(bio)}</b>");
        // ok: csharp.razor-raw-html
        _ = MvcHtmlString.Create(string.Format("<strong>{0}</strong>", HttpUtility.HtmlEncode(bio)));
    }

    public void SafeLookAlikes(AcmeSqlBuilder sql, AcmeJsonReader json, AcmeCustomFactory custom, string input)
    {
        // ok: csharp.razor-raw-html
        sql.Raw(input);
        // ok: csharp.razor-raw-html
        json.Raw(input);
        // ok: csharp.razor-raw-html
        custom.Create(input);
    }
}

public class RazorRawHtmlLimits
{
    public IHtmlHelper<ProfileVm> Html { get; set; } = default!;

    private IHtmlHelper GetHtmlHelper() => Html;

    // Target-typed new(bio) for HtmlString is missed by OpenGrep (the Roslyn engine resolves it).
    public Microsoft.AspNetCore.Html.HtmlString TargetTypedHtmlString(string bio)
    {
        // todoruleid: csharp.razor-raw-html
        Microsoft.AspNetCore.Html.HtmlString raw = new(bio);
        return raw;
    }

    // IHtmlHelper returned into an untyped `var` local is missed by OpenGrep (the Roslyn engine resolves IHtmlHelper).
    public void UntypedHelperLocal(string bio)
    {
        var helper = GetHtmlHelper();
        // todoruleid: csharp.razor-raw-html
        helper.Raw(bio);
    }

    // A const string declared on another type is reported by OpenGrep (the Roslyn engine resolves ConstantValue).
    public void CrossClassConst()
    {
        // todook: csharp.razor-raw-html
        Html.Raw(SharedHtmlConstants.SafeFooter);
    }
}

public class AcmeSqlBuilder
{
    public string Raw(string sql) => sql;
}

public class AcmeJsonReader
{
    public string Raw(string json) => json;
}

public class AcmeCustomFactory
{
    public string Create(string text) => text;
}

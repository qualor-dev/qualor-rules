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

    private static void ReadMarkup(out string value) => value = "<script>x</script>";

    private static void MutateMarkup(ref string value) => value = "<script>y</script>";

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

        var mixedBlock = HtmlEncoder.Default.Encode(bio);
        if (cond)
        {
            _ = GetMarkup();
            mixedBlock = bio;
        }
        // ruleid: csharp.razor-raw-html
        Html.Raw(mixedBlock);

        var mixedSingle = HtmlEncoder.Default.Encode(bio);
        if (cond) mixedSingle = bio;
        // ruleid: csharp.razor-raw-html
        Html.Raw(mixedSingle);

        var overwritten = WebUtility.HtmlEncode(bio);
        overwritten = bio;
        // ruleid: csharp.razor-raw-html
        Html.Raw(overwritten);

        var appended = HtmlEncoder.Default.Encode(bio);
        appended += bio;
        // ruleid: csharp.razor-raw-html
        Html.Raw(appended);

        string? coalesced = WebUtility.HtmlEncode(bio);
        coalesced ??= bio;
        // ruleid: csharp.razor-raw-html
        Html.Raw(coalesced);

        var condAppendSingle = HtmlEncoder.Default.Encode(bio);
        if (cond) condAppendSingle += bio;
        // ruleid: csharp.razor-raw-html
        Html.Raw(condAppendSingle);

        var condAppendBlock = HtmlEncoder.Default.Encode(bio);
        if (cond)
        {
            _ = GetMarkup();
            condAppendBlock += bio;
        }
        // ruleid: csharp.razor-raw-html
        Html.Raw(condAppendBlock);

        var elseSingle = HtmlEncoder.Default.Encode(bio);
        if (cond)
        {
            _ = GetMarkup();
        }
        else elseSingle = bio;
        // ruleid: csharp.razor-raw-html
        Html.Raw(elseSingle);

        var elseBlock = HtmlEncoder.Default.Encode(bio);
        if (cond)
        {
            _ = GetMarkup();
        }
        else
        {
            _ = GetMarkup();
            elseBlock = bio;
        }
        // ruleid: csharp.razor-raw-html
        Html.Raw(elseBlock);

        var elseAppendSingle = HtmlEncoder.Default.Encode(bio);
        if (cond)
        {
            _ = GetMarkup();
        }
        else elseAppendSingle += bio;
        // ruleid: csharp.razor-raw-html
        Html.Raw(elseAppendSingle);

        var elseAppendBlock = HtmlEncoder.Default.Encode(bio);
        if (cond)
        {
            _ = GetMarkup();
        }
        else
        {
            _ = GetMarkup();
            elseAppendBlock += bio;
        }
        // ruleid: csharp.razor-raw-html
        Html.Raw(elseAppendBlock);

        var outVar = HtmlEncoder.Default.Encode(bio);
        ReadMarkup(out outVar);
        // ruleid: csharp.razor-raw-html
        Html.Raw(outVar);

        var outCtor = HtmlEncoder.Default.Encode(bio);
        ReadMarkup(out outCtor);
        // ruleid: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(outCtor);

        var refVar = HtmlEncoder.Default.Encode(bio);
        MutateMarkup(ref refVar);
        // ruleid: csharp.razor-raw-html
        Html.Raw(refVar);

        // ruleid: csharp.razor-raw-html
        Html.Raw("<b>" + WebUtility.HtmlEncode(bio) + "</b>" + bio);
        // ruleid: csharp.razor-raw-html
        Html.Raw($"<b>{HtmlEncoder.Default.Encode(bio)}</b>{bio}");
        // ruleid: csharp.razor-raw-html
        Html.Raw($"<b>{HtmlEncoder.Default.Encode(bio) + GetMarkup()}</b>");
        // ruleid: csharp.razor-raw-html
        Html.Raw($"<b>{HtmlEncoder.Default.Encode(bio) + (bio)}</b>");
        // ruleid: csharp.razor-raw-html
        Html.Raw($"<b>{WebUtility.HtmlEncode(bio) ?? GetMarkup()}</b>");
        // ruleid: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString($"<b>{HtmlEncoder.Default.Encode(bio) + GetMarkup()}</b>");
    }

    public IHtmlContent UnsafeRefReturn(string bio)
    {
        var refReturn = HtmlEncoder.Default.Encode(bio);
        MutateMarkup(ref refReturn);
        // ruleid: csharp.razor-raw-html
        return Html.Raw(refReturn);
    }

    public void UnsafeClassicAndHtmlStrings(string bio, dynamic bag, HtmlHelper classicHtml, HtmlHelper<ProfileVm> classicTyped)
    {
        // ruleid: csharp.razor-raw-html
        classicHtml.Raw(bio);
        // ruleid: csharp.razor-raw-html
        classicTyped.Raw(bio);

        // ruleid: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(bio);
        // ruleid: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(bag.Bio);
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
        _ = new Microsoft.AspNetCore.Html.HtmlString(null);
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
        _ = new System.Web.HtmlString(null);
        // ok: csharp.razor-raw-html
        _ = new MvcHtmlString("<span>ok</span>");
        // ok: csharp.razor-raw-html
        _ = new MvcHtmlString(null);
        // ok: csharp.razor-raw-html
        _ = MvcHtmlString.Create("&copy; 2026");
        // ok: csharp.razor-raw-html
        _ = MvcHtmlString.Create(null);
        // ok: csharp.razor-raw-html
        _ = MvcHtmlString.Empty;
        // ok: csharp.razor-raw-html
        classicHtml.Raw("<hr/>");
    }

    private static string GetLabel() => "label";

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
        _ = new Microsoft.AspNetCore.Html.HtmlString(JavaScriptEncoder.Default.Encode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(UrlEncoder.Default.Encode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(WebUtility.HtmlEncode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(HttpUtility.HtmlEncode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(Uri.EscapeDataString(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(AntiXssEncoder.HtmlEncode(bio, false));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(_htmlEncoder.Encode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString($"<b>{WebUtility.HtmlEncode(bio)}</b>");
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString("<b>" + HtmlEncoder.Default.Encode(bio) + "</b>");
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString("<b>" + WebUtility.HtmlEncode(bio));
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(HttpUtility.HtmlEncode(bio) + "</b>");
        // ok: csharp.razor-raw-html
        _ = new Microsoft.AspNetCore.Html.HtmlString(string.Format("<b>{0}</b>", HtmlEncoder.Default.Encode(bio)));

        var safe = HtmlEncoder.Default.Encode(bio);
        Console.WriteLine(safe);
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
        Html.Raw("<b>" + HtmlEncoder.Default.Encode(bio));
        // ok: csharp.razor-raw-html
        Html.Raw(HttpUtility.HtmlEncode(bio) + "</b>");
        // ok: csharp.razor-raw-html
        Html.Raw($"<b>{HtmlEncoder.Default.Encode(bio)}</b>");
        // ok: csharp.razor-raw-html
        Html.Raw($"<b>{HtmlEncoder.Default.Encode(GetLabel())}</b>");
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

    // Reassignment inside a loop or try block is missed by OpenGrep (the Roslyn engine tracks all assignments in the body).
    public void LoopReassignedEncodedLocal(string bio, bool cond)
    {
        var safe = HtmlEncoder.Default.Encode(bio);
        while (cond)
        {
            safe = bio;
            cond = false;
        }
        // todoruleid: csharp.razor-raw-html
        Html.Raw(safe);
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

using System;
using System.Text;
using System.Web;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.CookiePolicy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

public class UnsafeCookieUsage : ControllerBase
{
    public CookieOptions ExplicitSecureFalseInline()
    {
        // ruleid: csharp.insecure-cookie
        return new CookieOptions { Secure = false, HttpOnly = true };
    }

    public CookieOptions ExplicitHttpOnlyFalseInline()
    {
        // ruleid: csharp.insecure-cookie
        return new CookieOptions { Secure = true, HttpOnly = false };
    }

    public CookieOptions ExplicitFalseMultiLine()
    {
        // ruleid: csharp.insecure-cookie
        return new CookieOptions
        {
            Path = "/",
            Secure = false,
            HttpOnly = true,
        };
    }

    public CookieOptions MissingHttpOnly()
    {
        // ruleid: csharp.insecure-cookie
        return new CookieOptions { Secure = true };
    }

    public CookieOptions MissingSecure()
    {
        // ruleid: csharp.insecure-cookie
        return new CookieOptions { HttpOnly = true };
    }

    public CookieOptions MissingBothWithPath()
    {
        // ruleid: csharp.insecure-cookie
        return new CookieOptions { Path = "/", Expires = DateTimeOffset.UtcNow.AddDays(7) };
    }

    public void BareConstructorOnlyHttpOnly(string value)
    {
        // ruleid: csharp.insecure-cookie
        var options = new CookieOptions();
        options.HttpOnly = true;
        Response.Cookies.Append("sid", value, options);
    }

    public void BareConstructorOnlySecure(string value)
    {
        // ruleid: csharp.insecure-cookie
        var options = new CookieOptions();
        options.Secure = true;
        Response.Cookies.Append("sid", value, options);
    }

    public void AssignmentOnTypedParameter(CookieOptions options)
    {
        // ruleid: csharp.insecure-cookie
        options.Secure = false;
        // ruleid: csharp.insecure-cookie
        options.HttpOnly = false;
    }

    public void AssignmentOnLocalVariable()
    {
        var options = new CookieOptions { Secure = true, HttpOnly = true };
        // ruleid: csharp.insecure-cookie
        options.Secure = false;
    }

    public void AppendWithoutOptions(string value)
    {
        // ruleid: csharp.insecure-cookie
        Response.Cookies.Append("sid", value);
    }

    public void AppendWithoutOptionsOnHttpContext(HttpContext context, string value)
    {
        // ruleid: csharp.insecure-cookie
        context.Response.Cookies.Append("sid", value);
    }

    public CookiePolicyOptions PolicyOptionsExplicitNoneInitializer()
    {
        return new CookiePolicyOptions
        {
            // ruleid: csharp.insecure-cookie
            Secure = CookieSecurePolicy.None,
            // ruleid: csharp.insecure-cookie
            HttpOnly = HttpOnlyPolicy.None,
        };
    }

    public void PolicyOptionsExplicitNoneAssignment(CookiePolicyOptions policy)
    {
        // ruleid: csharp.insecure-cookie
        policy.Secure = CookieSecurePolicy.None;
        // ruleid: csharp.insecure-cookie
        policy.HttpOnly = HttpOnlyPolicy.None;
    }

    public void CookieBuilderExplicitInsecure(CookieAuthenticationOptions authOptions)
    {
        // ruleid: csharp.insecure-cookie
        authOptions.Cookie.SecurePolicy = CookieSecurePolicy.None;
        // ruleid: csharp.insecure-cookie
        authOptions.Cookie.HttpOnly = false;
    }

    public HttpCookie ClassicExplicitSecureFalse(string val)
    {
        // ruleid: csharp.insecure-cookie
        return new HttpCookie("sid", val) { Secure = false, HttpOnly = true };
    }

    public HttpCookie ClassicExplicitHttpOnlyFalse(string val)
    {
        // ruleid: csharp.insecure-cookie
        return new HttpCookie("sid", val) { Secure = true, HttpOnly = false };
    }

    public HttpCookie ClassicMissingSecure(string val)
    {
        // ruleid: csharp.insecure-cookie
        return new HttpCookie("sid", val) { HttpOnly = true };
    }

    public HttpCookie ClassicMissingHttpOnly(string val)
    {
        // ruleid: csharp.insecure-cookie
        return new HttpCookie("sid", val) { Secure = true, Expires = DateTime.UtcNow.AddDays(7) };
    }

    public HttpCookie ClassicBareConstructor(string val)
    {
        // ruleid: csharp.insecure-cookie
        var cookie = new HttpCookie("sid", val);
        cookie.Expires = DateTime.UtcNow.AddDays(7);
        return cookie;
    }

    public HttpCookie ClassicBareOnlyHttpOnly(string val)
    {
        // ruleid: csharp.insecure-cookie
        var cookie = new HttpCookie("sid", val);
        cookie.HttpOnly = true;
        return cookie;
    }

    public HttpCookie ClassicBareOnlySecure(string val)
    {
        // ruleid: csharp.insecure-cookie
        var cookie = new HttpCookie("sid", val);
        cookie.Secure = true;
        return cookie;
    }

    public void ClassicAssignmentOnParameter(HttpCookie cookie)
    {
        // ruleid: csharp.insecure-cookie
        cookie.Secure = false;
        // ruleid: csharp.insecure-cookie
        cookie.HttpOnly = false;
    }
}

public class SafeCookieUsage : ControllerBase
{
    public void SafeInlineAndDynamic(string value, bool isHttps)
    {
        // ok: csharp.insecure-cookie
        var bothTrue = new CookieOptions { Secure = true, HttpOnly = true };
        // ok: csharp.insecure-cookie
        var dynamicSecure = new CookieOptions { Secure = isHttps, HttpOnly = true };
        // ok: csharp.insecure-cookie
        Response.Cookies.Append("sid", value, new CookieOptions { Secure = true, HttpOnly = true });
        _ = (bothTrue, dynamicSecure);
    }

    public void SafeSeparateStatements(string value)
    {
        // ok: csharp.insecure-cookie
        var options = new CookieOptions { Path = "/" };
        options.Secure = true;
        options.HttpOnly = true;
        // ok: csharp.insecure-cookie
        Response.Cookies.Append("sid", value, options);

        // ok: csharp.insecure-cookie
        var bare = new CookieOptions();
        bare.Secure = true;
        bare.HttpOnly = true;
        Response.Cookies.Append("pref", value, bare);
    }

    public CookieOptions SafeCopyConstructor(CookieOptions existing)
    {
        // ok: csharp.insecure-cookie
        return new CookieOptions(existing);
    }

    public void SafeCookieDeletions()
    {
        // ok: csharp.insecure-cookie
        Response.Cookies.Delete("sid");
        // ok: csharp.insecure-cookie
        Response.Cookies.Delete("sid", new CookieOptions { Path = "/" });

        // ok: csharp.insecure-cookie
        var deleteOptions = new CookieOptions { Path = "/" };
        Response.Cookies.Delete("sid", deleteOptions);

        // ok: csharp.insecure-cookie
        var unixEpoch = new CookieOptions { Expires = DateTimeOffset.UnixEpoch };
        // ok: csharp.insecure-cookie
        var minValue = new CookieOptions { Expires = DateTimeOffset.MinValue };
        // ok: csharp.insecure-cookie
        var pastDays = new CookieOptions { Expires = DateTimeOffset.UtcNow.AddDays(-1) };
        // ok: csharp.insecure-cookie
        var zeroMaxAge = new CookieOptions { MaxAge = TimeSpan.Zero };
        _ = (unixEpoch, minValue, pastDays, zeroMaxAge);
    }

    public void SafeCookiePolicyOptions()
    {
        // Omitting Secure and HttpOnly on CookiePolicyOptions is safe (None is the "don't override" default).
        // ok: csharp.insecure-cookie
        var defaultPolicy = new CookiePolicyOptions { MinimumSameSitePolicy = SameSiteMode.Lax };
        // ok: csharp.insecure-cookie
        var alwaysPolicy = new CookiePolicyOptions
        {
            Secure = CookieSecurePolicy.Always,
            HttpOnly = HttpOnlyPolicy.Always,
        };
        // ok: csharp.insecure-cookie
        var sameAsRequest = new CookiePolicyOptions
        {
            Secure = CookieSecurePolicy.SameAsRequest,
            HttpOnly = HttpOnlyPolicy.Always,
        };
        _ = (defaultPolicy, alwaysPolicy, sameAsRequest);
    }

    public void SafeClassicHttpCookies(string val)
    {
        // ok: csharp.insecure-cookie
        var secureCookie = new HttpCookie("sid", val) { Secure = true, HttpOnly = true };

        // ok: csharp.insecure-cookie
        var assigned = new HttpCookie("sid", val);
        assigned.Secure = true;
        assigned.HttpOnly = true;

        // ok: csharp.insecure-cookie
        HttpCookie typedAssigned = new HttpCookie("sid", val);
        typedAssigned.Secure = true;
        typedAssigned.HttpOnly = true;

        // ok: csharp.insecure-cookie
        var expiredInline = new HttpCookie("sid") { Expires = DateTime.UtcNow.AddDays(-1) };

        // ok: csharp.insecure-cookie
        var expiredMinValue = new HttpCookie("sid") { Expires = DateTime.MinValue };

        // ok: csharp.insecure-cookie
        var expiredAssigned = new HttpCookie("sid");
        expiredAssigned.Expires = DateTime.Now.AddDays(-1);

        // ok: csharp.insecure-cookie
        HttpCookie typedExpired = new HttpCookie("sid");
        typedExpired.Expires = DateTime.Now.AddDays(-1);
        _ = (secureCookie, assigned, typedAssigned, expiredInline, expiredMinValue, expiredAssigned, typedExpired);
    }

    public void SafeComparisonsAndLookAlikes(CookieOptions opts, AcmeSmtpOptions smtp, StringBuilder sb)
    {
        // ok: csharp.insecure-cookie
        if (opts.Secure == false || opts.HttpOnly == false)
        {
            throw new InvalidOperationException();
        }
        // ok: csharp.insecure-cookie
        smtp.Secure = false;
        // ok: csharp.insecure-cookie
        sb.Append("a");
    }

    private static void HardenCookie(CookieOptions options)
    {
        options.Secure = true;
        options.HttpOnly = true;
    }

    // Known limits.
    public void Limits(CookieOptions options, bool isDev)
    {
        // Target-typed new() is missed by OpenGrep (the Roslyn engine finds it).
        // todoruleid: csharp.insecure-cookie
        CookieOptions targetTyped = new() { Path = "/" };

        // Conditional false assigned to Secure is missed by OpenGrep (the Roslyn engine finds it).
        // todoruleid: csharp.insecure-cookie
        options.Secure = isDev ? false : true;

        // Flags set inside a helper method are not followed by either engine.
        // todook: csharp.insecure-cookie
        var delegated = new CookieOptions { Path = "/" };
        HardenCookie(delegated);

        _ = targetTyped;
    }
}

public class AcmeSmtpOptions
{
    public bool Secure { get; set; }
}

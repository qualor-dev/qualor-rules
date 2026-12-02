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
        var positiveDays = new CookieOptions { Path = "/", Expires = DateTimeOffset.UtcNow.AddDays(7) };
        // ruleid: csharp.insecure-cookie
        var positiveMaxAge = new CookieOptions { MaxAge = TimeSpan.FromSeconds(60) };

        // ruleid: csharp.insecure-cookie
        var sepPositiveDays = new CookieOptions { Path = "/" };
        sepPositiveDays.Expires = DateTimeOffset.UtcNow.AddDays(7);

        CookieOptions preDeclaredOnlyHttpOnly;
        // ruleid: csharp.insecure-cookie
        preDeclaredOnlyHttpOnly = new CookieOptions { Path = "/" };
        preDeclaredOnlyHttpOnly.HttpOnly = true;

        CookieOptions preDeclaredOnlySecure;
        // ruleid: csharp.insecure-cookie
        preDeclaredOnlySecure = new CookieOptions { Path = "/" };
        preDeclaredOnlySecure.Secure = true;

        _ = (positiveMaxAge, sepPositiveDays, preDeclaredOnlyHttpOnly, preDeclaredOnlySecure);
        return positiveDays;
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
        options.Expires = DateTimeOffset.UtcNow.AddDays(7);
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

    public void CookieBuilderExplicitInsecure(CookieAuthenticationOptions authOptions, CookieBuilder builder)
    {
        // ruleid: csharp.insecure-cookie
        authOptions.Cookie.SecurePolicy = CookieSecurePolicy.None;
        // ruleid: csharp.insecure-cookie
        authOptions.Cookie.HttpOnly = false;
        // ruleid: csharp.insecure-cookie
        builder.HttpOnly = false;
        // ruleid: csharp.insecure-cookie
        var inlineHttpOnly = new CookieBuilder { HttpOnly = false };
        var inlinePolicy = new CookieBuilder
        {
            // ruleid: csharp.insecure-cookie
            SecurePolicy = CookieSecurePolicy.None,
        };
        _ = (inlineHttpOnly, inlinePolicy);
    }

    public HttpCookie ClassicMinValueIsSessionCookieNotDeletion(string val)
    {
        // On System.Web.HttpCookie, Expires = DateTime.MinValue creates a session cookie (not a deletion).
        // ruleid: csharp.insecure-cookie
        return new HttpCookie("sid", val) { Expires = DateTime.MinValue };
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

        HttpCookie preOnlyHttpOnly;
        // ruleid: csharp.insecure-cookie
        preOnlyHttpOnly = new HttpCookie("sid", val);
        preOnlyHttpOnly.HttpOnly = true;

        HttpCookie preOnlySecure;
        // ruleid: csharp.insecure-cookie
        preOnlySecure = new HttpCookie("sid", val);
        preOnlySecure.Secure = true;

        _ = (preOnlyHttpOnly, preOnlySecure);
        return cookie;
    }

    public void ClassicAssignmentOnParameter(HttpCookie cookie)
    {
        // ruleid: csharp.insecure-cookie
        cookie.Secure = false;
        // ruleid: csharp.insecure-cookie
        cookie.HttpOnly = false;
        cookie.Expires = DateTime.UtcNow.AddDays(7);
    }
}

public class SafeCookieUsage : ControllerBase
{
    private CookieOptions? _fieldOptions;
    private HttpCookie? _fieldCookie;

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

        CookieOptions preDeclared;
        // ok: csharp.insecure-cookie
        preDeclared = new CookieOptions { Path = "/" };
        preDeclared.Secure = true;
        preDeclared.HttpOnly = true;

        // ok: csharp.insecure-cookie
        _fieldOptions = new CookieOptions { Path = "/" };
        _fieldOptions.Secure = true;
        _fieldOptions.HttpOnly = true;
        _ = preDeclared;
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
        var dtEpoch = new CookieOptions { Expires = DateTime.UnixEpoch };
        // ok: csharp.insecure-cookie
        var dtMinValue = new CookieOptions { Expires = DateTime.MinValue };
        // ok: csharp.insecure-cookie
        var epochCtor = new CookieOptions { Expires = new DateTimeOffset(1970, 1, 1, 0, 0, 0, TimeSpan.Zero) };
        // ok: csharp.insecure-cookie
        var fromUnix = new CookieOptions { Expires = DateTimeOffset.FromUnixTimeSeconds(0) };
        // ok: csharp.insecure-cookie
        var pastDays = new CookieOptions { Expires = DateTimeOffset.UtcNow.AddDays(-1) };
        // ok: csharp.insecure-cookie
        var zeroMaxAge = new CookieOptions { MaxAge = TimeSpan.Zero };
        // ok: csharp.insecure-cookie
        var zeroSeconds = new CookieOptions { MaxAge = TimeSpan.FromSeconds(0) };
        // ok: csharp.insecure-cookie
        var negSeconds = new CookieOptions { MaxAge = TimeSpan.FromSeconds(-1) };

        // Separate-statement cookie deletions on CookieOptions (including explicit false on deleted cookie).
        // ok: csharp.insecure-cookie
        var sepEpoch = new CookieOptions { Path = "/" };
        sepEpoch.Expires = DateTimeOffset.UnixEpoch;
        // ok: csharp.insecure-cookie
        sepEpoch.Secure = false;

        // ok: csharp.insecure-cookie
        var sepMin = new CookieOptions { Path = "/" };
        sepMin.Expires = DateTimeOffset.MinValue;

        // ok: csharp.insecure-cookie
        var sepPastDays = new CookieOptions { Path = "/" };
        sepPastDays.Expires = DateTimeOffset.UtcNow.AddDays(-1);
        // ok: csharp.insecure-cookie
        sepPastDays.Secure = false;

        // ok: csharp.insecure-cookie
        var sepFalseThenPastDays = new CookieOptions { Path = "/" };
        // ok: csharp.insecure-cookie
        sepFalseThenPastDays.HttpOnly = false;
        sepFalseThenPastDays.Expires = DateTimeOffset.UtcNow.AddDays(-1);

        // ok: csharp.insecure-cookie
        var sepZeroMax = new CookieOptions { Path = "/" };
        sepZeroMax.MaxAge = TimeSpan.Zero;

        // ok: csharp.insecure-cookie
        var sepFalseThenEpoch = new CookieOptions { Path = "/" };
        // ok: csharp.insecure-cookie
        sepFalseThenEpoch.HttpOnly = false;
        sepFalseThenEpoch.Expires = DateTimeOffset.UnixEpoch;

        // ok: csharp.insecure-cookie
        var sepInlineEpochFalse = new CookieOptions { Path = "/", Expires = DateTimeOffset.UnixEpoch };
        // ok: csharp.insecure-cookie
        sepInlineEpochFalse.Secure = false;

        // ok: csharp.insecure-cookie
        var sepFalseThenDelete = new CookieOptions { Path = "/" };
        // ok: csharp.insecure-cookie
        sepFalseThenDelete.HttpOnly = false;
        Response.Cookies.Delete("sid", sepFalseThenDelete);

        _ = (unixEpoch, minValue, dtEpoch, dtMinValue, epochCtor, fromUnix, pastDays, zeroMaxAge, zeroSeconds, negSeconds, sepMin, sepPastDays, sepFalseThenPastDays, sepZeroMax, sepFalseThenEpoch, sepInlineEpochFalse);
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

        HttpCookie preDeclared;
        // ok: csharp.insecure-cookie
        preDeclared = new HttpCookie("sid", val);
        preDeclared.Secure = true;
        preDeclared.HttpOnly = true;

        // ok: csharp.insecure-cookie
        _fieldCookie = new HttpCookie("sid", val);
        _fieldCookie.Secure = true;
        _fieldCookie.HttpOnly = true;

        // ok: csharp.insecure-cookie
        var expiredInline = new HttpCookie("sid") { Expires = DateTime.UtcNow.AddDays(-1) };

        // ok: csharp.insecure-cookie
        var expiredUnixEpoch = new HttpCookie("sid") { Expires = DateTime.UnixEpoch };

        // ok: csharp.insecure-cookie
        var expiredEpochCtor = new HttpCookie("sid") { Expires = new DateTime(1970, 1, 1) };

        // ok: csharp.insecure-cookie
        var expiredAssigned = new HttpCookie("sid");
        expiredAssigned.Expires = DateTime.Now.AddDays(-1);
        // ok: csharp.insecure-cookie
        expiredAssigned.Secure = false;

        // ok: csharp.insecure-cookie
        HttpCookie typedExpired = new HttpCookie("sid");
        // ok: csharp.insecure-cookie
        typedExpired.HttpOnly = false;
        typedExpired.Expires = DateTime.Now.AddDays(-1);
        _ = (secureCookie, assigned, typedAssigned, preDeclared, expiredInline, expiredUnixEpoch, expiredEpochCtor, expiredAssigned, typedExpired);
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

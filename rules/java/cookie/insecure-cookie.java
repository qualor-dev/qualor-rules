package com.acme.cookie;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.core.NewCookie;
import java.time.Duration;
import java.util.Date;
import java.util.List;
import org.springframework.http.ResponseCookie;

public class CookieExamples {

    // -------------------------------------------------------------------------
    // 1. Jakarta Servlet Cookie (jakarta.servlet.http.Cookie)
    // -------------------------------------------------------------------------

    void jakartaCookieNeitherFlag(HttpServletResponse response, String token) {
        // ruleid: java.insecure-cookie
        Cookie c = new Cookie("session", token);
        c.setPath("/");
        response.addCookie(c);
    }

    void jakartaCookieInline(HttpServletResponse response, String token) {
        // ruleid: java.insecure-cookie
        response.addCookie(new Cookie("session", token));
    }

    void jakartaCookieMissingHttpOnly(HttpServletResponse response, String token) {
        // ruleid: java.insecure-cookie
        Cookie c = new Cookie("session", token);
        c.setSecure(true);
        response.addCookie(c);
    }

    void jakartaCookieMissingSecure(HttpServletResponse response, String token) {
        // ruleid: java.insecure-cookie
        Cookie c = new Cookie("session", token);
        c.setHttpOnly(true);
        response.addCookie(c);
    }

    void jakartaCookieExplicitSecureFalse(HttpServletResponse response, String token) {
        // ruleid: java.insecure-cookie
        Cookie c = new Cookie("session", token);
        c.setSecure(false);
        c.setHttpOnly(true);
        response.addCookie(c);
    }

    void jakartaCookieExplicitHttpOnlyFalse(HttpServletResponse response, String token) {
        // ruleid: java.insecure-cookie
        Cookie c = new Cookie("session", token);
        c.setSecure(true);
        c.setHttpOnly(false);
        response.addCookie(c);
    }

    void jakartaCookieVarInference(HttpServletResponse response, String token) {
        // ruleid: java.insecure-cookie
        var c = new Cookie("session", token);
        c.setPath("/");
        response.addCookie(c);
    }

    void jakartaCookieSafeBothTrue(HttpServletResponse response, String token) {
        // ok: java.insecure-cookie
        Cookie c = new Cookie("session", token);
        c.setPath("/");
        c.setSecure(true);
        c.setHttpOnly(true);
        response.addCookie(c);
    }

    void jakartaCookieSafeDynamicSecure(HttpServletRequest request, HttpServletResponse response, String token) {
        // ok: java.insecure-cookie
        Cookie c = new Cookie("session", token);
        c.setSecure(request.isSecure());
        c.setHttpOnly(true);
        response.addCookie(c);
    }

    void jakartaCookieSafeDeleteMaxAgeZero(HttpServletResponse response) {
        // ok: java.insecure-cookie
        Cookie c = new Cookie("session", "");
        c.setPath("/");
        c.setMaxAge(0);
        response.addCookie(c);
    }

    // -------------------------------------------------------------------------
    // 2. Legacy Javax Servlet Cookie (javax.servlet.http.Cookie)
    // -------------------------------------------------------------------------

    void javaxCookieUnsafe(javax.servlet.http.HttpServletResponse response, String token) {
        // ruleid: java.insecure-cookie
        javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("sid", token);
        c.setHttpOnly(true);
        response.addCookie(c);
    }

    void javaxCookieInlineUnsafe(javax.servlet.http.HttpServletResponse response, String token) {
        // ruleid: java.insecure-cookie
        response.addCookie(new javax.servlet.http.Cookie("inline", token));
    }

    void javaxCookieSafe(javax.servlet.http.HttpServletResponse response, String token) {
        // ok: java.insecure-cookie
        javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("sid", token);
        c.setSecure(true);
        c.setHttpOnly(true);
        response.addCookie(c);
    }

    void javaxCookieSafeDelete(javax.servlet.http.HttpServletResponse response) {
        // ok: java.insecure-cookie
        javax.servlet.http.Cookie c = new javax.servlet.http.Cookie("sid", "");
        c.setMaxAge(0);
        response.addCookie(c);
    }

    // -------------------------------------------------------------------------
    // 3. Spring ResponseCookie (org.springframework.http.ResponseCookie)
    // -------------------------------------------------------------------------

    ResponseCookie responseCookieNeitherFlag(String token) {
        // ruleid: java.insecure-cookie
        return ResponseCookie.from("session", token)
                .path("/")
                .build();
    }

    ResponseCookie responseCookieMissingHttpOnly(String token) {
        // ruleid: java.insecure-cookie
        return ResponseCookie.from("session", token)
                .secure(true)
                .path("/")
                .build();
    }

    ResponseCookie responseCookieMissingSecure(String token) {
        // ruleid: java.insecure-cookie
        return ResponseCookie.from("session", token)
                .httpOnly(true)
                .path("/")
                .build();
    }

    ResponseCookie responseCookieExplicitSecureFalse(String token) {
        // ruleid: java.insecure-cookie
        return ResponseCookie.from("session", token)
                .secure(false)
                .httpOnly(true)
                .build();
    }

    ResponseCookie responseCookieExplicitHttpOnlyFalse(String token) {
        // ruleid: java.insecure-cookie
        return ResponseCookie.from("session", token)
                .secure(true)
                .httpOnly(false)
                .build();
    }

    ResponseCookie responseCookieFromClientResponseUnsafe(String token) {
        // ruleid: java.insecure-cookie
        return ResponseCookie.fromClientResponse("session", token)
                .path("/")
                .build();
    }

    ResponseCookie responseCookieBuilderVariableUnsafe(String token) {
        // ruleid: java.insecure-cookie
        ResponseCookie.ResponseCookieBuilder builder = ResponseCookie.from("session", token);
        builder.path("/");
        builder.secure(true);
        return builder.build();
    }

    ResponseCookie responseCookieBuilderVariableMissingSecure(String token) {
        // ruleid: java.insecure-cookie
        ResponseCookie.ResponseCookieBuilder builder = ResponseCookie.from("session", token);
        builder.httpOnly(true);
        return builder.build();
    }

    ResponseCookie responseCookieBuilderVariableExplicitFalse(String token) {
        // ruleid: java.insecure-cookie
        ResponseCookie.ResponseCookieBuilder b1 = ResponseCookie.from("s1", token);
        b1.secure(false);
        b1.httpOnly(true);
        b1.build();
        // ruleid: java.insecure-cookie
        ResponseCookie.ResponseCookieBuilder b2 = ResponseCookie.from("s2", token);
        b2.secure(true);
        b2.httpOnly(false);
        return b2.build();
    }

    ResponseCookie responseCookieSafeBuilderVarDelete() {
        // ok: java.insecure-cookie
        ResponseCookie.ResponseCookieBuilder builder = ResponseCookie.from("session", "");
        builder.maxAge(0);
        return builder.build();
    }

    ResponseCookie responseCookieSafeBothTrue(String token) {
        // ok: java.insecure-cookie
        return ResponseCookie.from("session", token)
                .httpOnly(true)
                .secure(true)
                .path("/")
                .sameSite("Lax")
                .build();
    }

    ResponseCookie responseCookieSafeAssignedFluent(String token) {
        // ok: java.insecure-cookie
        ResponseCookie cookie = ResponseCookie.from("session", token)
                .httpOnly(true)
                .secure(true)
                .build();
        return cookie;
    }

    ResponseCookie responseCookieSafeDynamic(String token, boolean isSecure) {
        // ok: java.insecure-cookie
        return ResponseCookie.from("session", token)
                .secure(isSecure)
                .httpOnly(true)
                .build();
    }

    ResponseCookie responseCookieSafeBuilderVar(String token) {
        // ok: java.insecure-cookie
        ResponseCookie.ResponseCookieBuilder builder = ResponseCookie.from("session", token);
        builder.secure(true);
        builder.httpOnly(true);
        return builder.build();
    }

    ResponseCookie responseCookieBuilderChainedUnsafe(String token) {
        // ruleid: java.insecure-cookie
        var b1 = ResponseCookie.from("s1", token).path("/").secure(true);
        b1.build();
        // ruleid: java.insecure-cookie
        var b2 = ResponseCookie.from("s2", token).path("/").httpOnly(true);
        b2.build();
        // ruleid: java.insecure-cookie
        var b3 = ResponseCookie.from("s3", token).secure(false).httpOnly(true);
        b3.build();
        // ruleid: java.insecure-cookie
        var b4 = ResponseCookie.from("s4", token).secure(true).httpOnly(false);
        b4.build();
        // ruleid: java.insecure-cookie
        var b5 = ResponseCookie.from("s5", token);
        b5.secure(false).httpOnly(true);
        b5.build();
        // ruleid: java.insecure-cookie
        var b6 = ResponseCookie.from("s6", token);
        b6.httpOnly(false).secure(true);
        b6.build();
        // ruleid: java.insecure-cookie
        var b7 = ResponseCookie.from("s7", token).httpOnly(true);
        ResponseCookie c7 = b7.secure(false).build();
        // ruleid: java.insecure-cookie
        var b8 = ResponseCookie.from("s8", token).secure(true);
        ResponseCookie c8 = b8.httpOnly(false).build();
        return c8 != null ? c8 : c7;
    }

    ResponseCookie responseCookieBuilderReturnFalseSecure(String token) {
        // ruleid: java.insecure-cookie
        var b = ResponseCookie.from("s", token).httpOnly(true);
        return b.secure(false).build();
    }

    ResponseCookie responseCookieBuilderReturnFalseHttpOnly(String token) {
        // ruleid: java.insecure-cookie
        var b = ResponseCookie.from("s", token).secure(true);
        return b.httpOnly(false).build();
    }

    ResponseCookie responseCookieBuilderTwoInOneMethod(String token) {
        // ok: java.insecure-cookie
        var safeB = ResponseCookie.from("ok", token).path("/");
        safeB.secure(true).httpOnly(true);
        safeB.build();
        // ruleid: java.insecure-cookie
        var badB = ResponseCookie.from("bad", token).path("/");
        return badB.build();
    }

    ResponseCookie responseCookieBuilderChainedSafe(String token) {
        // ok: java.insecure-cookie
        var b1 = ResponseCookie.from("s1", token).path("/").secure(true).httpOnly(true);
        b1.build();
        // ok: java.insecure-cookie
        var b2 = ResponseCookie.from("s2", token).path("/");
        b2.secure(true).httpOnly(true);
        b2.build();
        // ok: java.insecure-cookie
        var b3 = ResponseCookie.from("s3", token).path("/");
        b3.httpOnly(true).secure(true);
        b3.build();
        // ok: java.insecure-cookie
        var b4 = ResponseCookie.from("s4", token).path("/");
        ResponseCookie c4 = b4.secure(true).httpOnly(true).build();
        // ok: java.insecure-cookie
        var b5 = ResponseCookie.from("s5", token).path("/");
        return b5.secure(true).httpOnly(true).build();
    }

    ResponseCookie responseCookieBuilderChainedSafeDelete() {
        // ok: java.insecure-cookie
        var b1 = ResponseCookie.from("s1", "").maxAge(0);
        b1.path("/");
        b1.build();
        // ok: java.insecure-cookie
        var b2 = ResponseCookie.from("s2", "");
        b2.maxAge(Duration.ZERO).path("/");
        b2.build();
        // ok: java.insecure-cookie
        var b3 = ResponseCookie.from("s3", "");
        ResponseCookie c3 = b3.maxAge(0).build();
        // ok: java.insecure-cookie
        var b4 = ResponseCookie.from("s4", "");
        return b4.maxAge(0).build();
    }

    ResponseCookie responseCookieSafeDeleteZero(String token) {
        // ok: java.insecure-cookie
        return ResponseCookie.from("session", "")
                .path("/")
                .maxAge(0)
                .build();
    }

    ResponseCookie responseCookieSafeDeleteDurationZero() {
        // ok: java.insecure-cookie
        return ResponseCookie.from("session", "")
                .path("/")
                .maxAge(Duration.ZERO)
                .build();
    }

    List<ResponseCookie> responseCookieBuiltInTernaryAndList(boolean prod, String token) {
        ResponseCookie c = prod
                // ok: java.insecure-cookie
                ? ResponseCookie.from("session", token).secure(true).httpOnly(true).build()
                // ruleid: java.insecure-cookie
                : ResponseCookie.from("session", token).secure(false).httpOnly(true).build();
        List<ResponseCookie> list = List.of(
                // ok: java.insecure-cookie
                ResponseCookie.from("a", token).secure(true).httpOnly(true).build(),
                // ruleid: java.insecure-cookie
                ResponseCookie.from("b", token).secure(true).httpOnly(false).build());
        return prod ? List.of(c) : list;
    }

    // -------------------------------------------------------------------------
    // 4. Jakarta REST / JAX-RS NewCookie (jakarta.ws.rs.core & javax.ws.rs.core)
    // -------------------------------------------------------------------------

    NewCookie newCookieOneArg(jakarta.ws.rs.core.Cookie base) {
        // ruleid: java.insecure-cookie
        return new NewCookie(base);
    }

    NewCookie newCookieTwoArg(String token) {
        // ruleid: java.insecure-cookie
        return new NewCookie("session", token);
    }

    NewCookie newCookieFourArg(jakarta.ws.rs.core.Cookie base) {
        // ruleid: java.insecure-cookie
        return new NewCookie(base, "comment", 3600, true);
    }

    NewCookie newCookieSixArg(jakarta.ws.rs.core.Cookie base) {
        // ruleid: java.insecure-cookie
        new NewCookie(base, "c", 3600, null, false, true);
        // ruleid: java.insecure-cookie
        return new NewCookie(base, "c", 3600, null, true, false);
    }

    NewCookie newCookieSevenArgMissingHttpOnly(String token) {
        // 7-arg constructor sets httpOnly=false even when secure=true.
        // ruleid: java.insecure-cookie
        return new NewCookie("session", token, "/", null, "comment", 3600, true);
    }

    NewCookie newCookieEightArgVersionMissingHttpOnly(String token, int version) {
        // 8-arg (..., int version, String comment, int maxAge, boolean secure) sets httpOnly=false.
        // ruleid: java.insecure-cookie
        new NewCookie("session", token, "/", null, 1, "comment", 3600, true);
        // ruleid: java.insecure-cookie
        new NewCookie("session", token, "/", null, version, "comment", 3600, true);
        // ruleid: java.insecure-cookie
        return new NewCookie("session", token, "/", null, jakarta.ws.rs.core.Cookie.DEFAULT_VERSION, "comment", 3600, true);
    }

    NewCookie newCookieSevenArgSameSiteUnsafe(jakarta.ws.rs.core.Cookie base) {
        // Jakarta REST 3.1 7-arg (Cookie, comment, maxAge, expiry, secure, httpOnly, SameSite).
        // ruleid: java.insecure-cookie
        new NewCookie(base, "c", 3600, null, false, true, NewCookie.SameSite.LAX);
        // ruleid: java.insecure-cookie
        return new NewCookie(base, "c", 3600, null, true, false, NewCookie.SameSite.STRICT);
    }

    NewCookie newCookieEightArgSecureFalse(String token) {
        // ruleid: java.insecure-cookie
        return new NewCookie("session", token, "/", null, "comment", 3600, false, true);
    }

    NewCookie newCookieEightArgHttpOnlyFalse(String token) {
        // ruleid: java.insecure-cookie
        return new NewCookie("session", token, "/", null, "comment", 3600, true, false);
    }

    NewCookie newCookieTenArgFlagsFalse(String token) {
        // ruleid: java.insecure-cookie
        new NewCookie("session", token, "/", null, 1, "comment", 3600, new Date(), false, true);
        // ruleid: java.insecure-cookie
        return new NewCookie("session", token, "/", null, 1, "comment", 3600, new Date(), true, false);
    }

    NewCookie newCookieElevenArgFlagsFalse(String token) {
        // ruleid: java.insecure-cookie
        new NewCookie("session", token, "/", null, 1, "comment", 3600, null, false, true, NewCookie.SameSite.LAX);
        // ruleid: java.insecure-cookie
        return new NewCookie("session", token, "/", null, 1, "comment", 3600, null, true, false, NewCookie.SameSite.LAX);
    }

    NewCookie newCookieBuilderMissingHttpOnly(String token) {
        // ruleid: java.insecure-cookie
        return new NewCookie.Builder("session")
                .value(token)
                .path("/")
                .secure(true)
                .build();
    }

    NewCookie newCookieBuilderMissingSecure(String token) {
        // ruleid: java.insecure-cookie
        return new NewCookie.Builder("session")
                .value(token)
                .httpOnly(true)
                .build();
    }

    NewCookie newCookieBuilderExplicitFalse(String token) {
        // ruleid: java.insecure-cookie
        new NewCookie.Builder("s1")
                .value(token)
                .secure(false)
                .httpOnly(true)
                .build();
        // ruleid: java.insecure-cookie
        return new NewCookie.Builder("s2")
                .value(token)
                .secure(true)
                .httpOnly(false)
                .build();
    }

    javax.ws.rs.core.NewCookie javaxNewCookieTwoArg(String token) {
        // ruleid: java.insecure-cookie
        return new javax.ws.rs.core.NewCookie("session", token);
    }

    javax.ws.rs.core.NewCookie javaxNewCookieEightArgHttpOnlyFalse(String token) {
        // ruleid: java.insecure-cookie
        return new javax.ws.rs.core.NewCookie("session", token, "/", null, "comment", 3600, true, false);
    }

    NewCookie newCookieSafeEightArgBothTrue(String token, String comment) {
        // ok: java.insecure-cookie
        new NewCookie("session", token, "/", null, "comment", 3600, true, true);
        // ok: java.insecure-cookie
        return new NewCookie("session", token, "/", null, comment, 3600, true, true);
    }

    jakarta.ws.rs.core.Cookie makeBaseCookie() {
        return new jakarta.ws.rs.core.Cookie("session", "v");
    }

    NewCookie newCookieSafeSevenArgSameSite(jakarta.ws.rs.core.Cookie base, boolean secure, boolean httpOnly) {
        // ok: java.insecure-cookie
        new NewCookie(base, "c", 3600, null, true, true, NewCookie.SameSite.LAX);
        // ok: java.insecure-cookie
        new NewCookie(base, "c", 3600, null, secure, httpOnly, null);
        // ok: java.insecure-cookie
        new NewCookie(makeBaseCookie(), "c", 3600, null, true, true, NewCookie.SameSite.STRICT);
        // ok: java.insecure-cookie
        return new NewCookie(base, "c", 0, null, false, false, NewCookie.SameSite.LAX);
    }

    NewCookie newCookieBuilderVarUnsafe(String token) {
        // ruleid: java.insecure-cookie
        NewCookie.Builder b1 = new NewCookie.Builder("s1");
        b1.value(token);
        b1.secure(true);
        b1.build();
        // ruleid: java.insecure-cookie
        var b2 = new NewCookie.Builder("s2").value(token).httpOnly(true);
        b2.build();
        // ruleid: java.insecure-cookie
        var b3 = new NewCookie.Builder("s3").secure(false).httpOnly(true);
        b3.build();
        // ruleid: java.insecure-cookie
        var b4 = new NewCookie.Builder("s4").secure(true).httpOnly(false);
        b4.build();
        // ruleid: java.insecure-cookie
        var b5 = new NewCookie.Builder("s5").httpOnly(true);
        b5.secure(false);
        b5.build();
        // ruleid: java.insecure-cookie
        var b6 = new NewCookie.Builder("s6").secure(true);
        b6.httpOnly(false);
        b6.build();
        // ruleid: java.insecure-cookie
        var b7 = new NewCookie.Builder("s7");
        b7.secure(false).httpOnly(true);
        b7.build();
        // ruleid: java.insecure-cookie
        var b8 = new NewCookie.Builder("s8");
        b8.httpOnly(false).secure(true);
        b8.build();
        // ruleid: java.insecure-cookie
        var b9 = new NewCookie.Builder("s9").httpOnly(true);
        NewCookie c9 = b9.secure(false).build();
        // ruleid: java.insecure-cookie
        var b10 = new NewCookie.Builder("s10").secure(true);
        NewCookie c10 = b10.httpOnly(false).build();
        return c10 != null ? c10 : c9;
    }

    NewCookie newCookieBuilderVarReturnFalseSecure(String token) {
        // ruleid: java.insecure-cookie
        var b = new NewCookie.Builder("s").value(token).httpOnly(true);
        return b.secure(false).build();
    }

    NewCookie newCookieBuilderVarReturnFalseHttpOnly(String token) {
        // ruleid: java.insecure-cookie
        var b = new NewCookie.Builder("s").value(token).secure(true);
        return b.httpOnly(false).build();
    }

    NewCookie newCookieBuilderVarSafe(String token) {
        // ok: java.insecure-cookie
        var b1 = new NewCookie.Builder("s1").value(token).secure(true).httpOnly(true);
        b1.build();
        // ok: java.insecure-cookie
        var b2 = new NewCookie.Builder("s2").value(token);
        b2.secure(true).httpOnly(true);
        b2.build();
        // ok: java.insecure-cookie
        var b3 = new NewCookie.Builder("s3").value(token);
        b3.httpOnly(true).secure(true);
        b3.build();
        // ok: java.insecure-cookie
        var b4 = new NewCookie.Builder("s4").value(token);
        NewCookie c4 = b4.secure(true).httpOnly(true).build();
        // ok: java.insecure-cookie
        var b5 = new NewCookie.Builder("s5").value(token);
        return b5.secure(true).httpOnly(true).build();
    }

    NewCookie newCookieBuilderVarSafeDelete() {
        // ok: java.insecure-cookie
        var b1 = new NewCookie.Builder("s1").maxAge(0);
        b1.path("/");
        b1.build();
        // ok: java.insecure-cookie
        var b2 = new NewCookie.Builder("s2");
        b2.maxAge(0);
        b2.build();
        // ok: java.insecure-cookie
        var b3 = new NewCookie.Builder("s3");
        b3.maxAge(0).path("/");
        b3.build();
        // ok: java.insecure-cookie
        var b4 = new NewCookie.Builder("s4");
        NewCookie c4 = b4.maxAge(0).build();
        // ok: java.insecure-cookie
        var b5 = new NewCookie.Builder("s5");
        return b5.maxAge(0).build();
    }

    NewCookie newCookieSafeTenArgDynamic(String token, boolean secure) {
        // ok: java.insecure-cookie
        return new NewCookie("session", token, "/", null, 1, "comment", 3600, null, secure, true);
    }

    NewCookie newCookieSafeElevenArgBothTrue(String token) {
        // ok: java.insecure-cookie
        return new NewCookie("session", token, "/", null, 1, "comment", 3600, null, true, true, NewCookie.SameSite.STRICT);
    }

    NewCookie newCookieSafeBuilderBothTrue(String token) {
        // ok: java.insecure-cookie
        return new NewCookie.Builder("session")
                .value(token)
                .path("/")
                .secure(true)
                .httpOnly(true)
                .build();
    }

    NewCookie newCookieSafeDeleteSevenArg() {
        // ok: java.insecure-cookie
        return new NewCookie("session", "", "/", null, null, 0, false);
    }

    NewCookie newCookieSafeDeleteEightArgVersion(int ver) {
        // ok: java.insecure-cookie
        new NewCookie("sid", "", "/", null, 1, null, 0, false);
        // ok: java.insecure-cookie
        new NewCookie("sid", "", "/", null, ver, "comment", 0, false);
        // ok: java.insecure-cookie
        return new NewCookie("sid", "", "/", null, jakarta.ws.rs.core.Cookie.DEFAULT_VERSION, "comment", 0, false);
    }

    List<NewCookie> newCookieBuiltInTernaryAndList(boolean prod, String token) {
        NewCookie c = prod
                // ok: java.insecure-cookie
                ? new NewCookie.Builder("session").value(token).secure(true).httpOnly(true).build()
                // ruleid: java.insecure-cookie
                : new NewCookie.Builder("session").value(token).secure(false).httpOnly(true).build();
        List<NewCookie> list = List.of(
                // ok: java.insecure-cookie
                new NewCookie.Builder("a").value(token).secure(true).httpOnly(true).build(),
                // ruleid: java.insecure-cookie
                new NewCookie.Builder("b").value(token).secure(true).httpOnly(false).build());
        return prod ? List.of(c) : list;
    }

    NewCookie newCookieSafeDeleteBuilder() {
        // ok: java.insecure-cookie
        return new NewCookie.Builder("session")
                .value("")
                .maxAge(0)
                .build();
    }

    // Unrelated look-alike class
    static class CustomCookie {
        CustomCookie(String n, String v) {}
    }

    void unrelatedLookAlike() {
        // ok: java.insecure-cookie
        CustomCookie c = new CustomCookie("name", "val");
    }

    // Known limits
    // Helper method that sets Secure/HttpOnly on a passed Cookie is not followed across calls.
    void harden(Cookie c) {
        c.setSecure(true);
        c.setHttpOnly(true);
    }

    void helperHardensCookieLimit(HttpServletResponse response, String token) {
        // todook: java.insecure-cookie
        Cookie c = new Cookie("session", token);
        harden(c);
        response.addCookie(c);
    }

    // Local boolean constant false is caught via constant propagation.
    void localBooleanFalse(HttpServletResponse response, String token) {
        boolean secure = false;
        // ruleid: java.insecure-cookie
        Cookie c = new Cookie("session", token);
        c.setSecure(secure);
        c.setHttpOnly(true);
        response.addCookie(c);
    }

    // Known limit: a cookie deleted using a named constant defined outside the method (rather than
    // literal 0 or Duration.ZERO) is still reported.
    static final class CookieConstants {
        static int EXPIRED = 0;
    }

    NewCookie externalConstantExpiredLimit() {
        // todook: java.insecure-cookie
        return new NewCookie.Builder("session")
                .path("/")
                .maxAge(CookieConstants.EXPIRED)
                .build();
    }

    // Known limit: a helper method returning false is treated as a dynamic flag.
    boolean insecureFlagHelper() { return false; }

    void helperReturningFalseLimit(HttpServletResponse response, String token) {
        // todoruleid: java.insecure-cookie
        Cookie c = new Cookie("session", token);
        c.setSecure(insecureFlagHelper());
        c.setHttpOnly(true);
        response.addCookie(c);
    }
}

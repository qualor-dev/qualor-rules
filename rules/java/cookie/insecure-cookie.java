package com.acme.cookie;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.core.NewCookie;
import java.time.Duration;
import java.util.Date;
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

    NewCookie newCookieEightArgVersionMissingHttpOnly(String token) {
        // 8-arg (..., int version, String comment, int maxAge, boolean secure) sets httpOnly=false.
        // ruleid: java.insecure-cookie
        return new NewCookie("session", token, "/", null, 1, "comment", 3600, true);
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

    NewCookie newCookieSafeEightArgBothTrue(String token) {
        // ok: java.insecure-cookie
        return new NewCookie("session", token, "/", null, "comment", 3600, true, true);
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

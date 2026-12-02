package com.acme.cors;

import static org.springframework.web.cors.CorsConfiguration.ALL;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import org.springframework.http.HttpHeaders;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.reactive.config.WebFluxConfigurer;
import org.springframework.web.servlet.config.annotation.CorsRegistration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

public class CorsConfigExamples {

    // -------------------------------------------------------------------------
    // Spring CorsConfiguration: wildcard origin / pattern + allowCredentials(true)
    // -------------------------------------------------------------------------

    CorsConfiguration corsConfigPatternBeforeCreds() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOriginPatterns(List.of("*"));
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigCredsBeforePattern() {
        CorsConfiguration cfg = new CorsConfiguration();
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        cfg.setAllowedOriginPatterns(List.of("*"));
        return cfg;
    }

    CorsConfiguration corsConfigAddPatternBeforeCreds() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.addAllowedOriginPattern("*");
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigCredsBeforeAddPattern() {
        CorsConfiguration cfg = new CorsConfiguration();
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        cfg.addAllowedOriginPattern(CorsConfiguration.ALL);
        return cfg;
    }

    CorsConfiguration corsConfigOriginsBeforeCreds() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOrigins(List.of("*"));
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigOriginsMixedArraysAsList() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOrigins(Arrays.asList("https://app.example.com", "*"));
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(Boolean.TRUE);
        return cfg;
    }

    CorsConfiguration corsConfigSingletonListAll() {
        CorsConfiguration cfg = new CorsConfiguration();
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        cfg.setAllowedOriginPatterns(Collections.singletonList(CorsConfiguration.ALL));
        return cfg;
    }

    CorsConfiguration corsConfigAddOriginBeforeCreds() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.addAllowedOrigin("*");
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigCredsBeforeAddOrigin() {
        CorsConfiguration cfg = new CorsConfiguration();
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        cfg.addAllowedOrigin(CorsConfiguration.ALL);
        return cfg;
    }

    CorsConfiguration corsConfigApplyPermitDefaultChained() {
        CorsConfiguration cfg = new CorsConfiguration().applyPermitDefaultValues();
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigApplyPermitDefaultSeparate() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.applyPermitDefaultValues();
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigCredsBeforeApplyPermitDefault() {
        CorsConfiguration cfg = new CorsConfiguration();
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        cfg.applyPermitDefaultValues();
        return cfg;
    }

    CorsConfiguration corsConfigVarInference() {
        var cfg = new CorsConfiguration();
        cfg.setAllowedOriginPatterns(List.of("*"));
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigVarApplyPermitDefault() {
        var cfg = new CorsConfiguration().applyPermitDefaultValues();
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    void corsConfigParam(CorsConfiguration cfg) {
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        cfg.setAllowedOrigins(List.of("*"));
    }

    CorsConfiguration corsConfigStaticImportAll() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOriginPatterns(List.of(ALL));
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigLocalListVariable() {
        CorsConfiguration cfg = new CorsConfiguration();
        List<String> origins = List.of("*");
        cfg.setAllowedOriginPatterns(origins);
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    // Safe CorsConfiguration examples
    CorsConfiguration corsConfigSafeExplicitOrigins() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOrigins(List.of("https://app.example.com"));
        // ok: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigSafeScopedSubdomainPattern() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOriginPatterns(List.of("https://*.example.com"));
        // ok: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigSafeWildcardWithoutCreds() {
        CorsConfiguration cfg = new CorsConfiguration();
        // ok: java.cors-credentials
        cfg.setAllowedOriginPatterns(List.of("*"));
        cfg.setAllowedMethods(List.of("GET", "POST"));
        return cfg;
    }

    CorsConfiguration corsConfigSafeWildcardCredsFalse() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOrigins(List.of("*"));
        // ok: java.cors-credentials
        cfg.setAllowCredentials(false);
        return cfg;
    }

    CorsConfiguration corsConfigSafeApplyPermitDefaultOnly() {
        // ok: java.cors-credentials
        CorsConfiguration cfg = new CorsConfiguration().applyPermitDefaultValues();
        cfg.setMaxAge(3600L);
        return cfg;
    }

    CorsConfiguration corsConfigSafeApplyPermitDefaultOverridden() {
        CorsConfiguration cfg = new CorsConfiguration().applyPermitDefaultValues();
        cfg.setAllowedOrigins(List.of("https://app.example.com"));
        // ok: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigSafeExplicitBeforeApplyPermitDefault() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOriginPatterns(List.of("https://*.example.com"));
        cfg.applyPermitDefaultValues();
        // ok: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigSafeAddOriginBeforeApplyPermitDefault() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.addAllowedOrigin("https://app.example.com");
        cfg.applyPermitDefaultValues();
        // ok: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigSafeAddPatternBeforeApplyPermitDefault() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.addAllowedOriginPattern("https://*.example.com");
        cfg.applyPermitDefaultValues();
        // ok: java.cors-credentials
        cfg.setAllowCredentials(true);
        return cfg;
    }

    CorsConfiguration corsConfigSafeApplyPermitDefaultOverriddenAfterCreds() {
        CorsConfiguration cfg = new CorsConfiguration().applyPermitDefaultValues();
        // ok: java.cors-credentials
        cfg.setAllowCredentials(true);
        cfg.setAllowedOrigins(List.of("https://app.example.com"));
        return cfg;
    }

    CorsConfiguration corsConfigSafeApplyPermitDefaultPatternAfterCreds() {
        CorsConfiguration cfg = new CorsConfiguration().applyPermitDefaultValues();
        // ok: java.cors-credentials
        cfg.setAllowCredentials(true);
        cfg.setAllowedOriginPatterns(List.of("https://*.example.com"));
        return cfg;
    }

    CorsConfiguration corsConfigSafeCredsThenAddOriginBeforeApplyPermitDefault() {
        CorsConfiguration cfg = new CorsConfiguration();
        // ok: java.cors-credentials
        cfg.setAllowCredentials(true);
        cfg.addAllowedOrigin("https://app.example.com");
        cfg.applyPermitDefaultValues();
        return cfg;
    }

    CorsConfiguration corsConfigSafeCredsThenAddPatternBeforeApplyPermitDefault() {
        CorsConfiguration cfg = new CorsConfiguration();
        // ok: java.cors-credentials
        cfg.setAllowCredentials(true);
        cfg.addAllowedOriginPattern("https://*.example.com");
        cfg.applyPermitDefaultValues();
        return cfg;
    }

    // -------------------------------------------------------------------------
    // Spring MVC CorsRegistry / CorsRegistration
    // -------------------------------------------------------------------------

    static class MvcCorsUnsafe implements WebMvcConfigurer {
        @Override
        public void addCorsMappings(CorsRegistry registry) {
            // ruleid: java.cors-credentials
            registry.addMapping("/api/**")
                    .allowedOriginPatterns("*")
                    .allowedMethods("GET", "POST")
                    .allowCredentials(true);

            // ruleid: java.cors-credentials
            registry.addMapping("/v2/**")
                    .allowCredentials(true)
                    .allowedMethods("GET")
                    .allowedOrigins("*");

            // ruleid: java.cors-credentials
            registry.addMapping("/v3/**")
                    .allowedOrigins("https://app.example.com", "*")
                    .allowCredentials(true);

            // ruleid: java.cors-credentials
            registry.addMapping("/v4/**")
                    .allowedOriginPatterns(CorsConfiguration.ALL)
                    .allowCredentials(true);

            // Bare addMapping(...).allowCredentials(true) inherits default "*" origin.
            // ruleid: java.cors-credentials
            registry.addMapping("/v5/**")
                    .allowedMethods("GET", "POST")
                    .allowCredentials(true);

            CorsRegistration reg1 = registry.addMapping("/v6/**");
            reg1.allowedOriginPatterns("*");
            // ruleid: java.cors-credentials
            reg1.allowCredentials(true);

            var reg2 = registry.addMapping("/v7/**");
            // ruleid: java.cors-credentials
            reg2.allowCredentials(true);
            reg2.allowedOrigins("*");

            CorsRegistration reg3 = registry.addMapping("/v8/**");
            reg3.allowedMethods("GET");
            // ruleid: java.cors-credentials
            reg3.allowCredentials(true);

            // Mixed fluent + local-variable CorsRegistration (MVC)
            CorsRegistration regFluent1 = registry.addMapping("/c/**");
            // ruleid: java.cors-credentials
            regFluent1.allowedOriginPatterns("*").allowCredentials(true);

            CorsRegistration regFluent2 = registry.addMapping("/c2/**");
            // ruleid: java.cors-credentials
            regFluent2.allowCredentials(true).allowedOrigins("*");

            var regInitWild = registry.addMapping("/e/**").allowedOriginPatterns("*");
            // ruleid: java.cors-credentials
            regInitWild.allowCredentials(true);

            var regInitBare = registry.addMapping("/f/**").allowedMethods("GET");
            // ruleid: java.cors-credentials
            regInitBare.allowCredentials(true);
        }

        void mvcRegParam(CorsRegistration reg) {
            reg.allowedOrigins("*");
            // ruleid: java.cors-credentials
            reg.allowCredentials(true);
        }
    }

    static class MvcCorsSafe implements WebMvcConfigurer {
        @Override
        public void addCorsMappings(CorsRegistry registry) {
            // ok: java.cors-credentials
            registry.addMapping("/api/**")
                    .allowedOrigins("https://app.example.com")
                    .allowCredentials(true);

            // ok: java.cors-credentials
            registry.addMapping("/sub/**")
                    .allowedOriginPatterns("https://*.example.com")
                    .allowCredentials(true);

            // ok: java.cors-credentials
            registry.addMapping("/pub/**")
                    .allowedOrigins("*")
                    .allowedMethods("GET");

            // ok: java.cors-credentials
            registry.addMapping("/pub2/**")
                    .allowedOriginPatterns("*")
                    .allowCredentials(false);

            // ok: java.cors-credentials
            registry.addMapping("/rev-safe/**")
                    .allowCredentials(true)
                    .allowedOrigins("https://app.example.com");

            // ok: java.cors-credentials
            registry.addMapping("/rev-safe2/**")
                    .allowCredentials(true)
                    .allowedOriginPatterns("https://*.example.com");

            CorsRegistration reg = registry.addMapping("/var/**");
            reg.allowedOrigins("https://app.example.com");
            // ok: java.cors-credentials
            reg.allowCredentials(true);

            CorsRegistration regPat = registry.addMapping("/var-pat/**");
            regPat.allowedOriginPatterns("https://*.example.com");
            // ok: java.cors-credentials
            regPat.allowCredentials(true);

            CorsRegistration regAfter = registry.addMapping("/var-after/**");
            // ok: java.cors-credentials
            regAfter.allowCredentials(true);
            regAfter.allowedOrigins("https://app.example.com");

            CorsRegistration regAfterPat = registry.addMapping("/var-after-pat/**");
            // ok: java.cors-credentials
            regAfterPat.allowCredentials(true);
            regAfterPat.allowedOriginPatterns("https://*.example.com");

            // ok: java.cors-credentials
            CorsRegistration reg2 = registry.addMapping("/var2/**")
                    .allowCredentials(true);
            reg2.allowedOriginPatterns("https://*.example.com");

            // ok: java.cors-credentials
            CorsRegistration reg3 = registry.addMapping("/var3/**")
                    .allowCredentials(true);
            reg3.allowedOrigins("https://app.example.com");

            // Safe mixed fluent + local-variable CorsRegistration (MVC)
            CorsRegistration regInitSafe = registry.addMapping("/d/**")
                    .allowedOrigins("https://app.example.com");
            // ok: java.cors-credentials
            regInitSafe.allowCredentials(true);

            CorsRegistration regInitPatSafe = registry.addMapping("/d2/**")
                    .allowedOriginPatterns("https://*.example.com");
            // ok: java.cors-credentials
            regInitPatSafe.allowCredentials(true);

            CorsRegistration regFluentSafeAfter = registry.addMapping("/d3/**");
            // ok: java.cors-credentials
            regFluentSafeAfter.allowCredentials(true).allowedOrigins("https://app.example.com").allowedMethods("GET");

            CorsRegistration regFluentSafeBefore = registry.addMapping("/d4/**");
            // ok: java.cors-credentials
            regFluentSafeBefore.allowedOrigins("https://app.example.com").allowCredentials(true);

            var regFluentSafePat = registry.addMapping("/d5/**");
            // ok: java.cors-credentials
            regFluentSafePat.allowedOriginPatterns("https://*.example.com").allowCredentials(true);

            var regFluentSafePatAfter = registry.addMapping("/d6/**");
            // ok: java.cors-credentials
            regFluentSafePatAfter.allowCredentials(true).allowedOriginPatterns("https://*.example.com").allowedMethods("GET");
        }
    }

    // -------------------------------------------------------------------------
    // Spring WebFlux CorsRegistry
    // -------------------------------------------------------------------------

    static class WebFluxCorsConfig implements WebFluxConfigurer {
        @Override
        public void addCorsMappings(org.springframework.web.reactive.config.CorsRegistry registry) {
            // ruleid: java.cors-credentials
            registry.addMapping("/reactive/**")
                    .allowedOriginPatterns("*")
                    .allowCredentials(true);

            // ruleid: java.cors-credentials
            registry.addMapping("/reactive2/**")
                    .allowCredentials(true)
                    .allowedOrigins("*");

            // ruleid: java.cors-credentials
            registry.addMapping("/reactive-bare/**")
                    .allowCredentials(true);

            var wfReg = registry.addMapping("/reactive-var/**");
            wfReg.allowedOriginPatterns("*");
            // ruleid: java.cors-credentials
            wfReg.allowCredentials(true);

            org.springframework.web.reactive.config.CorsRegistration wfFluent = registry.addMapping("/wc/**");
            // ruleid: java.cors-credentials
            wfFluent.allowedOriginPatterns("*").allowCredentials(true);

            var wfInitWild = registry.addMapping("/we/**").allowedOrigins("*");
            // ruleid: java.cors-credentials
            wfInitWild.allowCredentials(true);

            var wfInitBare = registry.addMapping("/wf/**").allowedMethods("GET");
            // ruleid: java.cors-credentials
            wfInitBare.allowCredentials(true);

            // ok: java.cors-credentials
            registry.addMapping("/reactive-safe/**")
                    .allowedOriginPatterns("https://*.example.com")
                    .allowCredentials(true);

            org.springframework.web.reactive.config.CorsRegistration wfInitSafe = registry.addMapping("/wd/**")
                    .allowedOriginPatterns("https://*.example.com");
            // ok: java.cors-credentials
            wfInitSafe.allowCredentials(true);
        }

        void webFluxRegParam(org.springframework.web.reactive.config.CorsRegistration reg) {
            // ruleid: java.cors-credentials
            reg.allowCredentials(true);
            reg.allowedOrigins("*");
        }
    }

    // -------------------------------------------------------------------------
    // Spring @CrossOrigin annotation
    // -------------------------------------------------------------------------

    @RestController
    // ruleid: java.cors-credentials
    @CrossOrigin(allowCredentials = "true")
    static class CrossOriginBareCreds {
        @GetMapping("/a")
        String a() { return "a"; }
    }

    @RestController
    static class CrossOriginMethods {
        // ruleid: java.cors-credentials
        @CrossOrigin(allowCredentials = "true", maxAge = 3600)
        @GetMapping("/b")
        String b() { return "b"; }

        // ruleid: java.cors-credentials
        @CrossOrigin(origins = "*", allowCredentials = "true")
        @GetMapping("/c")
        String c() { return "c"; }

        // ruleid: java.cors-credentials
        @CrossOrigin(origins = {"*"}, allowCredentials = "true")
        @GetMapping("/d")
        String d() { return "d"; }

        // ruleid: java.cors-credentials
        @CrossOrigin(origins = {"https://app.example.com", "*"}, allowCredentials = "true")
        @GetMapping("/e")
        String e() { return "e"; }

        // ruleid: java.cors-credentials
        @CrossOrigin(originPatterns = "*", allowCredentials = "true")
        @GetMapping("/f")
        String f() { return "f"; }

        // ruleid: java.cors-credentials
        @CrossOrigin(originPatterns = {"https://app.example.com", "*"}, allowCredentials = "true")
        @GetMapping("/g")
        String g() { return "g"; }

        // ruleid: java.cors-credentials
        @CrossOrigin(value = "*", allowCredentials = "true")
        @GetMapping("/h")
        String h() { return "h"; }

        // ruleid: java.cors-credentials
        @CrossOrigin(value = {"*"}, allowCredentials = "true")
        @GetMapping("/i")
        String i() { return "i"; }

        // ruleid: java.cors-credentials
        @CrossOrigin(origins = CorsConfiguration.ALL, allowCredentials = "true")
        @GetMapping("/j")
        String j() { return "j"; }

        // ruleid: java.cors-credentials
        @CrossOrigin(origins = ALL, allowCredentials = "true")
        @GetMapping("/k")
        String k() { return "k"; }

        // ruleid: java.cors-credentials
        @CrossOrigin(origins = {}, allowCredentials = "true")
        @GetMapping("/l")
        String l() { return "l"; }

        // Safe @CrossOrigin usages
        // ok: java.cors-credentials
        @CrossOrigin(origins = {}, originPatterns = "https://*.example.com", allowCredentials = "true")
        @GetMapping("/ok0")
        String ok0() { return "ok"; }
        // ok: java.cors-credentials
        @CrossOrigin
        @GetMapping("/ok1")
        String ok1() { return "ok"; }

        // ok: java.cors-credentials
        @CrossOrigin("*")
        @GetMapping("/ok2")
        String ok2() { return "ok"; }

        // ok: java.cors-credentials
        @CrossOrigin(origins = "*")
        @GetMapping("/ok3")
        String ok3() { return "ok"; }

        // ok: java.cors-credentials
        @CrossOrigin(origins = "*", allowCredentials = "false")
        @GetMapping("/ok4")
        String ok4() { return "ok"; }

        // ok: java.cors-credentials
        @CrossOrigin(origins = "https://app.example.com", allowCredentials = "true")
        @GetMapping("/ok5")
        String ok5() { return "ok"; }

        // ok: java.cors-credentials
        @CrossOrigin(origins = {"https://a.example.com", "https://b.example.com"}, allowCredentials = "true")
        @GetMapping("/ok6")
        String ok6() { return "ok"; }

        // ok: java.cors-credentials
        @CrossOrigin(originPatterns = "https://*.example.com", allowCredentials = "true")
        @GetMapping("/ok7")
        String ok7() { return "ok"; }

        // ok: java.cors-credentials
        @CrossOrigin(value = "https://app.example.com", allowCredentials = "true")
        @GetMapping("/ok8")
        String ok8() { return "ok"; }
    }

    // -------------------------------------------------------------------------
    // Manual Servlet / Spring HttpHeaders
    // -------------------------------------------------------------------------

    private static final Set<String> ALLOWED_ORIGINS = Set.of("https://app.example.com");

    void manualWildcardBeforeCreds(HttpServletResponse response) {
        response.setHeader("Access-Control-Allow-Origin", "*");
        // ruleid: java.cors-credentials
        response.setHeader("Access-Control-Allow-Credentials", "true");
    }

    void manualCredsBeforeWildcard(HttpServletResponse response) {
        // ruleid: java.cors-credentials
        response.addHeader("access-control-allow-credentials", "true");
        response.addHeader("access-control-allow-origin", "*");
    }

    void manualHttpHeadersConstants(HttpServletResponse response) {
        response.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "*");
        // ruleid: java.cors-credentials
        response.setHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
    }

    void manualMixedSetAndAddHeader(HttpServletResponse response) {
        response.setHeader("Access-Control-Allow-Origin", "*");
        // ruleid: java.cors-credentials
        response.addHeader("Access-Control-Allow-Credentials", "true");
    }

    void springHttpHeadersGenericSetAdd(HttpServletRequest request, HttpHeaders headers) {
        headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "*");
        // ruleid: java.cors-credentials
        headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true");
    }

    void springHttpHeadersGenericAddReflected(HttpServletRequest request, HttpHeaders headers) {
        headers.add("Access-Control-Allow-Origin", request.getHeader("Origin"));
        // ruleid: java.cors-credentials
        headers.add("Access-Control-Allow-Credentials", "true");
    }

    void manualReflectedOriginInline(HttpServletRequest request, HttpServletResponse response) {
        response.setHeader("Access-Control-Allow-Origin", request.getHeader("Origin"));
        // ruleid: java.cors-credentials
        response.setHeader("Access-Control-Allow-Credentials", "true");
    }

    void manualReflectedOriginInlineReversed(HttpServletRequest request, HttpServletResponse response) {
        // ruleid: java.cors-credentials
        response.setHeader("Access-Control-Allow-Credentials", "true");
        response.setHeader("Access-Control-Allow-Origin", request.getHeader("Origin"));
    }

    void manualReflectedOriginVarNoIf(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        response.setHeader("Access-Control-Allow-Origin", origin);
        // ruleid: java.cors-credentials
        response.setHeader("Access-Control-Allow-Credentials", "true");
    }

    void manualReflectedOriginVarNoIfReversed(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        // ruleid: java.cors-credentials
        response.setHeader("Access-Control-Allow-Credentials", "true");
        response.setHeader("Access-Control-Allow-Origin", origin);
    }

    void manualReflectedOriginVariable(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            response.setHeader("Access-Control-Allow-Origin", origin);
            // ruleid: java.cors-credentials
            response.setHeader("Access-Control-Allow-Credentials", "true");
        }
    }

    void manualReflectedOriginVariableReversed(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            // ruleid: java.cors-credentials
            response.setHeader("Access-Control-Allow-Credentials", "true");
            response.setHeader("Access-Control-Allow-Origin", origin);
        }
    }

    void springHttpHeadersSetters(HttpHeaders headers) {
        headers.setAccessControlAllowOrigin("*");
        // ruleid: java.cors-credentials
        headers.setAccessControlAllowCredentials(true);
    }

    void springHttpHeadersSettersReversed(HttpHeaders headers) {
        // ruleid: java.cors-credentials
        headers.setAccessControlAllowCredentials(true);
        headers.setAccessControlAllowOrigin("*");
    }

    void springHttpHeadersReflectedInline(HttpServletRequest request, HttpHeaders headers) {
        headers.setAccessControlAllowOrigin(request.getHeader("Origin"));
        // ruleid: java.cors-credentials
        headers.setAccessControlAllowCredentials(true);
    }

    void springHttpHeadersReflected(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader(HttpHeaders.ORIGIN);
        headers.setAccessControlAllowOrigin(origin);
        // ruleid: java.cors-credentials
        headers.setAccessControlAllowCredentials(true);
    }

    void springHttpHeadersReflectedInlineReversed(HttpServletRequest request, HttpHeaders headers) {
        // ruleid: java.cors-credentials
        headers.setAccessControlAllowCredentials(true);
        headers.setAccessControlAllowOrigin(request.getHeader("Origin"));
    }

    void springHttpHeadersReflectedVarReversed(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        // ruleid: java.cors-credentials
        headers.setAccessControlAllowCredentials(true);
        headers.setAccessControlAllowOrigin(origin);
    }

    void springHttpHeadersReflectedNullCheck(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            headers.setAccessControlAllowOrigin(origin);
            // ruleid: java.cors-credentials
            headers.setAccessControlAllowCredentials(true);
        }
    }

    void springHttpHeadersReflectedNullCheckReversed(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            // ruleid: java.cors-credentials
            headers.setAccessControlAllowCredentials(true);
            headers.setAccessControlAllowOrigin(origin);
        }
    }

    // Safe manual headers
    void manualSafeExplicitOrigin(HttpServletResponse response) {
        response.setHeader("Access-Control-Allow-Origin", "https://app.example.com");
        // ok: java.cors-credentials
        response.setHeader("Access-Control-Allow-Credentials", "true");
    }

    void manualSafeWildcardNoCreds(HttpServletResponse response) {
        // ok: java.cors-credentials
        response.setHeader("Access-Control-Allow-Origin", "*");
    }

    void manualSafeAllowListChecked(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (origin != null && ALLOWED_ORIGINS.contains(origin)) {
            response.setHeader("Access-Control-Allow-Origin", origin);
            // ok: java.cors-credentials
            response.setHeader("Access-Control-Allow-Credentials", "true");
        }
    }

    void manualSafeAllowListNestedIf(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            if (ALLOWED_ORIGINS.contains(origin)) {
                response.setHeader("Access-Control-Allow-Origin", origin);
                // ok: java.cors-credentials
                response.setHeader("Access-Control-Allow-Credentials", "true");
            }
        }
    }

    void manualSafeAllowListEarlyReturn(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            if (!ALLOWED_ORIGINS.contains(origin)) {
                return;
            }
            response.setHeader("Access-Control-Allow-Origin", origin);
            // ok: java.cors-credentials
            response.setHeader("Access-Control-Allow-Credentials", "true");
        }
    }

    boolean manualSafeAllowListEarlyReturnValue(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            if (!ALLOWED_ORIGINS.contains(origin)) {
                return false;
            }
            response.setHeader("Access-Control-Allow-Origin", origin);
            // ok: java.cors-credentials
            response.setHeader("Access-Control-Allow-Credentials", "true");
        }
        return true;
    }

    void manualSafeAllowListNullCheckThrow(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            if (!ALLOWED_ORIGINS.contains(origin)) {
                throw new IllegalArgumentException("forbidden origin");
            }
            response.setHeader("Access-Control-Allow-Origin", origin);
            // ok: java.cors-credentials
            response.setHeader("Access-Control-Allow-Credentials", "true");
        }
    }

    void manualSafeTopLevelEarlyReturn(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (!ALLOWED_ORIGINS.contains(origin)) {
            return;
        }
        response.setHeader("Access-Control-Allow-Origin", origin);
        // ok: java.cors-credentials
        response.setHeader("Access-Control-Allow-Credentials", "true");
    }

    boolean manualSafeTopLevelEarlyReturnValue(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (!ALLOWED_ORIGINS.contains(origin)) {
            return false;
        }
        response.setHeader("Access-Control-Allow-Origin", origin);
        // ok: java.cors-credentials
        response.setHeader("Access-Control-Allow-Credentials", "true");
        return true;
    }

    void manualSafeTopLevelThrow(HttpServletRequest request, HttpServletResponse response) {
        String origin = request.getHeader("Origin");
        if (!ALLOWED_ORIGINS.contains(origin)) {
            throw new IllegalArgumentException("forbidden origin");
        }
        response.setHeader("Access-Control-Allow-Origin", origin);
        // ok: java.cors-credentials
        response.setHeader("Access-Control-Allow-Credentials", "true");
    }

    void springHttpHeadersSafe(HttpHeaders headers) {
        headers.setAccessControlAllowOrigin("https://app.example.com");
        // ok: java.cors-credentials
        headers.setAccessControlAllowCredentials(true);
    }

    void springHttpHeadersSafeGenericExplicit(HttpHeaders headers) {
        headers.set("Access-Control-Allow-Origin", "https://app.example.com");
        // ok: java.cors-credentials
        headers.set("Access-Control-Allow-Credentials", "true");
    }

    void springHttpHeadersSafeAllowList(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        if (ALLOWED_ORIGINS.contains(origin)) {
            headers.setAccessControlAllowOrigin(origin);
            // ok: java.cors-credentials
            headers.setAccessControlAllowCredentials(true);
        }
    }

    void springHttpHeadersSafeTopLevelGuards(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        if (!ALLOWED_ORIGINS.contains(origin)) {
            return;
        }
        headers.setAccessControlAllowOrigin(origin);
        // ok: java.cors-credentials
        headers.setAccessControlAllowCredentials(true);
    }

    boolean springHttpHeadersSafeTopLevelReturnValue(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        if (!ALLOWED_ORIGINS.contains(origin)) {
            return false;
        }
        headers.setAccessControlAllowOrigin(origin);
        // ok: java.cors-credentials
        headers.setAccessControlAllowCredentials(true);
        return true;
    }

    void springHttpHeadersSafeTopLevelThrow(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        if (!ALLOWED_ORIGINS.contains(origin)) {
            throw new IllegalArgumentException("forbidden origin");
        }
        headers.setAccessControlAllowOrigin(origin);
        // ok: java.cors-credentials
        headers.setAccessControlAllowCredentials(true);
    }

    void springHttpHeadersSafeNullCheckNestedIf(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            if (ALLOWED_ORIGINS.contains(origin)) {
                headers.setAccessControlAllowOrigin(origin);
                // ok: java.cors-credentials
                headers.setAccessControlAllowCredentials(true);
            }
        }
    }

    void springHttpHeadersSafeNullCheckReturn(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            if (!ALLOWED_ORIGINS.contains(origin)) {
                return;
            }
            headers.setAccessControlAllowOrigin(origin);
            // ok: java.cors-credentials
            headers.setAccessControlAllowCredentials(true);
        }
    }

    boolean springHttpHeadersSafeNullCheckReturnValue(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            if (!ALLOWED_ORIGINS.contains(origin)) {
                return false;
            }
            headers.setAccessControlAllowOrigin(origin);
            // ok: java.cors-credentials
            headers.setAccessControlAllowCredentials(true);
        }
        return true;
    }

    void springHttpHeadersSafeNullCheckThrow(HttpServletRequest request, HttpHeaders headers) {
        String origin = request.getHeader("Origin");
        if (origin != null) {
            if (!ALLOWED_ORIGINS.contains(origin)) {
                throw new IllegalArgumentException("forbidden origin");
            }
            headers.setAccessControlAllowOrigin(origin);
            // ok: java.cors-credentials
            headers.setAccessControlAllowCredentials(true);
        }
    }

    // Unrelated look-alike class
    static class CustomPolicy {
        CustomPolicy allowedOrigins(String... o) { return this; }
        CustomPolicy allowCredentials(boolean b) { return this; }
    }

    void unrelatedLookAlike() {
        CustomPolicy p = new CustomPolicy();
        // ok: java.cors-credentials
        p.allowedOrigins("*").allowCredentials(true);
    }

    // Known limits
    // Helper returning CorsConfiguration with wildcard is not followed across methods.
    CorsConfiguration wildcardHelper() {
        CorsConfiguration c = new CorsConfiguration();
        c.setAllowedOriginPatterns(List.of("*"));
        return c;
    }

    void helperLimit() {
        CorsConfiguration cfg = wildcardHelper();
        // todoruleid: java.cors-credentials
        cfg.setAllowCredentials(true);
    }

    // Local boolean constant true is caught via constant propagation.
    void booleanVarTrue() {
        boolean creds = true;
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOriginPatterns(List.of("*"));
        // ruleid: java.cors-credentials
        cfg.setAllowCredentials(creds);
    }

    // Known limit: a helper method returning true is not followed into setAllowCredentials.
    boolean credsHelper() { return true; }

    void helperBooleanLimit() {
        CorsConfiguration cfg = new CorsConfiguration();
        cfg.setAllowedOriginPatterns(List.of("*"));
        // todoruleid: java.cors-credentials
        cfg.setAllowCredentials(credsHelper());
    }
}

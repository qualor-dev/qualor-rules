package com.acme.security;

import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity.CsrfSpec;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.csrf.CookieServerCsrfTokenRepository;

public class CsrfConfigExamples {

    // -------------------------------------------------------------------------
    // Spring Security Servlet (HttpSecurity): unsafe CSRF disabling
    // -------------------------------------------------------------------------

    SecurityFilterChain servletMethodRefAbstract(HttpSecurity http) throws Exception {
        // ruleid: java.csrf-disabled
        http.csrf(AbstractHttpConfigurer::disable);
        return http.build();
    }

    SecurityFilterChain servletMethodRefCsrfConfigurer(HttpSecurity http) throws Exception {
        // ruleid: java.csrf-disabled
        http.csrf(CsrfConfigurer::disable);
        return http.build();
    }

    SecurityFilterChain servletMethodRefChained(HttpSecurity http) throws Exception {
        return http
                .cors(Customizer.withDefaults())
                // ruleid: java.csrf-disabled
                .csrf(AbstractHttpConfigurer::disable)
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .build();
    }

    SecurityFilterChain servletExpressionLambda(HttpSecurity http) throws Exception {
        // ruleid: java.csrf-disabled
        http.csrf(csrf -> csrf.disable());
        return http.build();
    }

    SecurityFilterChain servletTypedLambda(HttpSecurity http) throws Exception {
        // ruleid: java.csrf-disabled
        http.csrf((CsrfConfigurer<HttpSecurity> c) -> c.disable());
        return http.build();
    }

    SecurityFilterChain servletTypedBlockLambda(HttpSecurity http) throws Exception {
        // ruleid: java.csrf-disabled
        http.csrf((CsrfConfigurer<HttpSecurity> c) -> {
            c.disable();
        });
        return http.build();
    }

    SecurityFilterChain servletBlockLambda(HttpSecurity http) throws Exception {
        // ruleid: java.csrf-disabled
        http.csrf(c -> {
            System.out.println("disabling csrf");
            c.disable();
        });
        return http.build();
    }

    SecurityFilterChain servletChainedLambda(HttpSecurity http) throws Exception {
        return http
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                // ruleid: java.csrf-disabled
                .csrf(c -> c.disable())
                .build();
    }

    SecurityFilterChain servletLegacyDirect(HttpSecurity http) throws Exception {
        // ruleid: java.csrf-disabled
        http.csrf().disable();
        return http.build();
    }

    SecurityFilterChain servletLegacyChained(HttpSecurity http) throws Exception {
        // ruleid: java.csrf-disabled
        http.cors().and().csrf().disable().authorizeRequests().anyRequest().authenticated();
        return http.build();
    }

    SecurityFilterChain servletLegacyVariable(HttpSecurity http) throws Exception {
        CsrfConfigurer<HttpSecurity> csrf = http.csrf();
        // ruleid: java.csrf-disabled
        csrf.disable();
        return http.build();
    }

    SecurityFilterChain servletLegacyVarVariable(HttpSecurity http) throws Exception {
        var csrf = http.csrf();
        // ruleid: java.csrf-disabled
        csrf.disable();
        return http.build();
    }

    void servletHelperParam(CsrfConfigurer<HttpSecurity> csrf) {
        // ruleid: java.csrf-disabled
        csrf.disable();
    }

    // -------------------------------------------------------------------------
    // Spring Security WebFlux (ServerHttpSecurity): unsafe CSRF disabling
    // -------------------------------------------------------------------------

    SecurityWebFilterChain webFluxMethodRefQualified(ServerHttpSecurity http) {
        // ruleid: java.csrf-disabled
        http.csrf(ServerHttpSecurity.CsrfSpec::disable);
        return http.build();
    }

    SecurityWebFilterChain webFluxMethodRefImported(ServerHttpSecurity http) {
        // ruleid: java.csrf-disabled
        http.csrf(CsrfSpec::disable);
        return http.build();
    }

    SecurityWebFilterChain webFluxMethodRefChained(ServerHttpSecurity http) {
        return http
                .cors(Customizer.withDefaults())
                // ruleid: java.csrf-disabled
                .csrf(ServerHttpSecurity.CsrfSpec::disable)
                .authorizeExchange(ex -> ex.anyExchange().authenticated())
                .build();
    }

    SecurityWebFilterChain webFluxExpressionLambda(ServerHttpSecurity http) {
        // ruleid: java.csrf-disabled
        http.csrf(csrf -> csrf.disable());
        return http.build();
    }

    SecurityWebFilterChain webFluxTypedLambda(ServerHttpSecurity http) {
        // ruleid: java.csrf-disabled
        http.csrf((ServerHttpSecurity.CsrfSpec c) -> c.disable());
        return http.build();
    }

    SecurityWebFilterChain webFluxTypedBlockLambda(ServerHttpSecurity http) {
        // ruleid: java.csrf-disabled
        http.csrf((ServerHttpSecurity.CsrfSpec c) -> {
            c.disable();
        });
        return http.build();
    }

    SecurityWebFilterChain webFluxBlockLambda(ServerHttpSecurity http) {
        // ruleid: java.csrf-disabled
        http.csrf(csrf -> {
            System.out.println("disabling csrf");
            csrf.disable();
        });
        return http.build();
    }

    SecurityWebFilterChain webFluxLegacyDirect(ServerHttpSecurity http) {
        // ruleid: java.csrf-disabled
        http.csrf().disable();
        return http.build();
    }

    SecurityWebFilterChain webFluxLegacyChained(ServerHttpSecurity http) {
        // ruleid: java.csrf-disabled
        http.cors().and().csrf().disable().authorizeExchange().anyExchange().authenticated();
        return http.build();
    }

    SecurityWebFilterChain webFluxLegacyVariable(ServerHttpSecurity http) {
        ServerHttpSecurity.CsrfSpec csrf = http.csrf();
        // ruleid: java.csrf-disabled
        csrf.disable();
        return http.build();
    }

    SecurityWebFilterChain webFluxLegacyVarVariable(ServerHttpSecurity http) {
        var csrf = http.csrf();
        // ruleid: java.csrf-disabled
        csrf.disable();
        return http.build();
    }

    void webFluxHelperParam(ServerHttpSecurity.CsrfSpec csrf) {
        // ruleid: java.csrf-disabled
        csrf.disable();
    }

    // -------------------------------------------------------------------------
    // Safe configurations (ok:)
    // -------------------------------------------------------------------------

    SecurityFilterChain servletSafeDefault(HttpSecurity http) throws Exception {
        // ok: java.csrf-disabled
        return http
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .build();
    }

    SecurityFilterChain servletSafeWithDefaults(HttpSecurity http) throws Exception {
        // ok: java.csrf-disabled
        http.csrf(Customizer.withDefaults());
        return http.build();
    }

    SecurityFilterChain servletSafeCookieRepo(HttpSecurity http) throws Exception {
        // ok: java.csrf-disabled
        http.csrf(csrf -> csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()));
        return http.build();
    }

    SecurityFilterChain servletSafeIgnoringMatchers(HttpSecurity http) throws Exception {
        // ok: java.csrf-disabled
        http.csrf(csrf -> csrf.ignoringRequestMatchers("/api/webhooks/**"));
        return http.build();
    }

    SecurityFilterChain servletSafeLegacyIgnoringAntMatchers(HttpSecurity http) throws Exception {
        // ok: java.csrf-disabled
        http.csrf().ignoringAntMatchers("/api/webhooks/**");
        return http.build();
    }

    SecurityFilterChain servletSafeOtherConfigurersDisabled(HttpSecurity http) throws Exception {
        // ok: java.csrf-disabled
        http.httpBasic(AbstractHttpConfigurer::disable)
                .formLogin(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .cors(AbstractHttpConfigurer::disable);
        return http.build();
    }

    SecurityFilterChain servletSafeLegacyCsrfThenOtherDisable(HttpSecurity http) throws Exception {
        // ok: java.csrf-disabled
        http.csrf()
                .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                .and()
                .formLogin().disable();
        return http.build();
    }

    SecurityWebFilterChain webFluxSafeWithDefaults(ServerHttpSecurity http) {
        // ok: java.csrf-disabled
        http.csrf(Customizer.withDefaults());
        return http.build();
    }

    SecurityWebFilterChain webFluxSafeCookieRepo(ServerHttpSecurity http) {
        // ok: java.csrf-disabled
        http.csrf(csrf -> csrf.csrfTokenRepository(CookieServerCsrfTokenRepository.withHttpOnlyFalse()));
        return http.build();
    }

    SecurityWebFilterChain webFluxSafeOtherSpecsDisabled(ServerHttpSecurity http) {
        // ok: java.csrf-disabled
        http.httpBasic(ServerHttpSecurity.HttpBasicSpec::disable)
                .formLogin(ServerHttpSecurity.FormLoginSpec::disable);
        return http.build();
    }

    SecurityWebFilterChain webFluxSafeLegacyCsrfThenOtherDisable(ServerHttpSecurity http) {
        // ok: java.csrf-disabled
        http.csrf()
                .csrfTokenRepository(CookieServerCsrfTokenRepository.withHttpOnlyFalse())
                .and()
                .httpBasic().disable();
        return http.build();
    }

    // Unrelated look-alike class
    static class CustomSecurityBuilder {
        static class CustomCsrf {
            void disable() {}
        }
        CustomCsrf csrf() { return new CustomCsrf(); }
        CustomSecurityBuilder csrf(java.util.function.Consumer<CustomCsrf> c) { return this; }
    }

    void unrelatedLookAlike() {
        CustomSecurityBuilder b = new CustomSecurityBuilder();
        // ok: java.csrf-disabled
        b.csrf().disable();
        // ok: java.csrf-disabled
        b.csrf(c -> c.disable());
    }

    // Known limits: customizer lambda or helper stored in a variable or returned by a method is not followed.
    SecurityFilterChain customizerVariableLimit(HttpSecurity http) throws Exception {
        Customizer<CsrfConfigurer<HttpSecurity>> disableCsrf = AbstractHttpConfigurer::disable;
        // todoruleid: java.csrf-disabled
        http.csrf(disableCsrf);
        return http.build();
    }
}

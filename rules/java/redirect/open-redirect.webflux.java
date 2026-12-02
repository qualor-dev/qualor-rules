package com.acme.login.webflux;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.RequestPath;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

// Spring WebFlux annotated controllers and ServerHttpResponse redirect sinks.
@RestController
class ReactiveRedirectController {
    private static final String SITE = "https://app.example.com";
    private static final Map<String, String> TARGETS = Map.of("home", "/", "orders", "/orders");

    static class FakeRedirect {
        FakeRedirect location(URI u) { return this; }
        FakeRedirect header(String name, String val) { return this; }
        void setLocation(URI u) {}
        FakeRedirect getHeaders() { return this; }
    }

    @GetMapping("/reactive/go/{target}")
    Mono<Void> redirectResponse(
            @PathVariable String target,
            @RequestParam String next,
            @RequestHeader("X-Return") String returnUrl,
            @CookieValue("back") String back,
            @RequestParam long id,
            ServerHttpResponse response,
            ServerWebExchange exchange,
            ServerHttpRequest request) {
        response.setStatusCode(HttpStatus.FOUND);
        // ruleid: java.open-redirect
        response.getHeaders().setLocation(URI.create(next));
        // ruleid: java.open-redirect
        response.getHeaders().set(HttpHeaders.LOCATION, returnUrl);
        // ruleid: java.open-redirect
        response.getHeaders().add(HttpHeaders.LOCATION, back);
        // ruleid: java.open-redirect
        response.getHeaders().set("Location", target);
        // ruleid: java.open-redirect
        response.getHeaders().add("location", request.getQueryParams().getFirst("url"));
        // ruleid: java.open-redirect
        exchange.getResponse().getHeaders().setLocation(URI.create(exchange.getRequest().getHeaders().getFirst("Referer")));
        // ruleid: java.open-redirect
        exchange.getResponse().getHeaders().set(HttpHeaders.LOCATION, next);
        // ruleid: java.open-redirect
        exchange.getResponse().getHeaders().add(HttpHeaders.LOCATION, next);
        // ruleid: java.open-redirect
        exchange.getResponse().getHeaders().set("Location", next);
        // ruleid: java.open-redirect
        exchange.getResponse().getHeaders().add("location", next);
        var req = exchange.getRequest();
        var resp = exchange.getResponse();
        // ruleid: java.open-redirect
        resp.getHeaders().setLocation(URI.create(req.getQueryParams().getFirst("next")));
        // ruleid: java.open-redirect
        resp.getHeaders().set(HttpHeaders.LOCATION, next);
        // ruleid: java.open-redirect
        resp.getHeaders().add(HttpHeaders.LOCATION, next);
        // ruleid: java.open-redirect
        resp.getHeaders().set("Location", next);
        // ruleid: java.open-redirect
        resp.getHeaders().add("location", next);
        // Protocol-relative and leading-slash-only concatenation stay reported.
        // ruleid: java.open-redirect
        response.getHeaders().setLocation(URI.create("//" + next));
        // ruleid: java.open-redirect
        response.getHeaders().setLocation(URI.create("/" + next));

        // Unrelated builder/header classes are not WebFlux redirect sinks.
        FakeRedirect fake = new FakeRedirect();
        // ok: java.open-redirect
        fake.location(URI.create(next));
        // ok: java.open-redirect
        fake.header("Location", next);
        // ok: java.open-redirect
        fake.setLocation(URI.create(next));
        // ok: java.open-redirect
        fake.getHeaders().setLocation(URI.create(next));

        // Safe redirects: constant, fixed local path, fixed origin, UriComponentsBuilder, allow-list, scalar, non-Location header.
        // ok: java.open-redirect
        response.getHeaders().setLocation(URI.create("/dashboard"));
        // ok: java.open-redirect
        response.getHeaders().setLocation(URI.create("/users/" + target));
        // ok: java.open-redirect
        response.getHeaders().setLocation(URI.create("https://app.example.com/welcome?next=" + next));
        // ok: java.open-redirect
        response.getHeaders().setLocation(UriComponentsBuilder.fromHttpUrl(SITE).path("/welcome").queryParam("next", next).build().toUri());
        // ok: java.open-redirect
        response.getHeaders().setLocation(URI.create(TARGETS.get(next)));
        // ok: java.open-redirect
        response.getHeaders().setLocation(URI.create("/" + id));
        // ok: java.open-redirect
        response.getHeaders().set("X-Next", next);
        // Server-managed attributes and contextPath stay clean.
        // ok: java.open-redirect
        response.getHeaders().setLocation(URI.create(String.valueOf(exchange.getAttributes().get("defaultRedirect"))));
        // ok: java.open-redirect
        response.getHeaders().setLocation(URI.create(exchange.getRequest().getPath().contextPath().value() + "/dashboard"));
        RequestPath typedPath = request.getPath();
        // ok: java.open-redirect
        response.getHeaders().setLocation(URI.create(typedPath.contextPath().value() + "/dashboard"));
        var varPath = request.getPath();
        // ok: java.open-redirect
        response.getHeaders().setLocation(URI.create(varPath.contextPath().value() + "/dashboard"));
        return response.setComplete();
    }

    @GetMapping("/reactive/go-hdr")
    Mono<Void> redirectHeaderVar(@RequestParam String next, ServerHttpResponse response) {
        var headers = response.getHeaders();
        // ruleid: java.open-redirect
        headers.setLocation(URI.create(next));
        return response.setComplete();
    }

    @GetMapping("/reactive/go-ex-hdr")
    Mono<Void> redirectExchangeHeaderVar(@RequestParam String next, ServerWebExchange exchange) {
        var exHeaders = exchange.getResponse().getHeaders();
        // ruleid: java.open-redirect
        exHeaders.setLocation(URI.create(next));
        return exchange.getResponse().setComplete();
    }

    @PostMapping("/reactive/redirect-body")
    Mono<ServerResponse> redirectBody(
            @RequestBody Mono<String> targetMono,
            @RequestBody Flux<String> targetsFlux,
            @RequestBody Mono<Long> idMono,
            @RequestBody Flux<UUID> idsFlux) {
        targetMono.flatMap(t ->
            // ruleid: java.open-redirect
            ServerResponse.seeOther(URI.create(t)).build()
        );
        targetMono.map(String::trim).flatMap(t ->
            // ruleid: java.open-redirect
            ServerResponse.temporaryRedirect(URI.create(t)).build()
        );
        targetsFlux.filter(t -> !t.isEmpty()).doOnNext(t ->
            // ruleid: java.open-redirect
            ServerResponse.permanentRedirect(URI.create(t)).build()
        );
        targetMono.flatMapMany(t ->
            // ruleid: java.open-redirect
            Flux.just(ServerResponse.seeOther(URI.create(t)).build())
        );
        targetMono.flatMapIterable(t -> List.of(t)).flatMap(t ->
            // ruleid: java.open-redirect
            ServerResponse.seeOther(URI.create(t)).build()
        );
        targetMono.switchIfEmpty(Mono.just("/home")).flatMap(t ->
            // ruleid: java.open-redirect
            ServerResponse.seeOther(URI.create(t)).build()
        );
        targetMono.defaultIfEmpty("/home").flatMap(t ->
            // ruleid: java.open-redirect
            ServerResponse.seeOther(URI.create(t)).build()
        );
        targetMono.map(Integer::parseInt).flatMap(n ->
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.open-redirect
            ServerResponse.seeOther(URI.create("https://app-" + n + ".example.com/")).build()
        );
        idMono.flatMap(n ->
            // ok: java.open-redirect
            ServerResponse.seeOther(URI.create("/" + n)).build()
        );
        idsFlux.flatMap(uuid ->
            // ok: java.open-redirect
            ServerResponse.seeOther(URI.create("/" + uuid)).build()
        );
        return ServerResponse.ok().build();
    }
}

// Functional WebFlux endpoints (ServerRequest, ServerResponse, RouterFunctions).
class ReactiveRedirectHandler {
    private String defaultDest = "/home";
    private String getDefaultDest() { return "/home"; }

    static class FakeReq {
        String pathVariable(String k) { return ""; }
        FakeEx exchange() { return new FakeEx(); }
    }
    static class FakeEx {
        FakeHttpReq getRequest() { return new FakeHttpReq(); }
        Mono<String> getFormData() { return Mono.just(""); }
    }
    static class FakeHttpReq {
        String getQueryParams() { return ""; }
    }

    private Mono<ServerResponse> go(String next) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.open-redirect
        return ServerResponse.seeOther(URI.create(next)).build();
    }

    Mono<ServerResponse> handle(ServerRequest request, ServerWebExchange exchange) {
        String next = request.queryParam("next").orElse("/home");
        String dest = request.pathVariable("dest");
        // ruleid: java.open-redirect
        ServerResponse.seeOther(URI.create(next)).build();
        // ruleid: java.open-redirect
        ServerResponse.temporaryRedirect(URI.create(request.queryParam("alt").orElseGet(() -> "/home"))).build();
        // ruleid: java.open-redirect
        ServerResponse.temporaryRedirect(URI.create(request.queryParam("alt2").orElseGet(() -> defaultDest))).build();
        // ruleid: java.open-redirect
        ServerResponse.temporaryRedirect(URI.create(request.queryParam("alt3").orElseGet(this::getDefaultDest))).build();
        String orElseDecl = request.queryParam("next").orElseGet(() -> {
            // ok: java.open-redirect
            ServerResponse.seeOther(URI.create("/home")).build();
            return "/home";
        });
        // ruleid: java.open-redirect
        ServerResponse.seeOther(URI.create(orElseDecl)).build();
        String orElseAssign;
        orElseAssign = request.queryParam("next").orElseGet(() -> {
            // ok: java.open-redirect
            ServerResponse.seeOther(URI.create("/home")).build();
            return "/home";
        });
        // ruleid: java.open-redirect
        ServerResponse.seeOther(URI.create(orElseAssign)).build();
        FakeReq fakeReq = new FakeReq();
        // ok: java.open-redirect
        ServerResponse.seeOther(URI.create(fakeReq.pathVariable("dest"))).build();
        // ok: java.open-redirect
        ServerResponse.seeOther(URI.create(fakeReq.exchange().getRequest().getQueryParams())).build();
        var fakeHttpReq = fakeReq.exchange().getRequest();
        // ok: java.open-redirect
        ServerResponse.seeOther(URI.create(fakeHttpReq.getQueryParams())).build();
        fakeReq.exchange().getFormData().flatMap(f ->
            // ok: java.open-redirect
            ServerResponse.seeOther(URI.create(f)).build()
        );
        request.bodyToMono(String.class).flatMapMany(u -> {
            // ok: java.open-redirect
            ServerResponse.seeOther(URI.create("/home")).build();
            return Flux.just(u);
        }).flatMap(u ->
            // ruleid: java.open-redirect
            ServerResponse.seeOther(URI.create(u)).build()
        );
        // ruleid: java.open-redirect
        ServerResponse.permanentRedirect(URI.create(dest)).build();
        // ruleid: java.open-redirect
        ServerResponse.status(HttpStatus.FOUND).location(URI.create(next)).build();
        ServerResponse.BodyBuilder varBuilder = ServerResponse.status(HttpStatus.FOUND);
        // ruleid: java.open-redirect
        varBuilder.location(URI.create(next)).build();
        // ruleid: java.open-redirect
        ServerResponse.status(HttpStatus.FOUND).header(HttpHeaders.LOCATION, next).build();
        // ruleid: java.open-redirect
        ServerResponse.status(302).header("Location", next).build();
        // ruleid: java.open-redirect
        ServerResponse.status(HttpStatus.FOUND).headers(h -> h.setLocation(URI.create(next))).build();
        // ruleid: java.open-redirect
        ServerResponse.status(HttpStatus.FOUND).headers(h -> h.set(HttpHeaders.LOCATION, next)).build();
        // ruleid: java.open-redirect
        ServerResponse.status(HttpStatus.FOUND).headers(h -> h.add(HttpHeaders.LOCATION, next)).build();
        // ruleid: java.open-redirect
        ServerResponse.status(HttpStatus.FOUND).headers(h -> h.set("Location", next)).build();
        // ruleid: java.open-redirect
        ServerResponse.status(HttpStatus.FOUND).headers(h -> h.add("location", next)).build();

        // Through ServerRequest.exchange() and ServerWebExchange.getFormData().
        // ruleid: java.open-redirect
        ServerResponse.seeOther(URI.create(request.exchange().getRequest().getHeaders().getFirst("X-Next"))).build();
        var exReq = request.exchange().getRequest();
        // ruleid: java.open-redirect
        ServerResponse.seeOther(URI.create(exReq.getQueryParams().getFirst("next"))).build();
        request.exchange().getFormData().flatMap(form ->
            // ruleid: java.open-redirect
            ServerResponse.seeOther(URI.create(form.getFirst("next"))).build()
        );
        exchange.getFormData().flatMap(form ->
            // ruleid: java.open-redirect
            ServerResponse.seeOther(URI.create(form.getFirst("next"))).build()
        );

        // Safe ServerResponse redirects and non-Location headers.
        // ok: java.open-redirect
        ServerResponse.seeOther(URI.create("/users/" + dest)).build();
        // ok: java.open-redirect
        ServerResponse.temporaryRedirect(URI.create("/home")).build();
        // ok: java.open-redirect
        ServerResponse.ok().header("X-Next", next).build();
        // Unrelated object inside a headers lambda stays clean.
        ReactiveRedirectController.FakeRedirect fakeInHandler = new ReactiveRedirectController.FakeRedirect();
        // ok: java.open-redirect
        ServerResponse.status(HttpStatus.FOUND).headers(h -> fakeInHandler.setLocation(URI.create(next))).build();
        request.bodyToMono(Integer.class).flatMap(n ->
            // ok: java.open-redirect
            ServerResponse.seeOther(URI.create("/" + n)).build()
        );
        request.bodyToMono(String.class).flatMap(this::go);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/go/{dest}"),
            req ->
                // ruleid: java.open-redirect
                ServerResponse.seeOther(URI.create(req.pathVariable("dest"))).build()
        );
        return RouterFunctions.route()
            .GET("/fn/go2/{dest}", req ->
                // ruleid: java.open-redirect
                ServerResponse.temporaryRedirect(URI.create(req.pathVariable("dest"))).build()
            )
            .path("/fn/api", b -> b
                .GET("/nested/{dest}", req -> {
                    // ruleid: java.open-redirect
                    ServerResponse.seeOther(URI.create(req.pathVariable("dest"))).build();
                    // ruleid: java.open-redirect
                    ServerResponse.seeOther(URI.create(req.exchange().getRequest().getQueryParams().getFirst("next"))).build();
                    var nestedExReq = req.exchange().getRequest();
                    // ruleid: java.open-redirect
                    ServerResponse.seeOther(URI.create(nestedExReq.getHeaders().getFirst("X-Next"))).build();
                    req.exchange().getFormData().flatMap(form ->
                        // ruleid: java.open-redirect
                        ServerResponse.seeOther(URI.create(form.getFirst("next"))).build()
                    );
                    return ServerResponse.ok().build();
                })
                .POST("/nested-chained/{next}", req ->
                    // ruleid: java.open-redirect
                    ServerResponse.seeOther(URI.create(req.pathVariable("next"))).build()
                ))
            .nest(RequestPredicates.path("/fn/v2"), b -> b
                .POST("/nested/{dest}", req ->
                    // ruleid: java.open-redirect
                    ServerResponse.seeOther(URI.create(req.pathVariable("dest"))).build()
                ))
            .build();
    }
}

package com.acme.search.webflux;

import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.http.server.RequestPath;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

// Spring WebFlux request sources flowing into regular expression sinks.
@RestController
class ReactiveRegexController {
    @PostMapping("/reactive/regex")
    Mono<Void> searchBody(
            @RequestBody Mono<String> patternMono,
            @RequestBody Flux<String> patternsFlux,
            @RequestBody Mono<Integer> numMono,
            @RequestBody Flux<UUID> idsFlux) {
        patternMono.flatMap(re -> {
            // ruleid: java.regex-injection
            Pattern.compile(re);
            return Mono.empty();
        });
        patternMono.map(String::trim).flatMap(re -> {
            // ruleid: java.regex-injection
            Pattern.matches(re, "input");
            return Mono.empty();
        });
        patternsFlux.filter(p -> !p.isEmpty()).doOnNext(re ->
            // ruleid: java.regex-injection
            Pattern.compile(re)
        );
        patternMono.flatMapMany(re -> {
            // ruleid: java.regex-injection
            Pattern.compile(re);
            return Flux.empty();
        });
        patternMono.flatMapIterable(p -> List.of(p)).flatMap(re -> {
            // ruleid: java.regex-injection
            Pattern.compile(re);
            return Mono.empty();
        });
        patternMono.switchIfEmpty(Mono.just("abc")).flatMap(re -> {
            // ruleid: java.regex-injection
            Pattern.compile(re);
            return Mono.empty();
        });
        patternMono.defaultIfEmpty("abc").flatMap(re -> {
            // ruleid: java.regex-injection
            Pattern.compile(re);
            return Mono.empty();
        });
        patternMono.map(Pattern::quote).flatMap(safe -> {
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.regex-injection
            Pattern.compile(safe);
            return Mono.empty();
        });
        // Pattern.quote and Pattern.LITERAL are safe.
        patternMono.flatMap(re -> {
            // ok: java.regex-injection
            Pattern.compile(Pattern.quote(re));
            // ok: java.regex-injection
            Pattern.compile(re, Pattern.LITERAL);
            return Mono.empty();
        });
        // Reactive scalar body types stay clean.
        numMono.flatMap(n -> {
            // ok: java.regex-injection
            Pattern.compile("item-" + n);
            return Mono.empty();
        });
        idsFlux.flatMap(id -> {
            // ok: java.regex-injection
            Pattern.compile("id-" + id);
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) {
        // ruleid: java.regex-injection
        Pattern.compile(request.getQueryParams().getFirst("re"));
        // ruleid: java.regex-injection
        Pattern.compile(exchange.getRequest().getHeaders().getFirst("X-Pattern"));
        var req = exchange.getRequest();
        // ruleid: java.regex-injection
        Pattern.compile(req.getQueryParams().getFirst("re"));
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.regex-injection
            Pattern.compile(form.getFirst("re"));
            return Mono.empty();
        });
        Object attr = exchange.getAttributes().get("filterRegex");
        // ok: java.regex-injection
        Pattern.compile(String.valueOf(attr));
        // ok: java.regex-injection
        Pattern.compile("^" + exchange.getRequest().getPath().contextPath().value());
        RequestPath typedPath = request.getPath();
        // ok: java.regex-injection
        Pattern.compile("^" + typedPath.contextPath().value());
        var varPath = request.getPath();
        // ok: java.regex-injection
        Pattern.compile("^" + varPath.contextPath().value());
        return Mono.empty();
    }
}

class ReactiveRegexHandler {
    private String defaultRe = "abc";
    private String getDefaultRe() { return "abc"; }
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
    private Mono<Void> compileHelper(String re) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.regex-injection
        Pattern.compile(re);
        return Mono.empty();
    }

    Mono<ServerResponse> handle(ServerRequest request) {
        // ruleid: java.regex-injection
        Pattern.compile(request.pathVariable("re"));
        // ruleid: java.regex-injection
        Pattern.compile(request.queryParam("re").orElse("abc"));
        // ruleid: java.regex-injection
        Pattern.compile(request.queryParam("re").orElseGet(() -> "abc"));
        // ruleid: java.regex-injection
        Pattern.compile(request.queryParam("re").orElseGet(() -> defaultRe));
        // ruleid: java.regex-injection
        Pattern.compile(request.queryParam("re").orElseGet(this::getDefaultRe));
        String orElseDecl = request.queryParam("re").orElseGet(() -> {
            // ok: java.regex-injection
            Pattern.compile("^[a-z]+$");
            return "abc";
        });
        // ruleid: java.regex-injection
        Pattern.compile(orElseDecl);
        String orElseAssign;
        orElseAssign = request.queryParam("re").orElseGet(() -> {
            // ok: java.regex-injection
            Pattern.compile("^[a-z]+$");
            return "abc";
        });
        // ruleid: java.regex-injection
        Pattern.compile(orElseAssign);
        FakeReq fakeReq = new FakeReq();
        // ok: java.regex-injection
        Pattern.compile(fakeReq.pathVariable("re"));
        // ok: java.regex-injection
        Pattern.compile(fakeReq.exchange().getRequest().getQueryParams());
        var fakeHttpReq = fakeReq.exchange().getRequest();
        // ok: java.regex-injection
        Pattern.compile(fakeHttpReq.getQueryParams());
        fakeReq.exchange().getFormData().flatMap(f -> {
            // ok: java.regex-injection
            Pattern.compile(f);
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMapMany(r -> {
            // ok: java.regex-injection
            Pattern.compile("^[a-z]+$");
            return Flux.just(r);
        }).flatMap(r -> {
            // ruleid: java.regex-injection
            Pattern.compile(r);
            return Mono.empty();
        });
        // ruleid: java.regex-injection
        Pattern.compile(request.exchange().getRequest().getHeaders().getFirst("X-Pattern"));
        var exReq = request.exchange().getRequest();
        // ruleid: java.regex-injection
        Pattern.compile(exReq.getQueryParams().getFirst("re"));
        request.exchange().getFormData().flatMap(form -> {
            // ruleid: java.regex-injection
            Pattern.compile(form.getFirst("re"));
            return Mono.empty();
        });
        request.bodyToMono(Integer.class).flatMap(n -> {
            // ok: java.regex-injection
            Pattern.compile("item-" + n);
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::compileHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/re/{pat}"),
            req -> {
                // ruleid: java.regex-injection
                Pattern.compile(req.pathVariable("pat"));
                return ServerResponse.ok().build();
            }
        );
        return RouterFunctions.route()
            .GET("/fn/re2/{pat}", req -> {
                // ruleid: java.regex-injection
                Pattern.compile(req.pathVariable("pat"));
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .GET("/nested/{pat}", req -> {
                    // ruleid: java.regex-injection
                    Pattern.compile(req.pathVariable("pat"));
                    // ruleid: java.regex-injection
                    Pattern.compile(req.exchange().getRequest().getQueryParams().getFirst("re"));
                    var nestedExReq = req.exchange().getRequest();
                    // ruleid: java.regex-injection
                    Pattern.compile(nestedExReq.getHeaders().getFirst("X-Pattern"));
                    req.exchange().getFormData().flatMap(form -> {
                        // ruleid: java.regex-injection
                        Pattern.compile(form.getFirst("re"));
                        return Mono.empty();
                    });
                    return ServerResponse.ok().build();
                })
                .POST("/nested-chained/{re}", req -> {
                    // ruleid: java.regex-injection
                    Pattern.compile(req.pathVariable("re"));
                    return ServerResponse.ok().build();
                }))
            .nest(RequestPredicates.path("/fn/v2"), b -> b
                .POST("/nested/{pat}", req -> {
                    // ruleid: java.regex-injection
                    Pattern.compile(req.pathVariable("pat"));
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

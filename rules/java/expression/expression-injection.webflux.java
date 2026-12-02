package com.acme.rules.webflux;

import java.util.List;
import java.util.UUID;
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;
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

// Spring WebFlux request sources flowing into expression language sinks.
@RestController
class ReactiveExpressionController {
    private final ExpressionParser parser = new SpelExpressionParser();

    @PostMapping("/reactive/eval")
    Mono<Void> evalBody(
            @RequestBody Mono<String> exprMono,
            @RequestBody Flux<String> exprsFlux,
            @RequestBody Mono<Integer> numMono,
            @RequestBody Flux<UUID> idsFlux) {
        exprMono.flatMap(expr -> {
            // ruleid: java.expression-injection
            parser.parseExpression(expr).getValue();
            return Mono.empty();
        });
        exprMono.map(String::trim).flatMap(expr -> {
            // ruleid: java.expression-injection
            parser.parseExpression(expr).getValue();
            return Mono.empty();
        });
        exprsFlux.filter(e -> !e.isEmpty()).doOnNext(expr ->
            // ruleid: java.expression-injection
            parser.parseExpression(expr).getValue()
        );
        exprMono.flatMapMany(expr -> {
            // ruleid: java.expression-injection
            parser.parseExpression(expr).getValue();
            return Flux.empty();
        });
        exprMono.flatMapIterable(e -> List.of(e)).flatMap(expr -> {
            // ruleid: java.expression-injection
            parser.parseExpression(expr).getValue();
            return Mono.empty();
        });
        exprMono.switchIfEmpty(Mono.just("1 + 1")).flatMap(expr -> {
            // ruleid: java.expression-injection
            parser.parseExpression(expr).getValue();
            return Mono.empty();
        });
        exprMono.defaultIfEmpty("1 + 1").flatMap(expr -> {
            // ruleid: java.expression-injection
            parser.parseExpression(expr).getValue();
            return Mono.empty();
        });
        exprMono.map(Integer::parseInt).flatMap(n -> {
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.expression-injection
            parser.parseExpression("1 + " + n).getValue();
            return Mono.empty();
        });
        // Evaluated with SimpleEvaluationContext is safe.
        exprMono.flatMap(expr -> {
            var ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
            // ok: java.expression-injection
            parser.parseExpression(expr).getValue(ctx);
            return Mono.empty();
        });
        // Reactive scalar body types stay clean.
        numMono.flatMap(n -> {
            // ok: java.expression-injection
            parser.parseExpression(n + " + 1").getValue();
            return Mono.empty();
        });
        idsFlux.flatMap(id -> {
            // ok: java.expression-injection
            parser.parseExpression("'" + id + "'").getValue();
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) {
        // ruleid: java.expression-injection
        parser.parseExpression(request.getQueryParams().getFirst("expr")).getValue();
        // ruleid: java.expression-injection
        parser.parseExpression(exchange.getRequest().getHeaders().getFirst("X-Expr")).getValue();
        var req = exchange.getRequest();
        // ruleid: java.expression-injection
        parser.parseExpression(req.getQueryParams().getFirst("expr")).getValue();
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.expression-injection
            parser.parseExpression(form.getFirst("expr")).getValue();
            return Mono.empty();
        });
        Object attr = exchange.getAttributes().get("ruleExpr");
        // ok: java.expression-injection
        parser.parseExpression(String.valueOf(attr)).getValue();
        // ok: java.expression-injection
        parser.parseExpression("'" + exchange.getRequest().getPath().contextPath().value() + "'").getValue();
        RequestPath typedPath = request.getPath();
        // ok: java.expression-injection
        parser.parseExpression("'" + typedPath.contextPath().value() + "'").getValue();
        var varPath = request.getPath();
        // ok: java.expression-injection
        parser.parseExpression("'" + varPath.contextPath().value() + "'").getValue();
        return Mono.empty();
    }
}

class ReactiveExpressionHandler {
    private final ExpressionParser parser = new SpelExpressionParser();
    private String defaultExpr = "0";
    private String getDefaultExpr() { return "0"; }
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

    private Mono<Void> evalHelper(String expr) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.expression-injection
        parser.parseExpression(expr).getValue();
        return Mono.empty();
    }

    Mono<ServerResponse> handle(ServerRequest request) {
        // ruleid: java.expression-injection
        parser.parseExpression(request.pathVariable("expr")).getValue();
        // ruleid: java.expression-injection
        parser.parseExpression(request.queryParam("expr").orElse("0")).getValue();
        // ruleid: java.expression-injection
        parser.parseExpression(request.queryParam("expr").orElseGet(() -> "0")).getValue();
        // ruleid: java.expression-injection
        parser.parseExpression(request.queryParam("expr").orElseGet(() -> defaultExpr)).getValue();
        // ruleid: java.expression-injection
        parser.parseExpression(request.queryParam("expr").orElseGet(this::getDefaultExpr)).getValue();
        String orElseDecl = request.queryParam("expr").orElseGet(() -> {
            // ok: java.expression-injection
            parser.parseExpression("1 + 1").getValue();
            return "0";
        });
        // ruleid: java.expression-injection
        parser.parseExpression(orElseDecl).getValue();
        String orElseAssign;
        orElseAssign = request.queryParam("expr").orElseGet(() -> {
            // ok: java.expression-injection
            parser.parseExpression("1 + 1").getValue();
            return "0";
        });
        // ruleid: java.expression-injection
        parser.parseExpression(orElseAssign).getValue();
        FakeReq fakeReq = new FakeReq();
        // ok: java.expression-injection
        parser.parseExpression(fakeReq.pathVariable("expr")).getValue();
        // ok: java.expression-injection
        parser.parseExpression(fakeReq.exchange().getRequest().getQueryParams()).getValue();
        var fakeHttpReq = fakeReq.exchange().getRequest();
        // ok: java.expression-injection
        parser.parseExpression(fakeHttpReq.getQueryParams()).getValue();
        fakeReq.exchange().getFormData().flatMap(f -> {
            // ok: java.expression-injection
            parser.parseExpression(f).getValue();
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMapMany(e -> {
            // ok: java.expression-injection
            parser.parseExpression("1 + 1").getValue();
            return Flux.just(e);
        }).flatMap(e -> {
            // ruleid: java.expression-injection
            parser.parseExpression(e).getValue();
            return Mono.empty();
        });
        // ruleid: java.expression-injection
        parser.parseExpression(request.exchange().getRequest().getHeaders().getFirst("X-Expr")).getValue();
        var exReq = request.exchange().getRequest();
        // ruleid: java.expression-injection
        parser.parseExpression(exReq.getQueryParams().getFirst("expr")).getValue();
        request.exchange().getFormData().flatMap(form -> {
            // ruleid: java.expression-injection
            parser.parseExpression(form.getFirst("expr")).getValue();
            return Mono.empty();
        });
        request.bodyToMono(Integer.class).flatMap(n -> {
            // ok: java.expression-injection
            parser.parseExpression(n + " * 2").getValue();
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::evalHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/expr/{e}"),
            req -> {
                // ruleid: java.expression-injection
                parser.parseExpression(req.pathVariable("e")).getValue();
                return ServerResponse.ok().build();
            }
        );
        return RouterFunctions.route()
            .GET("/fn/expr2/{e}", req -> {
                // ruleid: java.expression-injection
                parser.parseExpression(req.pathVariable("e")).getValue();
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .GET("/nested/{e}", req -> {
                    // ruleid: java.expression-injection
                    parser.parseExpression(req.pathVariable("e")).getValue();
                    // ruleid: java.expression-injection
                    parser.parseExpression(req.exchange().getRequest().getQueryParams().getFirst("expr")).getValue();
                    var nestedExReq = req.exchange().getRequest();
                    // ruleid: java.expression-injection
                    parser.parseExpression(nestedExReq.getHeaders().getFirst("X-Expr")).getValue();
                    req.exchange().getFormData().flatMap(form -> {
                        // ruleid: java.expression-injection
                        parser.parseExpression(form.getFirst("expr")).getValue();
                        return Mono.empty();
                    });
                    return ServerResponse.ok().build();
                })
                .POST("/nested-chained/{expr}", req -> {
                    // ruleid: java.expression-injection
                    parser.parseExpression(req.pathVariable("expr")).getValue();
                    return ServerResponse.ok().build();
                }))
            .nest(RequestPredicates.path("/fn/v2"), b -> b
                .POST("/nested/{e}", req -> {
                    // ruleid: java.expression-injection
                    parser.parseExpression(req.pathVariable("e")).getValue();
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

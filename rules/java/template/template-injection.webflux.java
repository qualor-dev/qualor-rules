package com.acme.templates.webflux;

import java.util.List;
import java.util.UUID;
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
import org.thymeleaf.TemplateEngine;
import org.thymeleaf.context.Context;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

// Spring WebFlux request sources flowing into template engine sinks.
@RestController
class ReactiveTemplateController {
    private TemplateEngine templateEngine;

    @PostMapping("/reactive/render")
    Mono<Void> renderBody(
            @RequestBody Mono<String> tplMono,
            @RequestBody Flux<String> tplsFlux,
            @RequestBody Mono<Integer> idMono,
            @RequestBody Flux<UUID> idsFlux) {
        Context ctx = new Context();
        tplMono.flatMap(tpl -> {
            // ruleid: java.template-injection
            templateEngine.process(tpl, ctx);
            return Mono.empty();
        });
        tplMono.map(String::trim).flatMap(tpl -> {
            // ruleid: java.template-injection
            templateEngine.process(tpl, ctx);
            return Mono.empty();
        });
        tplsFlux.filter(t -> !t.isEmpty()).doOnNext(tpl ->
            // ruleid: java.template-injection
            templateEngine.process(tpl, ctx)
        );
        tplMono.flatMapMany(tpl -> {
            // ruleid: java.template-injection
            templateEngine.process(tpl, ctx);
            return Flux.empty();
        });
        tplMono.flatMapIterable(t -> List.of(t)).flatMap(tpl -> {
            // ruleid: java.template-injection
            templateEngine.process(tpl, ctx);
            return Mono.empty();
        });
        tplMono.switchIfEmpty(Mono.just("welcome")).flatMap(tpl -> {
            // ruleid: java.template-injection
            templateEngine.process(tpl, ctx);
            return Mono.empty();
        });
        tplMono.defaultIfEmpty("welcome").flatMap(tpl -> {
            // ruleid: java.template-injection
            templateEngine.process(tpl, ctx);
            return Mono.empty();
        });
        tplMono.map(Integer::parseInt).flatMap(n -> {
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.template-injection
            templateEngine.process("page-" + n, ctx);
            return Mono.empty();
        });
        // Constant template with request data as context variable is safe.
        tplMono.flatMap(val -> {
            Context c = new Context();
            c.setVariable("msg", val);
            // ok: java.template-injection
            templateEngine.process("welcome", c);
            return Mono.empty();
        });
        // Reactive scalar body types stay clean.
        idMono.flatMap(id -> {
            // ok: java.template-injection
            templateEngine.process("tpl-" + id, ctx);
            return Mono.empty();
        });
        idsFlux.flatMap(id -> {
            // ok: java.template-injection
            templateEngine.process("tpl-" + id, ctx);
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) {
        Context ctx = new Context();
        // ruleid: java.template-injection
        templateEngine.process(request.getQueryParams().getFirst("tpl"), ctx);
        // ruleid: java.template-injection
        templateEngine.process(exchange.getRequest().getHeaders().getFirst("X-Tpl"), ctx);
        var req = exchange.getRequest();
        // ruleid: java.template-injection
        templateEngine.process(req.getQueryParams().getFirst("tpl"), ctx);
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.template-injection
            templateEngine.process(form.getFirst("tpl"), ctx);
            return Mono.empty();
        });
        Object attr = exchange.getAttributes().get("view");
        // ok: java.template-injection
        templateEngine.process(String.valueOf(attr), ctx);
        // ok: java.template-injection
        templateEngine.process(exchange.getRequest().getPath().contextPath().value() + "/home", ctx);
        RequestPath typedPath = request.getPath();
        // ok: java.template-injection
        templateEngine.process(typedPath.contextPath().value() + "/home", ctx);
        var varPath = request.getPath();
        // ok: java.template-injection
        templateEngine.process(varPath.contextPath().value() + "/home", ctx);
        return Mono.empty();
    }
}

class ReactiveTemplateHandler {
    private TemplateEngine templateEngine;
    private String defaultTpl = "home";
    private String getDefaultTpl() { return "home"; }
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

    private Mono<Void> renderHelper(String tpl) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.template-injection
        templateEngine.process(tpl, new Context());
        return Mono.empty();
    }

    Mono<ServerResponse> handle(ServerRequest request) {
        Context ctx = new Context();
        // ruleid: java.template-injection
        templateEngine.process(request.pathVariable("tpl"), ctx);
        // ruleid: java.template-injection
        templateEngine.process(request.queryParam("tpl").orElse("home"), ctx);
        // ruleid: java.template-injection
        templateEngine.process(request.queryParam("tpl").orElseGet(() -> "home"), ctx);
        // ruleid: java.template-injection
        templateEngine.process(request.queryParam("tpl").orElseGet(() -> defaultTpl), ctx);
        // ruleid: java.template-injection
        templateEngine.process(request.queryParam("tpl").orElseGet(this::getDefaultTpl), ctx);
        String orElseDecl = request.queryParam("tpl").orElseGet(() -> {
            // ok: java.template-injection
            templateEngine.process("home", ctx);
            return "home";
        });
        // ruleid: java.template-injection
        templateEngine.process(orElseDecl, ctx);
        String orElseAssign;
        orElseAssign = request.queryParam("tpl").orElseGet(() -> {
            // ok: java.template-injection
            templateEngine.process("home", ctx);
            return "home";
        });
        // ruleid: java.template-injection
        templateEngine.process(orElseAssign, ctx);
        FakeReq fakeReq = new FakeReq();
        // ok: java.template-injection
        templateEngine.process(fakeReq.pathVariable("tpl"), ctx);
        // ok: java.template-injection
        templateEngine.process(fakeReq.exchange().getRequest().getQueryParams(), ctx);
        var fakeHttpReq = fakeReq.exchange().getRequest();
        // ok: java.template-injection
        templateEngine.process(fakeHttpReq.getQueryParams(), ctx);
        fakeReq.exchange().getFormData().flatMap(f -> {
            // ok: java.template-injection
            templateEngine.process(f, ctx);
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMapMany(t -> {
            // ok: java.template-injection
            templateEngine.process("home", ctx);
            return Flux.just(t);
        }).flatMap(t -> {
            // ruleid: java.template-injection
            templateEngine.process(t, ctx);
            return Mono.empty();
        });
        // ruleid: java.template-injection
        templateEngine.process(request.exchange().getRequest().getHeaders().getFirst("X-Tpl"), ctx);
        var exReq = request.exchange().getRequest();
        // ruleid: java.template-injection
        templateEngine.process(exReq.getQueryParams().getFirst("tpl"), ctx);
        request.exchange().getFormData().flatMap(form -> {
            // ruleid: java.template-injection
            templateEngine.process(form.getFirst("tpl"), ctx);
            return Mono.empty();
        });
        request.bodyToMono(Integer.class).flatMap(n -> {
            // ok: java.template-injection
            templateEngine.process("tpl-" + n, ctx);
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::renderHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/tpl/{name}"),
            req -> {
                // ruleid: java.template-injection
                templateEngine.process(req.pathVariable("name"), new Context());
                return ServerResponse.ok().build();
            }
        );
        return RouterFunctions.route()
            .GET("/fn/tpl2/{name}", req -> {
                // ruleid: java.template-injection
                templateEngine.process(req.pathVariable("name"), new Context());
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .GET("/nested/{name}", req -> {
                    Context c = new Context();
                    // ruleid: java.template-injection
                    templateEngine.process(req.pathVariable("name"), c);
                    // ruleid: java.template-injection
                    templateEngine.process(req.exchange().getRequest().getQueryParams().getFirst("tpl"), c);
                    var nestedExReq = req.exchange().getRequest();
                    // ruleid: java.template-injection
                    templateEngine.process(nestedExReq.getHeaders().getFirst("X-Tpl"), c);
                    req.exchange().getFormData().flatMap(form -> {
                        // ruleid: java.template-injection
                        templateEngine.process(form.getFirst("tpl"), c);
                        return Mono.empty();
                    });
                    return ServerResponse.ok().build();
                })
                .POST("/nested-chained/{tpl}", req -> {
                    // ruleid: java.template-injection
                    templateEngine.process(req.pathVariable("tpl"), ctx);
                    return ServerResponse.ok().build();
                }))
            .nest(RequestPredicates.path("/fn/v2"), b -> b
                .POST("/nested/{name}", req -> {
                    // ruleid: java.template-injection
                    templateEngine.process(req.pathVariable("name"), new Context());
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

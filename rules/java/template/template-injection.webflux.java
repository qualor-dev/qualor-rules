package com.acme.templates.webflux;

import java.util.List;
import java.util.UUID;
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
        return Mono.empty();
    }
}

class ReactiveTemplateHandler {
    private TemplateEngine templateEngine;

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
            .build();
    }
}

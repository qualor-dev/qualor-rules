package com.acme.ops.webflux;

import java.io.IOException;
import java.util.List;
import java.util.UUID;
import org.springframework.http.server.RequestPath;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

// Spring WebFlux request sources flowing into OS command sinks.
@RestController
class ReactiveCommandController {
    @PostMapping("/reactive/run")
    Mono<Void> runBody(
            @RequestBody Mono<String> hostMono,
            @RequestBody Flux<String> hostsFlux,
            @RequestBody Mono<Integer> countMono,
            @RequestBody Flux<UUID> idsFlux) {
        hostMono.flatMap(host -> {
            try {
                // ruleid: java.command-injection
                Runtime.getRuntime().exec("ping -c 1 " + host);
            } catch (IOException ignored) {}
            return Mono.empty();
        });
        hostMono.map(String::trim).flatMap(host -> {
            // ruleid: java.command-injection
            new ProcessBuilder("sh", "-c", "ping -c 1 " + host);
            return Mono.empty();
        });
        hostsFlux.filter(h -> !h.isEmpty()).doOnNext(host ->
            // ruleid: java.command-injection
            new ProcessBuilder("sh", "-c", "dig " + host)
        );
        hostMono.flatMapMany(host -> {
            // ruleid: java.command-injection
            new ProcessBuilder("sh", "-c", "host " + host);
            return Flux.empty();
        });
        hostMono.flatMapIterable(h -> List.of(h)).flatMap(host -> {
            // ruleid: java.command-injection
            new ProcessBuilder("sh", "-c", "whois " + host);
            return Mono.empty();
        });
        hostMono.switchIfEmpty(Mono.just("localhost")).flatMap(host -> {
            // ruleid: java.command-injection
            new ProcessBuilder("sh", "-c", "ping " + host);
            return Mono.empty();
        });
        hostMono.defaultIfEmpty("localhost").flatMap(host -> {
            // ruleid: java.command-injection
            new ProcessBuilder("sh", "-c", "ping " + host);
            return Mono.empty();
        });
        hostMono.map(Integer::parseInt).flatMap(n -> {
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.command-injection
            new ProcessBuilder("sh", "-c", "ping -c " + n + " 127.0.0.1");
            return Mono.empty();
        });
        // Fixed program with argument vector is safe.
        hostMono.flatMap(host -> {
            // ok: java.command-injection
            new ProcessBuilder("ping", "-c", "1", host);
            return Mono.empty();
        });
        // Reactive scalar body types stay clean.
        countMono.flatMap(count -> {
            // ok: java.command-injection
            new ProcessBuilder("sh", "-c", "ping -c " + count + " localhost");
            return Mono.empty();
        });
        idsFlux.flatMap(id -> {
            // ok: java.command-injection
            new ProcessBuilder("sh", "-c", "echo " + id);
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) {
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + request.getQueryParams().getFirst("host"));
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + exchange.getRequest().getHeaders().getFirst("X-Host"));
        var req = exchange.getRequest();
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + req.getQueryParams().getFirst("host"));
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.command-injection
            new ProcessBuilder("sh", "-c", "ping " + form.getFirst("host"));
            return Mono.empty();
        });
        Object attr = exchange.getAttributes().get("defaultHost");
        // ok: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + attr);
        // ok: java.command-injection
        new ProcessBuilder("sh", "-c", "echo " + exchange.getRequest().getPath().contextPath().value());
        RequestPath typedPath = request.getPath();
        // ok: java.command-injection
        new ProcessBuilder("sh", "-c", "echo " + typedPath.contextPath().value());
        var varPath = request.getPath();
        // ok: java.command-injection
        new ProcessBuilder("sh", "-c", "echo " + varPath.contextPath().value());
        return Mono.empty();
    }
}

class ReactiveCommandHandler {
    private String defaultHost = "localhost";
    private String getDefaultHost() { return "localhost"; }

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

    private Mono<Void> execHost(String host) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + host);
        return Mono.empty();
    }

    Mono<ServerResponse> handle(ServerRequest request) {
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + request.pathVariable("host"));
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + request.queryParam("host").orElse("localhost"));
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + request.queryParam("host").orElseGet(() -> "localhost"));
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + request.queryParam("host").orElseGet(() -> defaultHost));
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + request.queryParam("host").orElseGet(this::getDefaultHost));
        String orElseDecl = request.queryParam("host").orElseGet(() -> {
            // ok: java.command-injection
            new ProcessBuilder("sh", "-c", "echo ok");
            return "localhost";
        });
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + orElseDecl);
        String orElseAssign;
        orElseAssign = request.queryParam("host").orElseGet(() -> {
            // ok: java.command-injection
            new ProcessBuilder("sh", "-c", "echo ok");
            return "localhost";
        });
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + orElseAssign);
        FakeReq fakeReq = new FakeReq();
        // ok: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + fakeReq.pathVariable("host"));
        // ok: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + fakeReq.exchange().getRequest().getQueryParams());
        var fakeHttpReq = fakeReq.exchange().getRequest();
        // ok: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + fakeHttpReq.getQueryParams());
        fakeReq.exchange().getFormData().flatMap(f -> {
            // ok: java.command-injection
            new ProcessBuilder("sh", "-c", "ping " + f);
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMapMany(h -> {
            // ok: java.command-injection
            new ProcessBuilder("sh", "-c", "echo ok");
            return Flux.just(h);
        }).flatMap(h -> {
            // ruleid: java.command-injection
            new ProcessBuilder("sh", "-c", "ping " + h);
            return Mono.empty();
        });
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + request.exchange().getRequest().getHeaders().getFirst("X-Host"));
        var exReq = request.exchange().getRequest();
        // ruleid: java.command-injection
        new ProcessBuilder("sh", "-c", "ping " + exReq.getQueryParams().getFirst("host"));
        request.exchange().getFormData().flatMap(form -> {
            // ruleid: java.command-injection
            new ProcessBuilder("sh", "-c", "ping " + form.getFirst("host"));
            return Mono.empty();
        });
        request.bodyToMono(Integer.class).flatMap(n -> {
            // ok: java.command-injection
            new ProcessBuilder("sh", "-c", "ping -c " + n + " localhost");
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::execHost);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/ping/{host}"),
            req -> {
                // ruleid: java.command-injection
                new ProcessBuilder("sh", "-c", "ping " + req.pathVariable("host"));
                return ServerResponse.ok().build();
            }
        );
        return RouterFunctions.route()
            .GET("/fn/ping2/{host}", req -> {
                // ruleid: java.command-injection
                new ProcessBuilder("sh", "-c", "ping " + req.pathVariable("host"));
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .GET("/nested/{host}", req -> {
                    // ruleid: java.command-injection
                    new ProcessBuilder("sh", "-c", "ping " + req.pathVariable("host"));
                    // ruleid: java.command-injection
                    new ProcessBuilder("sh", "-c", "ping " + req.exchange().getRequest().getQueryParams().getFirst("host"));
                    var nestedExReq = req.exchange().getRequest();
                    // ruleid: java.command-injection
                    new ProcessBuilder("sh", "-c", "ping " + nestedExReq.getHeaders().getFirst("X-Host"));
                    req.exchange().getFormData().flatMap(form -> {
                        // ruleid: java.command-injection
                        new ProcessBuilder("sh", "-c", "ping " + form.getFirst("host"));
                        return Mono.empty();
                    });
                    return ServerResponse.ok().build();
                })
                .POST("/nested-chained/{host}", req -> {
                    // ruleid: java.command-injection
                    new ProcessBuilder("sh", "-c", "ping " + req.pathVariable("host"));
                    return ServerResponse.ok().build();
                }))
            .nest(RequestPredicates.path("/fn/v2"), b -> b
                .POST("/nested/{host}", req -> {
                    // ruleid: java.command-injection
                    new ProcessBuilder("sh", "-c", "ping " + req.pathVariable("host"));
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

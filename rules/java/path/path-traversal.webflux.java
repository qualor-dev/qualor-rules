package com.acme.files.webflux;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.UUID;
import org.springframework.http.codec.multipart.FilePart;
import org.springframework.http.server.RequestPath;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

// Spring WebFlux request sources flowing into file path sinks.
@RestController
class ReactiveFileController {
    private static final Path BASE = Path.of("/srv/uploads");

    @PostMapping("/reactive/upload")
    Mono<Void> upload(@RequestPart("file") Mono<FilePart> fileMono) {
        return fileMono.flatMap(file -> {
            // ruleid: java.path-traversal
            Path unsafe = BASE.resolve(file.filename());
            // ok: java.path-traversal
            Path safe = BASE.resolve(Path.of(file.filename()).getFileName());
            return file.transferTo(safe);
        });
    }

    // Direct FilePart parameter without @RequestPart annotation (rule-specific FilePart.filename() source).
    public Mono<Void> saveFilePart(FilePart fp) {
        // ruleid: java.path-traversal
        Path unsafe = BASE.resolve(fp.filename());
        // ok: java.path-traversal
        Path safe = BASE.resolve(Path.of(fp.filename()).getFileName());
        return fp.transferTo(safe);
    }

    @PostMapping("/reactive/files")
    Mono<Void> readBody(
            @RequestBody Mono<String> nameMono,
            @RequestBody Flux<String> namesFlux,
            @RequestBody Mono<Integer> idMono,
            @RequestBody Flux<UUID> uuidsFlux) {
        nameMono.flatMap(name -> {
            // ruleid: java.path-traversal
            Path.of("/srv/data", name);
            return Mono.empty();
        });
        nameMono.map(String::trim).flatMap(name -> {
            // ruleid: java.path-traversal
            Paths.get("/srv/data", name);
            return Mono.empty();
        });
        namesFlux.filter(n -> !n.isEmpty()).doOnNext(name ->
            // ruleid: java.path-traversal
            BASE.resolve(name)
        );
        nameMono.flatMapMany(name -> {
            // ruleid: java.path-traversal
            BASE.resolve(name);
            return Flux.empty();
        });
        nameMono.flatMapIterable(n -> List.of(n)).flatMap(name -> {
            // ruleid: java.path-traversal
            BASE.resolve(name);
            return Mono.empty();
        });
        nameMono.switchIfEmpty(Mono.just("default.txt")).flatMap(name -> {
            // ruleid: java.path-traversal
            BASE.resolve(name);
            return Mono.empty();
        });
        nameMono.defaultIfEmpty("default.txt").flatMap(name -> {
            // ruleid: java.path-traversal
            BASE.resolve(name);
            return Mono.empty();
        });
        nameMono.map(Integer::parseInt).flatMap(n -> {
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.path-traversal
            BASE.resolve(n + ".txt");
            return Mono.empty();
        });
        idMono.flatMap(id -> {
            // ok: java.path-traversal
            BASE.resolve(id + ".bin");
            return Mono.empty();
        });
        uuidsFlux.flatMap(u -> {
            // ok: java.path-traversal
            BASE.resolve(u + ".bin");
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) {
        // ruleid: java.path-traversal
        BASE.resolve(request.getQueryParams().getFirst("file"));
        // ruleid: java.path-traversal
        BASE.resolve(exchange.getRequest().getHeaders().getFirst("X-File"));
        var req = exchange.getRequest();
        // ruleid: java.path-traversal
        BASE.resolve(req.getQueryParams().getFirst("file"));
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.path-traversal
            BASE.resolve(form.getFirst("file"));
            return Mono.empty();
        });
        Object attr = exchange.getAttributes().get("reportFile");
        // ok: java.path-traversal
        BASE.resolve(String.valueOf(attr));
        // ok: java.path-traversal
        BASE.resolve(exchange.getRequest().getPath().contextPath().value());
        RequestPath typedPath = request.getPath();
        // ok: java.path-traversal
        BASE.resolve(typedPath.contextPath().value());
        var varPath = request.getPath();
        // ok: java.path-traversal
        BASE.resolve(varPath.contextPath().value());
        return Mono.empty();
    }
}

class ReactiveFileHandler {
    private static final Path BASE = Path.of("/srv/uploads");
    private String defaultFile = "index.txt";
    private String getDefaultFile() { return "index.txt"; }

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

    private Mono<Void> openHelper(String name) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.path-traversal
        BASE.resolve(name);
        return Mono.empty();
    }

    Mono<ServerResponse> handle(ServerRequest request) {
        // ruleid: java.path-traversal
        BASE.resolve(request.pathVariable("file"));
        // ruleid: java.path-traversal
        BASE.resolve(request.queryParam("file").orElse("index.txt"));
        // ruleid: java.path-traversal
        BASE.resolve(request.queryParam("file").orElseGet(() -> "index.txt"));
        // ruleid: java.path-traversal
        BASE.resolve(request.queryParam("file").orElseGet(() -> defaultFile));
        // ruleid: java.path-traversal
        BASE.resolve(request.queryParam("file").orElseGet(this::getDefaultFile));
        String orElseDecl = request.queryParam("file").orElseGet(() -> {
            // ok: java.path-traversal
            BASE.resolve("default.txt");
            return "index.txt";
        });
        // ruleid: java.path-traversal
        BASE.resolve(orElseDecl);
        String orElseAssign;
        orElseAssign = request.queryParam("file").orElseGet(() -> {
            // ok: java.path-traversal
            BASE.resolve("default.txt");
            return "index.txt";
        });
        // ruleid: java.path-traversal
        BASE.resolve(orElseAssign);
        FakeReq fakeReq = new FakeReq();
        // ok: java.path-traversal
        BASE.resolve(fakeReq.pathVariable("file"));
        // ok: java.path-traversal
        BASE.resolve(fakeReq.exchange().getRequest().getQueryParams());
        var fakeHttpReq = fakeReq.exchange().getRequest();
        // ok: java.path-traversal
        BASE.resolve(fakeHttpReq.getQueryParams());
        fakeReq.exchange().getFormData().flatMap(f -> {
            // ok: java.path-traversal
            BASE.resolve(f);
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMapMany(n -> {
            // ok: java.path-traversal
            BASE.resolve("default.txt");
            return Flux.just(n);
        }).flatMap(n -> {
            // ruleid: java.path-traversal
            BASE.resolve(n);
            return Mono.empty();
        });
        // ruleid: java.path-traversal
        BASE.resolve(request.exchange().getRequest().getHeaders().getFirst("X-File"));
        var exReq = request.exchange().getRequest();
        // ruleid: java.path-traversal
        BASE.resolve(exReq.getQueryParams().getFirst("file"));
        request.exchange().getFormData().flatMap(form -> {
            // ruleid: java.path-traversal
            BASE.resolve(form.getFirst("file"));
            return Mono.empty();
        });
        // Safe: strip directory components.
        // ok: java.path-traversal
        BASE.resolve(Path.of(request.pathVariable("file")).getFileName());
        request.bodyToMono(Integer.class).flatMap(n -> {
            // ok: java.path-traversal
            BASE.resolve(n + ".txt");
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::openHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/file/{name}"),
            req -> {
                // ruleid: java.path-traversal
                BASE.resolve(req.pathVariable("name"));
                return ServerResponse.ok().build();
            }
        );
        return RouterFunctions.route()
            .GET("/fn/file2/{name}", req -> {
                // ruleid: java.path-traversal
                BASE.resolve(req.pathVariable("name"));
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .GET("/nested/{name}", req -> {
                    // ruleid: java.path-traversal
                    BASE.resolve(req.pathVariable("name"));
                    // ruleid: java.path-traversal
                    BASE.resolve(req.exchange().getRequest().getQueryParams().getFirst("file"));
                    var nestedExReq = req.exchange().getRequest();
                    // ruleid: java.path-traversal
                    BASE.resolve(nestedExReq.getHeaders().getFirst("X-File"));
                    req.exchange().getFormData().flatMap(form -> {
                        // ruleid: java.path-traversal
                        BASE.resolve(form.getFirst("file"));
                        return Mono.empty();
                    });
                    return ServerResponse.ok().build();
                })
                .POST("/nested-chained/{file}", req -> {
                    // ruleid: java.path-traversal
                    BASE.resolve(req.pathVariable("file"));
                    return ServerResponse.ok().build();
                }))
            .nest(RequestPredicates.path("/fn/v2"), b -> b
                .POST("/nested/{name}", req -> {
                    // ruleid: java.path-traversal
                    BASE.resolve(req.pathVariable("name"));
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

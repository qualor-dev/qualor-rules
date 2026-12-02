package com.acme.sessions.webflux;

import java.io.ByteArrayInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.util.SerializationUtils;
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

// Spring WebFlux request sources flowing into Java deserialization sinks.
@RestController
class ReactiveDeserializationController {
    @PostMapping("/reactive/deserialize")
    Mono<Void> deserializeBody(
            @RequestBody Mono<byte[]> payloadMono,
            @RequestBody Flux<byte[]> payloadsFlux,
            @RequestBody Mono<Integer> numMono,
            @RequestBody Flux<UUID> idsFlux) {
        payloadMono.flatMap(bytes -> {
            // ruleid: java.unsafe-deserialization
            SerializationUtils.deserialize(bytes);
            return Mono.empty();
        });
        payloadMono.map(b -> b).flatMap(bytes -> {
            // ruleid: java.unsafe-deserialization
            SerializationUtils.deserialize(bytes);
            return Mono.empty();
        });
        payloadsFlux.filter(b -> b.length > 0).doOnNext(bytes ->
            // ruleid: java.unsafe-deserialization
            SerializationUtils.deserialize(bytes)
        );
        payloadMono.flatMapMany(bytes -> {
            // ruleid: java.unsafe-deserialization
            SerializationUtils.deserialize(bytes);
            return Flux.empty();
        });
        payloadMono.flatMapIterable(b -> List.of(b)).flatMap(bytes -> {
            // ruleid: java.unsafe-deserialization
            SerializationUtils.deserialize(bytes);
            return Mono.empty();
        });
        payloadMono.switchIfEmpty(Mono.just(new byte[0])).flatMap(bytes -> {
            // ruleid: java.unsafe-deserialization
            SerializationUtils.deserialize(bytes);
            return Mono.empty();
        });
        payloadMono.defaultIfEmpty(new byte[0]).flatMap(bytes -> {
            // ruleid: java.unsafe-deserialization
            SerializationUtils.deserialize(bytes);
            return Mono.empty();
        });
        // Filtered ObjectInputStream is safe.
        payloadMono.flatMap(bytes -> {
            try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
                ois.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.acme.Dto;!*"));
                // ok: java.unsafe-deserialization
                ois.readObject();
            } catch (Exception ignored) {}
            return Mono.empty();
        });
        // Reactive scalar body types stay clean.
        numMono.flatMap(n -> {
            // ok: java.unsafe-deserialization
            SerializationUtils.deserialize(String.valueOf(n).getBytes());
            return Mono.empty();
        });
        idsFlux.flatMap(id -> {
            // ok: java.unsafe-deserialization
            SerializationUtils.deserialize(id.toString().getBytes());
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) {
        // ruleid: java.unsafe-deserialization
        SerializationUtils.deserialize(Base64.getDecoder().decode(request.getQueryParams().getFirst("bin")));
        // ruleid: java.unsafe-deserialization
        SerializationUtils.deserialize(Base64.getDecoder().decode(exchange.getRequest().getHeaders().getFirst("X-Bin")));
        var req = exchange.getRequest();
        // ruleid: java.unsafe-deserialization
        SerializationUtils.deserialize(Base64.getDecoder().decode(req.getQueryParams().getFirst("bin")));
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.unsafe-deserialization
            SerializationUtils.deserialize(Base64.getDecoder().decode(form.getFirst("bin")));
            return Mono.empty();
        });
        Object attr = exchange.getAttributes().get("cachedBytes");
        // ok: java.unsafe-deserialization
        SerializationUtils.deserialize((byte[]) attr);
        // ok: java.unsafe-deserialization
        SerializationUtils.deserialize(exchange.getRequest().getPath().contextPath().value().getBytes());
        return Mono.empty();
    }
}

class ReactiveDeserializationHandler {
    private Mono<Void> loadHelper(byte[] data) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.unsafe-deserialization
        SerializationUtils.deserialize(data);
        return Mono.empty();
    }

    Mono<ServerResponse> handle(ServerRequest request) {
        // ruleid: java.unsafe-deserialization
        SerializationUtils.deserialize(Base64.getDecoder().decode(request.pathVariable("bin")));
        // ruleid: java.unsafe-deserialization
        SerializationUtils.deserialize(Base64.getDecoder().decode(request.queryParam("bin").orElse("")));
        // ruleid: java.unsafe-deserialization
        SerializationUtils.deserialize(Base64.getDecoder().decode(request.queryParam("bin").orElseGet(() -> "")));
        // ruleid: java.unsafe-deserialization
        SerializationUtils.deserialize(Base64.getDecoder().decode(request.exchange().getRequest().getHeaders().getFirst("X-Bin")));
        var exReq = request.exchange().getRequest();
        // ruleid: java.unsafe-deserialization
        SerializationUtils.deserialize(Base64.getDecoder().decode(exReq.getQueryParams().getFirst("bin")));
        request.exchange().getFormData().flatMap(form -> {
            // ruleid: java.unsafe-deserialization
            SerializationUtils.deserialize(Base64.getDecoder().decode(form.getFirst("bin")));
            return Mono.empty();
        });
        request.bodyToMono(Integer.class).flatMap(n -> {
            // ok: java.unsafe-deserialization
            SerializationUtils.deserialize(String.valueOf(n).getBytes());
            return Mono.empty();
        });
        request.bodyToMono(byte[].class).flatMap(this::loadHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/deser/{bin}"),
            req -> {
                // ruleid: java.unsafe-deserialization
                SerializationUtils.deserialize(Base64.getDecoder().decode(req.pathVariable("bin")));
                return ServerResponse.ok().build();
            }
        );
        return RouterFunctions.route()
            .GET("/fn/deser2/{bin}", req -> {
                // ruleid: java.unsafe-deserialization
                SerializationUtils.deserialize(Base64.getDecoder().decode(req.pathVariable("bin")));
                return ServerResponse.ok().build();
            })
            .build();
    }
}

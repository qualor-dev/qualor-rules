package com.acme.pages.webflux;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.jsoup.Jsoup;
import org.jsoup.safety.Safelist;
import org.owasp.encoder.Encode;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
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
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.util.HtmlUtils;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

// Spring WebFlux annotated controllers returning HTML and ServerHttpResponse writes.
@RestController
class ReactivePageController {
    @GetMapping(value = "/reactive/greet", produces = MediaType.TEXT_HTML_VALUE)
    Mono<String> greetHtml(@RequestParam String name) {
        // ruleid: java.xss
        return Mono.just("<h1>Hello " + name + "</h1>");
    }

    @GetMapping(value = "/reactive/stream", produces = MediaType.TEXT_HTML_VALUE)
    Flux<String> streamHtml(@RequestParam String item) {
        // ruleid: java.xss
        return Flux.just("<p>" + item + "</p>");
    }

    @GetMapping("/reactive/api")
    Mono<String> greetDefault(@RequestParam String name) {
        // Without explicit HTML produces, Mono<String> is treated as non-HTML API output.
        // ok: java.xss
        return Mono.just("Hello " + name);
    }

    @GetMapping(value = "/reactive/json", produces = MediaType.APPLICATION_JSON_VALUE)
    Mono<String> greetJson(@RequestParam String name) {
        // ok: java.xss
        return Mono.just("{\"name\":\"" + name + "\"}");
    }

    @GetMapping("/reactive/entity")
    ResponseEntity<Mono<String>> entityHtml(@RequestParam String name) {
        // ruleid: java.xss
        return ResponseEntity.ok().contentType(MediaType.TEXT_HTML).body(Mono.just("<p>" + name + "</p>"));
    }

    @GetMapping("/reactive/write-html")
    Mono<Void> writeHtml(ServerWebExchange exchange, ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(("<p>" + q + "</p>").getBytes(StandardCharsets.UTF_8))));
    }

    @GetMapping("/reactive/write-html-flush")
    Mono<Void> writeHtmlFlush(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE);
        // ruleid: java.xss
        return response.writeAndFlushWith(Mono.just(Mono.just(response.bufferFactory().wrap(q.getBytes()))));
    }

    @GetMapping("/reactive/write-hdr-var")
    Mono<Void> writeHdrVar(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        var headers = response.getHeaders();
        headers.setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-flush")
    Mono<Void> writeFlush(ServerWebExchange exchange) {
        String h = exchange.getRequest().getHeaders().getFirst("X-Msg");
        exchange.getResponse().getHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE);
        // ruleid: java.xss
        return exchange.getResponse().writeAndFlushWith(Mono.just(Mono.just(exchange.getResponse().bufferFactory().wrap(h.getBytes()))));
    }

    @GetMapping("/reactive/write-ex")
    Mono<Void> writeExchange(ServerWebExchange exchange) {
        String h = exchange.getRequest().getHeaders().getFirst("X-Msg");
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(h.getBytes())));
    }

    @GetMapping("/reactive/write-ex-hdr")
    Mono<Void> writeExchangeHdr(ServerWebExchange exchange) {
        String h = exchange.getRequest().getHeaders().getFirst("X-Msg");
        var hdr = exchange.getResponse().getHeaders();
        hdr.setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(h.getBytes())));
    }

    @GetMapping("/reactive/write-ex-hdr-add")
    Mono<Void> writeExchangeHdrAdd(ServerWebExchange exchange) {
        String h = exchange.getRequest().getHeaders().getFirst("X-Msg");
        var hdr = exchange.getResponse().getHeaders();
        hdr.add("Content-Type", "text/html");
        // ruleid: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(h.getBytes())));
    }

    @GetMapping("/reactive/write-var")
    Mono<Void> writeVar(ServerWebExchange exchange) {
        var req = exchange.getRequest();
        var resp = exchange.getResponse();
        var headers = resp.getHeaders();
        headers.add("Content-Type", "text/html; charset=UTF-8");
        String q = req.getQueryParams().getFirst("q");
        // ruleid: java.xss
        return resp.writeWith(Mono.just(resp.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-var-flush")
    Mono<Void> writeVarFlush(ServerWebExchange exchange) {
        var resp = exchange.getResponse();
        resp.getHeaders().setContentType(MediaType.TEXT_HTML);
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        // ruleid: java.xss
        return resp.writeAndFlushWith(Mono.just(Mono.just(resp.bufferFactory().wrap(q.getBytes()))));
    }

    @GetMapping("/reactive/write-default")
    Mono<Void> writeNoHtmlContentType(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        // No HTML content type set on ServerHttpResponse.
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-json")
    Mono<Void> writeJson(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-overridden")
    Mono<Void> writeOverridden(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-overridden-set")
    Mono<Void> writeOverriddenSet(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-overridden-hdr")
    Mono<Void> writeOverriddenHdr(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        var hdr = response.getHeaders();
        hdr.setContentType(MediaType.TEXT_HTML);
        hdr.setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-overridden")
    Mono<Void> writeExchangeOverridden(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-overridden-set")
    Mono<Void> writeExchangeOverriddenSet(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        exchange.getResponse().getHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-unrelated-headers")
    Mono<Void> writeUnrelatedHeaders(ServerWebExchange exchange, ServerHttpRequest request, ServerHttpResponse response, ServerHttpResponse other) {
        String q = request.getQueryParams().getFirst("q");
        HttpHeaders outbound = new HttpHeaders();
        outbound.setContentType(MediaType.TEXT_HTML);
        other.getHeaders().setContentType(MediaType.TEXT_HTML);
        // ok: java.xss
        response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @PostMapping("/reactive/body")
    Mono<ServerResponse> reactiveBody(
            @RequestBody Mono<String> htmlMono,
            @RequestBody Flux<String> htmlFlux,
            @RequestBody Mono<Integer> numMono,
            @RequestBody Flux<UUID> idsFlux) {
        htmlMono.flatMap(h ->
            // ruleid: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + h + "</p>")
        );
        htmlMono.map(String::trim).flatMap(h ->
            // ruleid: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(h)
        );
        htmlFlux.filter(s -> !s.isEmpty()).doOnNext(h ->
            // ruleid: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(h)
        );
        htmlMono.flatMapMany(h ->
            // ruleid: java.xss
            Flux.just(ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(h))
        );
        htmlMono.flatMapIterable(h -> List.of(h)).flatMap(h ->
            // ruleid: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(h)
        );
        htmlMono.switchIfEmpty(Mono.just("empty")).flatMap(h ->
            // ruleid: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(h)
        );
        htmlMono.defaultIfEmpty("empty").flatMap(h ->
            // ruleid: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(h)
        );
        numMono.flatMap(n ->
            // ok: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + n + "</p>")
        );
        idsFlux.flatMap(id ->
            // ok: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + id + "</p>")
        );
        return ServerResponse.ok().build();
    }
}

// Functional WebFlux endpoints (ServerRequest, ServerResponse, RouterFunctions).
class ReactivePageHandler {
    private Mono<ServerResponse> renderHtml(String value) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.xss
        return ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + value + "</p>");
    }

    Mono<ServerResponse> handle(ServerRequest request, ServerWebExchange exchange) {
        String id = request.pathVariable("id");
        String q = request.queryParam("q").orElse("");
        String q2 = request.queryParam("q2").orElseGet(() -> "");
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + id + "</p>");
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).body(BodyInserters.fromValue("<p>" + q + "</p>"));
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).body(Mono.just("<p>" + q2 + "</p>"), String.class);
        // ruleid: java.xss
        ServerResponse.status(200).contentType(MediaType.APPLICATION_XHTML_XML).bodyValue("<div>" + id + "</div>");
        // ruleid: java.xss
        ServerResponse.ok().header(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE).bodyValue(id);
        // ruleid: java.xss
        ServerResponse.ok().header("Content-Type", "text/html; charset=UTF-8").bodyValue(id);
        ServerResponse.BodyBuilder htmlBuilder = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        htmlBuilder.bodyValue("<p>" + id + "</p>");

        // Exchange and ServerRequest.exchange() sources.
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(request.exchange().getRequest().getHeaders().getFirst("X-Banner"));
        var exReq = request.exchange().getRequest();
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(exReq.getQueryParams().getFirst("msg"));
        request.exchange().getFormData().flatMap(form ->
            // ruleid: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(form.getFirst("bio"))
        );
        exchange.getFormData().flatMap(form ->
            // ruleid: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(form.getFirst("bio"))
        );

        // Safe ServerResponse forms: no HTML content type, JSON, plain text, overridden, encoded/cleaned, template render.
        // ok: java.xss
        ServerResponse.ok().bodyValue(id);
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).bodyValue(id);
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_PLAIN).bodyValue(id);
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).contentType(MediaType.APPLICATION_JSON).bodyValue(id);
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + HtmlUtils.htmlEscape(id) + "</p>");
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + Encode.forHtml(id) + "</p>");
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(Jsoup.clean(id, Safelist.basic()));
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).render("profile", Map.of("name", id));
        // Scalar body type stays clean.
        request.bodyToMono(Integer.class).flatMap(n ->
            // ok: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + n + "</p>")
        );
        // Server-managed attributes and contextPath stay clean.
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(String.valueOf(exchange.getAttributes().get("theme")));
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<base href=\"" + exchange.getRequest().getPath().contextPath().value() + "/\">");
        request.bodyToMono(String.class).flatMap(this::renderHtml);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/page/{name}"),
            req ->
                // ruleid: java.xss
                ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + req.pathVariable("name") + "</p>")
        );
        return RouterFunctions.route()
            .GET("/fn/page2/{name}", req ->
                // ruleid: java.xss
                ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + req.pathVariable("name") + "</p>")
            )
            .build();
    }
}

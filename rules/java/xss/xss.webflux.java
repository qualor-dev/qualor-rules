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

    @GetMapping("/reactive/write-overridden-hdr-set")
    Mono<Void> writeOverriddenHdrSet(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        var hdr = response.getHeaders();
        hdr.setContentType(MediaType.TEXT_HTML);
        hdr.set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-overridden-hdr")
    Mono<Void> writeExchangeOverriddenHdr(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        var hdr = exchange.getResponse().getHeaders();
        hdr.setContentType(MediaType.TEXT_HTML);
        hdr.setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-overridden-hdr-set")
    Mono<Void> writeExchangeOverriddenHdrSet(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        var hdr = exchange.getResponse().getHeaders();
        hdr.setContentType(MediaType.TEXT_HTML);
        hdr.set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-json-then-html")
    Mono<Void> writeJsonThenHtml(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-json-then-html-set")
    Mono<Void> writeJsonThenHtmlSet(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE);
        // ruleid: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-branch-json-then-html")
    Mono<Void> writeBranchJsonThenHtml(ServerHttpRequest request, ServerHttpResponse response, boolean wantJson) {
        String q = request.getQueryParams().getFirst("q");
        if (wantJson) {
            response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
            return response.setComplete();
        }
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-hdr-json-then-html")
    Mono<Void> writeHdrJsonThenHtml(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        var hdr = response.getHeaders();
        hdr.setContentType(MediaType.APPLICATION_JSON);
        hdr.setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-hdr-json-then-html-set")
    Mono<Void> writeHdrJsonThenHtmlSet(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        var hdr = response.getHeaders();
        hdr.setContentType(MediaType.APPLICATION_JSON);
        hdr.set(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE);
        // ruleid: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-json-then-html")
    Mono<Void> writeExchangeJsonThenHtml(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-json-then-html-set")
    Mono<Void> writeExchangeJsonThenHtmlSet(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        exchange.getResponse().getHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE);
        // ruleid: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-hdr-json-then-html")
    Mono<Void> writeExchangeHdrJsonThenHtml(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        var hdr = exchange.getResponse().getHeaders();
        hdr.setContentType(MediaType.APPLICATION_JSON);
        hdr.setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-hdr-json-then-html-set")
    Mono<Void> writeExchangeHdrJsonThenHtmlSet(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        var hdr = exchange.getResponse().getHeaders();
        hdr.setContentType(MediaType.APPLICATION_JSON);
        hdr.set(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE);
        // ruleid: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-other-header-after-json")
    Mono<Void> writeOtherHeaderAfterJson(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().set("X-Note", "html-fragment");
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-xcustom-html-json")
    Mono<Void> writeXCustomHtmlJson(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().set("X-Custom", "1");
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-json-html-json")
    Mono<Void> writeJsonHtmlJson(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-html-json-html")
    Mono<Void> writeHtmlJsonHtml(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-hdr-html-json-html")
    Mono<Void> writeHdrHtmlJsonHtml(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        var hdr = response.getHeaders();
        hdr.setContentType(MediaType.TEXT_HTML);
        hdr.setContentType(MediaType.APPLICATION_JSON);
        hdr.setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-html-cache-control")
    Mono<Void> writeHtmlThenCacheControl(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().setCacheControl("no-store");
        // ruleid: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-html-json-cache-html")
    Mono<Void> writeHtmlJsonCacheControlHtml(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().setCacheControl("no-html");
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-xcustom-html-json")
    Mono<Void> writeExchangeXCustomHtmlJson(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().set("X-Custom", "1");
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-json-html-json")
    Mono<Void> writeExchangeJsonHtmlJson(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-html-json-html")
    Mono<Void> writeExchangeHtmlJsonHtml(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-hdr-html-json-html")
    Mono<Void> writeExchangeHdrHtmlJsonHtml(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        var hdr = exchange.getResponse().getHeaders();
        hdr.setContentType(MediaType.TEXT_HTML);
        hdr.setContentType(MediaType.APPLICATION_JSON);
        hdr.setContentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-html-cache-control")
    Mono<Void> writeExchangeHtmlCacheControl(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        exchange.getResponse().getHeaders().setCacheControl("no-store");
        // ruleid: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-html-json-cache-html")
    Mono<Void> writeExchangeHtmlJsonCacheHtml(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        exchange.getResponse().getHeaders().setCacheControl("no-html");
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-non-html-header-guards")
    Mono<Void> writeNonHtmlHeaderGuards(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().set("X-Custom", "text/html");
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ct-json-set")
    Mono<Void> writeCtJsonSet(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-replace-header")
    Mono<Void> writeReplaceHeader(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().replace(HttpHeaders.CONTENT_TYPE, List.of("text/html"));
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-xcustom-json-html-json")
    Mono<Void> writeXCustomJsonHtmlJson(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().set("X-Custom", "1");
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-origin-json-html-json")
    Mono<Void> writeOriginJsonHtmlJson(ServerHttpRequest request, ServerHttpResponse response) {
        String q = request.getQueryParams().getFirst("q");
        response.getHeaders().setOrigin("https://html.example.com");
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        response.getHeaders().setContentType(MediaType.TEXT_HTML);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return response.writeWith(Mono.just(response.bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-json")
    Mono<Void> writeExchangeJson(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-non-html-header")
    Mono<Void> writeExchangeNonHtmlHeader(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().set("X-Custom", "text/html");
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-ct-json-set")
    Mono<Void> writeExchangeCtJsonSet(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-replace-header")
    Mono<Void> writeExchangeReplaceHeader(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().replace(HttpHeaders.CONTENT_TYPE, List.of("text/html"));
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-xcustom-json-html-json")
    Mono<Void> writeExchangeXCustomJsonHtmlJson(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().set("X-Custom", "1");
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-origin-json-html-json")
    Mono<Void> writeExchangeOriginJsonHtmlJson(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().setOrigin("https://html.example.com");
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        return exchange.getResponse().writeWith(Mono.just(exchange.getResponse().bufferFactory().wrap(q.getBytes())));
    }

    @GetMapping("/reactive/write-ex-other-header-after-json")
    Mono<Void> writeExchangeOtherHeaderAfterJson(ServerWebExchange exchange) {
        String q = exchange.getRequest().getQueryParams().getFirst("q");
        exchange.getResponse().getHeaders().setContentType(MediaType.TEXT_HTML);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);
        exchange.getResponse().getHeaders().set("X-Note", "html-fragment");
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
        htmlMono.map(HtmlUtils::htmlEscape).flatMap(safe ->
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + safe + "</p>")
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
    private String defaultText = "guest";
    private String getDefaultText() { return "guest"; }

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

    private Mono<ServerResponse> renderHtml(String value) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.xss
        return ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + value + "</p>");
    }

    Mono<ServerResponse> handle(ServerRequest request, ServerWebExchange exchange) {
        String id = request.pathVariable("id");
        String q = request.queryParam("q").orElse("");
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + id + "</p>");
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).body(BodyInserters.fromValue("<p>" + q + "</p>"));
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).body(Mono.just("<p>" + request.queryParam("q2").orElseGet(() -> "") + "</p>"), String.class);
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + request.queryParam("q3").orElseGet(() -> defaultText) + "</p>");
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + request.queryParam("q4").orElseGet(this::getDefaultText) + "</p>");
        String orElseDecl = request.queryParam("q").orElseGet(() -> {
            // ok: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>default</p>");
            return "default";
        });
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(orElseDecl);
        String orElseAssign;
        orElseAssign = request.queryParam("q").orElseGet(() -> {
            // ok: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>default</p>");
            return "default";
        });
        // ruleid: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(orElseAssign);
        FakeReq fakeReq = new FakeReq();
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(fakeReq.pathVariable("id"));
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(fakeReq.exchange().getRequest().getQueryParams());
        var fakeHttpReq = fakeReq.exchange().getRequest();
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(fakeHttpReq.getQueryParams());
        fakeReq.exchange().getFormData().flatMap(f ->
            // ok: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(f)
        );
        request.bodyToMono(String.class).flatMapMany(s -> {
            // ok: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>static</p>");
            return Flux.just(s);
        }).flatMap(s ->
            // ruleid: java.xss
            ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(s)
        );
        // ruleid: java.xss
        ServerResponse.status(200).contentType(MediaType.APPLICATION_XHTML_XML).bodyValue("<div>" + id + "</div>");
        // ruleid: java.xss
        ServerResponse.ok().header(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE).bodyValue(id);
        // ruleid: java.xss
        ServerResponse.ok().header("Content-Type", "text/html; charset=UTF-8").bodyValue(id);
        // ruleid: java.xss
        ServerResponse.ok().headers(h -> h.setContentType(MediaType.TEXT_HTML)).bodyValue(id);
        // ruleid: java.xss
        ServerResponse.ok().headers(h -> h.set(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE)).bodyValue(id);
        // ok: java.xss
        ServerResponse.ok().headers(h -> h.setContentType(MediaType.APPLICATION_JSON)).bodyValue(id);
        // ok: java.xss
        ServerResponse.ok().headers(h -> h.setContentType(MediaType.TEXT_HTML)).contentType(MediaType.APPLICATION_JSON).bodyValue(id);
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).headers(h -> h.setContentType(MediaType.APPLICATION_JSON)).bodyValue(id);
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).headers(h -> h.set(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE)).bodyValue(id);
        ServerResponse.BodyBuilder htmlBuilder = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        htmlBuilder.bodyValue("<p>" + id + "</p>");
        ServerResponse.BodyBuilder jsonBuilder = ServerResponse.ok().contentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        jsonBuilder.bodyValue(id);
        // Exact Jsoup.clean sanitizer does not suppress a nested sink in its arguments.
        // ruleid: java.xss
        Jsoup.clean(ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(id).toString(), Safelist.basic());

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
        RequestPath typedPath = exchange.getRequest().getPath();
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<base href=\"" + typedPath.contextPath().value() + "/\">");
        var varPath = exchange.getRequest().getPath();
        // ok: java.xss
        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<base href=\"" + varPath.contextPath().value() + "/\">");
        request.bodyToMono(String.class).flatMap(this::renderHtml);
        return ServerResponse.ok().build();
    }

    Mono<ServerResponse> handleBodyBuilderOverrides(ServerRequest request) {
        String id = request.pathVariable("id");
        ServerResponse.BodyBuilder b1 = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        b1.contentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        b1.bodyValue(id);
        ServerResponse.BodyBuilder b2 = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        b2 = b2.contentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        b2.bodyValue(id);
        ServerResponse.BodyBuilder b3 = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        b3.header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
        // ok: java.xss
        b3.bodyValue(id);
        ServerResponse.BodyBuilder b4 = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        b4.contentType(MediaType.APPLICATION_JSON);
        b4.contentType(MediaType.TEXT_HTML);
        // ruleid: java.xss
        b4.bodyValue(id);
        ServerResponse.BodyBuilder b5 = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        b5.header("X-Foo", "bar");
        b5.contentType(MediaType.APPLICATION_JSON);
        // ok: java.xss
        b5.bodyValue(id);
        ServerResponse.BodyBuilder b6 = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        b6.headers(h -> h.setContentType(MediaType.APPLICATION_JSON));
        // ok: java.xss
        b6.bodyValue(id);
        ServerResponse.BodyBuilder b7 = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        b7.eTag("v1");
        // ruleid: java.xss
        b7.bodyValue(id);
        ServerResponse.BodyBuilder b8 = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        b8.contentType(MediaType.APPLICATION_JSON);
        b8.eTag("html-v1");
        // ok: java.xss
        b8.bodyValue(id);
        ServerResponse.BodyBuilder b9 = ServerResponse.ok().contentType(MediaType.TEXT_HTML);
        b9.contentType(MediaType.APPLICATION_JSON);
        b9.header("X-Note", "html");
        // ok: java.xss
        return b9.bodyValue(id);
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
            .path("/fn/api", b -> b
                .GET("/nested/{name}", req -> {
                    // ruleid: java.xss
                    ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + req.pathVariable("name") + "</p>");
                    // ruleid: java.xss
                    ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(req.exchange().getRequest().getQueryParams().getFirst("q"));
                    var nestedExReq = req.exchange().getRequest();
                    // ruleid: java.xss
                    ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(nestedExReq.getHeaders().getFirst("X-Msg"));
                    req.exchange().getFormData().flatMap(form ->
                        // ruleid: java.xss
                        ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue(form.getFirst("bio"))
                    );
                    return ServerResponse.ok().build();
                })
                .POST("/nested-chained/{name}", req ->
                    // ruleid: java.xss
                    ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + req.pathVariable("name") + "</p>")
                ))
            .nest(RequestPredicates.path("/fn/v2"), b -> b
                .POST("/nested/{name}", req ->
                    // ruleid: java.xss
                    ServerResponse.ok().contentType(MediaType.TEXT_HTML).bodyValue("<p>" + req.pathVariable("name") + "</p>")
                ))
            .build();
    }
}

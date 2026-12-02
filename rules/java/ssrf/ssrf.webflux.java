package com.acme.fetch.webflux;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.http.server.RequestPath;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

// Spring WebFlux annotated controllers and WebClient (direct URI and uriBuilder lambdas).
@RestController
class ReactiveProxyController {
    private static final Map<String, String> ALLOWED_HOSTS = Map.of("eu", "eu.example.com", "us", "us.example.com");
    private WebClient webClient;
    private RestClient restClient;

    record WebhookSpec(String targetUrl, String host) {}
    static class FakeHostBuilder {
        FakeHostBuilder host(String h) { return this; }
        FakeHostBuilder build() { return this; }
        FakeHostBuilder get() { return this; }
        FakeHostBuilder uri(java.util.function.Function<FakeHostBuilder, FakeHostBuilder> fn) { return this; }
        static FakeHostBuilder builder() { return new FakeHostBuilder(); }
    }

    @GetMapping("/reactive/proxy/{id}")
    Mono<String> proxy(
            @PathVariable String id,
            @RequestParam String url,
            @RequestParam String host,
            @RequestParam String scheme,
            @RequestParam String port,
            @RequestHeader("X-UserInfo") String userInfo,
            @CookieValue("region") String region,
            @ModelAttribute WebhookSpec spec,
            @RequestParam int page,
            @RequestParam UUID traceId) {
        // Direct WebClient URI and baseUrl sinks.
        // ruleid: java.ssrf
        webClient.get().uri(url).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        webClient.post().uri(URI.create(url)).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        WebClient.create("https://api.example.com").get().uri(url).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        WebClient.create(url);
        // ruleid: java.ssrf
        RestClient.builder().baseUrl(url).build();
        // ruleid: java.ssrf
        webClient.mutate().baseUrl(spec.targetUrl()).build().get().retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        restClient.mutate().baseUrl(spec.targetUrl()).build().get().retrieve().body(String.class);
        WebClient.Builder wcBuilder = WebClient.builder();
        // ruleid: java.ssrf
        wcBuilder.baseUrl(url);
        RestClient.Builder rcBuilder = RestClient.builder();
        // ruleid: java.ssrf
        rcBuilder.baseUrl(url);

        // WebClient uri(uriBuilder -> ...) sinks setting origin components.
        // ruleid: java.ssrf
        webClient.get().uri(b -> b.host(host).path("/status").build()).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        webClient.get().uri(b -> b.path("/status").host(host).build()).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        webClient.get().uri(b -> b.scheme(scheme).host("api.example.com").path("/status").build()).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        webClient.get().uri(b -> b.port(port).path("/status").build()).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        webClient.get().uri(b -> b.userInfo(userInfo).path("/status").build()).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        WebClient.create().get().uri(b -> b.host(host).path("/status").build()).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        WebClient.builder().baseUrl("https://api.example.com").build().get().uri(b -> b.host(host).path("/status").build()).retrieve().bodyToMono(String.class);
        var createdWc = WebClient.create();
        // ruleid: java.ssrf
        createdWc.get().uri(b -> b.host(host).path("/status").build()).retrieve().bodyToMono(String.class);
        var built = WebClient.builder().baseUrl("https://api.example.com").build();
        // ruleid: java.ssrf
        built.get().uri(b -> b.host(host).path("/status").build()).retrieve().bodyToMono(String.class);
        // RestClient uri(uriBuilder -> ...) as well.
        // ruleid: java.ssrf
        restClient.get().uri(b -> b.host(host).path("/status").build()).retrieve().body(String.class);
        // ruleid: java.ssrf
        RestClient.create().get().uri(b -> b.host(host).path("/status").build()).retrieve().body(String.class);
        // ruleid: java.ssrf
        RestClient.builder().baseUrl("https://api.example.com").build().get().uri(b -> b.host(host).path("/status").build()).retrieve().body(String.class);
        var createdRc = RestClient.create();
        // ruleid: java.ssrf
        createdRc.get().uri(b -> b.host(host).path("/status").build()).retrieve().body(String.class);
        var builtRc = RestClient.builder().baseUrl("https://api.example.com").build();
        // ruleid: java.ssrf
        builtRc.get().uri(b -> b.host(host).path("/status").build()).retrieve().body(String.class);

        // Fixed baseUrl + path / queryParam / pathSegment / URI template variables are safe.
        // ok: java.ssrf
        webClient.get().uri(b -> b.path("/items/{id}").queryParam("q", host).build(id)).retrieve().bodyToMono(String.class);
        // ok: java.ssrf
        webClient.get().uri(b -> b.path("/items/" + id).build()).retrieve().bodyToMono(String.class);
        // ok: java.ssrf
        webClient.get().uri(b -> b.pathSegment("items", id).queryParam("region", region).build()).retrieve().bodyToMono(String.class);
        // ok: java.ssrf
        webClient.get().uri(b -> b.host("api.example.com").path("/items/" + id).build()).retrieve().bodyToMono(String.class);
        // ok: java.ssrf
        webClient.get().uri(b -> b.host(ALLOWED_HOSTS.get(region)).path("/items/" + id).build()).retrieve().bodyToMono(String.class);
        // ok: java.ssrf
        webClient.get().uri("/items/{id}", id).retrieve().bodyToMono(String.class);
        // ok: java.ssrf
        WebClient.create("https://api.example.com").get().uri("/items/" + id).retrieve().bodyToMono(String.class);
        // ok: java.ssrf
        webClient.get().uri("https://api.example.com/status?page=" + page + "&trace=" + traceId).retrieve().bodyToMono(String.class);
        // Unrelated non-WebClient class with a host() or builder().build().get().uri(...) chain is not an SSRF sink.
        // ok: java.ssrf
        new FakeHostBuilder().host(host);
        // ok: java.ssrf
        FakeHostBuilder.builder().build().get().uri(b -> b.host(host).build());
        return Mono.just("ok");
    }

    @PostMapping("/reactive/fetch")
    Mono<String> fetchBody(
            @RequestBody Mono<String> urlMono,
            @RequestBody Flux<String> urlsFlux,
            @RequestBody Mono<WebhookSpec> specMono,
            @RequestBody Mono<Integer> portMono,
            @RequestBody Flux<UUID> idsFlux) {
        urlMono.flatMap(u ->
            // ruleid: java.ssrf
            webClient.get().uri(u).retrieve().bodyToMono(String.class)
        );
        specMono.map(s -> s.host()).flatMap(h ->
            // ruleid: java.ssrf
            webClient.get().uri(b -> b.host(h).path("/hook").build()).retrieve().bodyToMono(String.class)
        );
        urlsFlux.filter(u -> u.startsWith("http")).doOnNext(u ->
            // ruleid: java.ssrf
            webClient.get().uri(u).retrieve().bodyToMono(String.class)
        );
        urlMono.flatMapMany(u ->
            // ruleid: java.ssrf
            webClient.get().uri(u).retrieve().bodyToFlux(String.class)
        );
        urlMono.flatMapIterable(u -> List.of(u)).flatMap(u ->
            // ruleid: java.ssrf
            webClient.get().uri(u).retrieve().bodyToMono(String.class)
        );
        urlMono.switchIfEmpty(Mono.just("https://api.example.com/default")).flatMap(u ->
            // ruleid: java.ssrf
            webClient.get().uri(u).retrieve().bodyToMono(String.class)
        );
        urlMono.defaultIfEmpty("https://api.example.com/default").flatMap(u ->
            // ruleid: java.ssrf
            webClient.get().uri(u).retrieve().bodyToMono(String.class)
        );
        urlMono.map(Integer::parseInt).flatMap(n ->
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.ssrf
            webClient.get().uri("https://host-" + n + ".example.com/status").retrieve().bodyToMono(String.class)
        );
        // Scalar Mono/Flux body types stay clean.
        portMono.flatMap(p ->
            // ok: java.ssrf
            webClient.get().uri("https://api.example.com:" + p + "/health").retrieve().bodyToMono(String.class)
        );
        idsFlux.flatMap(id ->
            // ok: java.ssrf
            webClient.get().uri("https://" + id + ".example.com/health").retrieve().bodyToMono(String.class)
        );
        return Mono.just("ok");
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) {
        // ruleid: java.ssrf
        webClient.get().uri(request.getQueryParams().getFirst("url")).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        webClient.get().uri(exchange.getRequest().getHeaders().getFirst("X-Target")).retrieve().bodyToMono(String.class);
        var req = exchange.getRequest();
        // ruleid: java.ssrf
        webClient.get().uri(req.getURI().toString()).retrieve().bodyToMono(String.class);
        exchange.getFormData().flatMap(form ->
            // ruleid: java.ssrf
            webClient.get().uri(form.getFirst("callback")).retrieve().bodyToMono(String.class)
        );
        // Server-managed attributes and contextPath stay clean.
        Object endpoint = exchange.getAttributes().get("internalEndpoint");
        // ok: java.ssrf
        webClient.get().uri(String.valueOf(endpoint)).retrieve().bodyToMono(String.class);
        // ok: java.ssrf
        webClient.get().uri(exchange.getRequest().getPath().contextPath().value() + "/health").retrieve().bodyToMono(String.class);
        RequestPath typedPath = request.getPath();
        // ok: java.ssrf
        webClient.get().uri(typedPath.contextPath().value() + "/health").retrieve().bodyToMono(String.class);
        var varPath = request.getPath();
        // ok: java.ssrf
        webClient.get().uri(varPath.contextPath().value() + "/health").retrieve().bodyToMono(String.class);
        return Mono.empty();
    }
}

// Functional WebFlux endpoints (ServerRequest and RouterFunctions).
class ReactiveProxyHandler {
    private WebClient webClient;
    private String defaultUrl = "https://api.example.com";
    private String getDefaultUrl() { return "https://api.example.com"; }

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

    private Mono<String> fetchHelper(String url) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.ssrf
        return webClient.get().uri(url).retrieve().bodyToMono(String.class);
    }

    Mono<ServerResponse> handle(ServerRequest request) {
        // ruleid: java.ssrf
        webClient.get().uri("https://" + request.pathVariable("host") + "/info").retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        webClient.get().uri(request.queryParam("url").orElse("https://api.example.com")).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        webClient.get().uri(request.queryParam("url").orElseGet(() -> "https://api.example.com")).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        webClient.get().uri(request.queryParam("url").orElseGet(() -> defaultUrl)).retrieve().bodyToMono(String.class);
        // ruleid: java.ssrf
        webClient.get().uri(request.queryParam("url").orElseGet(this::getDefaultUrl)).retrieve().bodyToMono(String.class);
        String orElseDecl = request.queryParam("url").orElseGet(() -> {
            // ok: java.ssrf
            webClient.get().uri("https://api.example.com/health").retrieve().bodyToMono(String.class);
            return "https://api.example.com";
        });
        // ruleid: java.ssrf
        webClient.get().uri(orElseDecl).retrieve().bodyToMono(String.class);
        String orElseAssign;
        orElseAssign = request.queryParam("url").orElseGet(() -> {
            // ok: java.ssrf
            webClient.get().uri("https://api.example.com/health").retrieve().bodyToMono(String.class);
            return "https://api.example.com";
        });
        // ruleid: java.ssrf
        webClient.get().uri(orElseAssign).retrieve().bodyToMono(String.class);
        FakeReq fakeReq = new FakeReq();
        // ok: java.ssrf
        webClient.get().uri(fakeReq.pathVariable("url")).retrieve().bodyToMono(String.class);
        // ok: java.ssrf
        webClient.get().uri(fakeReq.exchange().getRequest().getQueryParams()).retrieve().bodyToMono(String.class);
        var fakeHttpReq = fakeReq.exchange().getRequest();
        // ok: java.ssrf
        webClient.get().uri(fakeHttpReq.getQueryParams()).retrieve().bodyToMono(String.class);
        fakeReq.exchange().getFormData().flatMap(f ->
            // ok: java.ssrf
            webClient.get().uri(f).retrieve().bodyToMono(String.class)
        );
        request.bodyToMono(String.class).flatMap(u ->
            // ruleid: java.ssrf
            webClient.get().uri(u).retrieve().bodyToMono(String.class)
        );
        request.bodyToMono(String.class).flatMapMany(u -> {
            // ok: java.ssrf
            webClient.get().uri("https://api.example.com/health").retrieve().bodyToMono(String.class);
            return Flux.just(u);
        }).flatMap(u ->
            // ruleid: java.ssrf
            webClient.get().uri(u).retrieve().bodyToMono(String.class)
        );
        // ruleid: java.ssrf
        webClient.get().uri(request.exchange().getRequest().getHeaders().getFirst("X-Url")).retrieve().bodyToMono(String.class);
        var exReq = request.exchange().getRequest();
        // ruleid: java.ssrf
        webClient.get().uri(exReq.getQueryParams().getFirst("url")).retrieve().bodyToMono(String.class);
        request.exchange().getFormData().flatMap(form ->
            // ruleid: java.ssrf
            webClient.get().uri(form.getFirst("url")).retrieve().bodyToMono(String.class)
        );
        request.bodyToMono(Integer.class).flatMap(n ->
            // ok: java.ssrf
            webClient.get().uri("https://host-" + n + ".example.com/status").retrieve().bodyToMono(String.class)
        );
        request.bodyToMono(String.class).flatMap(this::fetchHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/proxy/{host}"),
            req -> {
                // ruleid: java.ssrf
                webClient.get().uri(b -> b.host(req.pathVariable("host")).path("/info").build()).retrieve().bodyToMono(String.class);
                return ServerResponse.ok().build();
            }
        );
        return RouterFunctions.route()
            .GET("/fn/proxy2/{host}", req -> {
                // ruleid: java.ssrf
                webClient.get().uri("https://" + req.pathVariable("host") + "/info").retrieve().bodyToMono(String.class);
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .GET("/nested/{host}", req -> {
                    // ruleid: java.ssrf
                    webClient.get().uri("https://" + req.pathVariable("host") + "/info").retrieve().bodyToMono(String.class);
                    // ruleid: java.ssrf
                    webClient.get().uri(req.exchange().getRequest().getQueryParams().getFirst("url")).retrieve().bodyToMono(String.class);
                    var nestedExReq = req.exchange().getRequest();
                    // ruleid: java.ssrf
                    webClient.get().uri(nestedExReq.getHeaders().getFirst("X-Url")).retrieve().bodyToMono(String.class);
                    req.exchange().getFormData().flatMap(form ->
                        // ruleid: java.ssrf
                        webClient.get().uri(form.getFirst("url")).retrieve().bodyToMono(String.class)
                    );
                    return ServerResponse.ok().build();
                })
                .POST("/nested-chained/{host}", req -> {
                    // ruleid: java.ssrf
                    webClient.get().uri("https://" + req.pathVariable("host") + "/info").retrieve().bodyToMono(String.class);
                    return ServerResponse.ok().build();
                }))
            .nest(RequestPredicates.path("/fn/v2"), b -> b
                .POST("/nested/{host}", req -> {
                    // ruleid: java.ssrf
                    webClient.get().uri("https://" + req.pathVariable("host") + "/info").retrieve().bodyToMono(String.class);
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

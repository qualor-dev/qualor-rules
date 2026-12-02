package com.acme.catalog.webflux;

import java.util.List;
import java.util.UUID;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;
import org.owasp.esapi.ESAPI;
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
import org.w3c.dom.Document;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

// Spring WebFlux request sources flowing into JAXP XPath sinks.
@RestController
class ReactiveXPathController {
    private final XPath xpath = XPathFactory.newInstance().newXPath();
    private Document catalog;

    @PostMapping("/reactive/xpath")
    Mono<Void> queryBody(
            @RequestBody Mono<String> skuMono,
            @RequestBody Flux<String> skusFlux,
            @RequestBody Mono<Integer> idMono,
            @RequestBody Flux<UUID> idsFlux) {
        skuMono.flatMap(sku -> {
            try {
                // ruleid: java.xpath-injection
                xpath.evaluate("//item[@sku='" + sku + "']", catalog);
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        skuMono.map(String::trim).flatMap(sku -> {
            try {
                // ruleid: java.xpath-injection
                xpath.compile("//item[@sku='" + sku + "']");
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        skusFlux.filter(s -> !s.isEmpty()).doOnNext(sku -> {
            try {
                // ruleid: java.xpath-injection
                xpath.evaluate("//item[@sku='" + sku + "']", catalog);
            } catch (XPathExpressionException ignored) {}
        });
        skuMono.flatMapMany(sku -> {
            try {
                // ruleid: java.xpath-injection
                xpath.evaluate("//item[@sku='" + sku + "']", catalog);
            } catch (XPathExpressionException ignored) {}
            return Flux.empty();
        });
        skuMono.flatMapIterable(s -> List.of(s)).flatMap(sku -> {
            try {
                // ruleid: java.xpath-injection
                xpath.evaluate("//item[@sku='" + sku + "']", catalog);
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        skuMono.switchIfEmpty(Mono.just("A1")).flatMap(sku -> {
            try {
                // ruleid: java.xpath-injection
                xpath.evaluate("//item[@sku='" + sku + "']", catalog);
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        skuMono.defaultIfEmpty("A1").flatMap(sku -> {
            try {
                // ruleid: java.xpath-injection
                xpath.evaluate("//item[@sku='" + sku + "']", catalog);
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        // ESAPI-encoded value is safe.
        skuMono.flatMap(sku -> {
            try {
                // ok: java.xpath-injection
                xpath.evaluate("//item[@sku='" + ESAPI.encoder().encodeForXPath(sku) + "']", catalog);
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        // Reactive scalar body types stay clean.
        idMono.flatMap(id -> {
            try {
                // ok: java.xpath-injection
                xpath.evaluate("//item[@id=" + id + "]", catalog);
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        idsFlux.flatMap(id -> {
            try {
                // ok: java.xpath-injection
                xpath.evaluate("//item[@uuid='" + id + "']", catalog);
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) throws XPathExpressionException {
        // ruleid: java.xpath-injection
        xpath.evaluate("//item[@sku='" + request.getQueryParams().getFirst("sku") + "']", catalog);
        // ruleid: java.xpath-injection
        xpath.evaluate("//item[@sku='" + exchange.getRequest().getHeaders().getFirst("X-Sku") + "']", catalog);
        var req = exchange.getRequest();
        // ruleid: java.xpath-injection
        xpath.evaluate("//item[@sku='" + req.getQueryParams().getFirst("sku") + "']", catalog);
        exchange.getFormData().flatMap(form -> {
            try {
                // ruleid: java.xpath-injection
                xpath.evaluate("//item[@sku='" + form.getFirst("sku") + "']", catalog);
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        Object attr = exchange.getAttributes().get("sku");
        // ok: java.xpath-injection
        xpath.evaluate("//item[@sku='" + attr + "']", catalog);
        // ok: java.xpath-injection
        xpath.evaluate("//item[@ctx='" + exchange.getRequest().getPath().contextPath().value() + "']", catalog);
        return Mono.empty();
    }
}

class ReactiveXPathHandler {
    private final XPath xpath = XPathFactory.newInstance().newXPath();
    private Document catalog;

    private Mono<Void> lookupHelper(String sku) {
        try {
            // Method reference passed to flatMap is not followed into the target method.
            // todoruleid: java.xpath-injection
            xpath.evaluate("//item[@sku='" + sku + "']", catalog);
        } catch (XPathExpressionException ignored) {}
        return Mono.empty();
    }

    Mono<ServerResponse> handle(ServerRequest request) throws XPathExpressionException {
        // ruleid: java.xpath-injection
        xpath.evaluate("//item[@sku='" + request.pathVariable("sku") + "']", catalog);
        // ruleid: java.xpath-injection
        xpath.evaluate("//item[@sku='" + request.queryParam("sku").orElse("A1") + "']", catalog);
        // ruleid: java.xpath-injection
        xpath.evaluate("//item[@sku='" + request.queryParam("sku").orElseGet(() -> "A1") + "']", catalog);
        // ruleid: java.xpath-injection
        xpath.evaluate("//item[@sku='" + request.exchange().getRequest().getHeaders().getFirst("X-Sku") + "']", catalog);
        var exReq = request.exchange().getRequest();
        // ruleid: java.xpath-injection
        xpath.evaluate("//item[@sku='" + exReq.getQueryParams().getFirst("sku") + "']", catalog);
        request.exchange().getFormData().flatMap(form -> {
            try {
                // ruleid: java.xpath-injection
                xpath.evaluate("//item[@sku='" + form.getFirst("sku") + "']", catalog);
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        request.bodyToMono(Integer.class).flatMap(n -> {
            try {
                // ok: java.xpath-injection
                xpath.evaluate("//item[@id=" + n + "]", catalog);
            } catch (XPathExpressionException ignored) {}
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::lookupHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/xpath/{sku}"),
            req -> {
                try {
                    // ruleid: java.xpath-injection
                    xpath.evaluate("//item[@sku='" + req.pathVariable("sku") + "']", catalog);
                } catch (XPathExpressionException ignored) {}
                return ServerResponse.ok().build();
            }
        );
        return RouterFunctions.route()
            .GET("/fn/xpath2/{sku}", req -> {
                try {
                    // ruleid: java.xpath-injection
                    xpath.evaluate("//item[@sku='" + req.pathVariable("sku") + "']", catalog);
                } catch (XPathExpressionException ignored) {}
                return ServerResponse.ok().build();
            })
            .build();
    }
}

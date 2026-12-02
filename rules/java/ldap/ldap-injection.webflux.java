package com.acme.directory.webflux;

import java.util.List;
import java.util.UUID;
import org.springframework.http.server.RequestPath;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.ldap.core.AttributesMapper;
import org.springframework.ldap.core.LdapTemplate;
import org.springframework.ldap.support.LdapEncoder;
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

// Spring WebFlux request sources flowing into LDAP filter sinks.
@RestController
class ReactiveLdapController {
    private LdapTemplate ldapTemplate;
    private static final AttributesMapper<String> CN = attrs -> (String) attrs.get("cn").get();

    @PostMapping("/reactive/ldap")
    Mono<Void> searchBody(
            @RequestBody Mono<String> userMono,
            @RequestBody Flux<String> usersFlux,
            @RequestBody Mono<Integer> uidMono,
            @RequestBody Flux<UUID> idsFlux) {
        userMono.flatMap(u -> {
            // ruleid: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + u + ")", CN);
            return Mono.empty();
        });
        userMono.map(String::trim).flatMap(u -> {
            // ruleid: java.ldap-injection
            ldapTemplate.search("ou=users", "(cn=" + u + ")", CN);
            return Mono.empty();
        });
        usersFlux.filter(u -> !u.isEmpty()).doOnNext(u ->
            // ruleid: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + u + ")", CN)
        );
        userMono.flatMapMany(u -> {
            // ruleid: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + u + ")", CN);
            return Flux.empty();
        });
        userMono.flatMapIterable(u -> List.of(u)).flatMap(u -> {
            // ruleid: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + u + ")", CN);
            return Mono.empty();
        });
        userMono.switchIfEmpty(Mono.just("guest")).flatMap(u -> {
            // ruleid: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + u + ")", CN);
            return Mono.empty();
        });
        userMono.defaultIfEmpty("guest").flatMap(u -> {
            // ruleid: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + u + ")", CN);
            return Mono.empty();
        });
        userMono.map(Integer::parseInt).flatMap(n -> {
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.ldap-injection
            ldapTemplate.search("ou=users", "(uidNumber=" + n + ")", CN);
            return Mono.empty();
        });
        // Encoded filter value is safe.
        userMono.flatMap(u -> {
            // ok: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + LdapEncoder.filterEncode(u) + ")", CN);
            return Mono.empty();
        });
        // Reactive scalar body types stay clean.
        uidMono.flatMap(id -> {
            // ok: java.ldap-injection
            ldapTemplate.search("ou=users", "(uidNumber=" + id + ")", CN);
            return Mono.empty();
        });
        idsFlux.flatMap(id -> {
            // ok: java.ldap-injection
            ldapTemplate.search("ou=users", "(entryUUID=" + id + ")", CN);
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) {
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + request.getQueryParams().getFirst("u") + ")", CN);
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + exchange.getRequest().getHeaders().getFirst("X-User") + ")", CN);
        var req = exchange.getRequest();
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + req.getQueryParams().getFirst("u") + ")", CN);
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + form.getFirst("u") + ")", CN);
            return Mono.empty();
        });
        Object attr = exchange.getAttributes().get("user");
        // ok: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + attr + ")", CN);
        // ok: java.ldap-injection
        ldapTemplate.search("ou=users", "(ou=" + exchange.getRequest().getPath().contextPath().value() + ")", CN);
        RequestPath typedPath = request.getPath();
        // ok: java.ldap-injection
        ldapTemplate.search("ou=users", "(ou=" + typedPath.contextPath().value() + ")", CN);
        var varPath = request.getPath();
        // ok: java.ldap-injection
        ldapTemplate.search("ou=users", "(ou=" + varPath.contextPath().value() + ")", CN);
        return Mono.empty();
    }
}

class ReactiveLdapHandler {
    private LdapTemplate ldapTemplate;
    private static final AttributesMapper<String> CN = attrs -> (String) attrs.get("cn").get();
    private String defaultUser = "guest";
    private String getDefaultUser() { return "guest"; }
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

    private Mono<Void> findUser(String user) {
        // Method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + user + ")", CN);
        return Mono.empty();
    }

    Mono<ServerResponse> handle(ServerRequest request) {
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + request.pathVariable("user") + ")", CN);
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + request.queryParam("user").orElse("guest") + ")", CN);
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + request.queryParam("user").orElseGet(() -> "guest") + ")", CN);
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + request.queryParam("user").orElseGet(() -> defaultUser) + ")", CN);
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + request.queryParam("user").orElseGet(this::getDefaultUser) + ")", CN);
        String orElseDecl = request.queryParam("user").orElseGet(() -> {
            // ok: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=guest)", CN);
            return "guest";
        });
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + orElseDecl + ")", CN);
        String orElseAssign;
        orElseAssign = request.queryParam("user").orElseGet(() -> {
            // ok: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=guest)", CN);
            return "guest";
        });
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + orElseAssign + ")", CN);
        FakeReq fakeReq = new FakeReq();
        // ok: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + fakeReq.pathVariable("user") + ")", CN);
        // ok: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + fakeReq.exchange().getRequest().getQueryParams() + ")", CN);
        var fakeHttpReq = fakeReq.exchange().getRequest();
        // ok: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + fakeHttpReq.getQueryParams() + ")", CN);
        fakeReq.exchange().getFormData().flatMap(f -> {
            // ok: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + f + ")", CN);
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMapMany(u -> {
            // ok: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=guest)", CN);
            return Flux.just(u);
        }).flatMap(u -> {
            // ruleid: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + u + ")", CN);
            return Mono.empty();
        });
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + request.exchange().getRequest().getHeaders().getFirst("X-User") + ")", CN);
        var exReq = request.exchange().getRequest();
        // ruleid: java.ldap-injection
        ldapTemplate.search("ou=users", "(uid=" + exReq.getQueryParams().getFirst("u") + ")", CN);
        request.exchange().getFormData().flatMap(form -> {
            // ruleid: java.ldap-injection
            ldapTemplate.search("ou=users", "(uid=" + form.getFirst("u") + ")", CN);
            return Mono.empty();
        });
        request.bodyToMono(Integer.class).flatMap(n -> {
            // ok: java.ldap-injection
            ldapTemplate.search("ou=users", "(uidNumber=" + n + ")", CN);
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::findUser);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/ldap/{user}"),
            req -> {
                // ruleid: java.ldap-injection
                ldapTemplate.search("ou=users", "(uid=" + req.pathVariable("user") + ")", CN);
                return ServerResponse.ok().build();
            }
        );
        return RouterFunctions.route()
            .GET("/fn/ldap2/{user}", req -> {
                // ruleid: java.ldap-injection
                ldapTemplate.search("ou=users", "(uid=" + req.pathVariable("user") + ")", CN);
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .GET("/nested/{user}", req -> {
                    // ruleid: java.ldap-injection
                    ldapTemplate.search("ou=users", "(uid=" + req.pathVariable("user") + ")", CN);
                    // ruleid: java.ldap-injection
                    ldapTemplate.search("ou=users", "(uid=" + req.exchange().getRequest().getQueryParams().getFirst("u") + ")", CN);
                    var nestedExReq = req.exchange().getRequest();
                    // ruleid: java.ldap-injection
                    ldapTemplate.search("ou=users", "(uid=" + nestedExReq.getHeaders().getFirst("X-User") + ")", CN);
                    req.exchange().getFormData().flatMap(form -> {
                        // ruleid: java.ldap-injection
                        ldapTemplate.search("ou=users", "(uid=" + form.getFirst("u") + ")", CN);
                        return Mono.empty();
                    });
                    return ServerResponse.ok().build();
                })
                .POST("/nested-chained/{user}", req -> {
                    // ruleid: java.ldap-injection
                    ldapTemplate.search("ou=users", "(uid=" + req.pathVariable("user") + ")", CN);
                    return ServerResponse.ok().build();
                }))
            .nest(RequestPredicates.path("/fn/v2"), b -> b
                .POST("/nested/{user}", req -> {
                    // ruleid: java.ldap-injection
                    ldapTemplate.search("ou=users", "(uid=" + req.pathVariable("user") + ")", CN);
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

package com.acme.shop.webflux;

import io.r2dbc.spi.Batch;
import io.r2dbc.spi.Connection;
import io.r2dbc.spi.ConnectionFactory;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.data.r2dbc.core.R2dbcEntityOperations;
import org.springframework.data.r2dbc.core.R2dbcEntityTemplate;
import org.springframework.http.server.RequestPath;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.reactive.function.BodyExtractors;
import org.springframework.web.reactive.function.server.RequestPredicates;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

// Spring WebFlux annotated controllers and R2DBC DatabaseClient / Connection sinks.
@RestController
class ReactiveOrderController {
    private static final String SQL_ASC = "SELECT * FROM orders ORDER BY id ASC";
    private static final String SQL_DESC = "SELECT * FROM orders ORDER BY id DESC";
    private DatabaseClient databaseClient;
    private R2dbcEntityTemplate entityTemplate;
    private R2dbcEntityOperations entityOps;
    private ConnectionFactory connectionFactory;

    record OrderFilter(String customer, String status) {}
    static class SqlNote {
        void sql(String text) {}
        void sql(java.util.function.Supplier<String> supplier) {}
        void createStatement(String text) {}
    }

    @GetMapping("/reactive/orders/{customer}")
    Flux<Map<String, Object>> list(
            @PathVariable String customer,
            @RequestParam String sort,
            @RequestHeader("X-Tenant") String tenant,
            @CookieValue("region") String region,
            @ModelAttribute OrderFilter filter,
            @RequestParam int limit,
            @RequestParam UUID requestId) {
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql(() -> "SELECT * FROM orders ORDER BY " + sort).fetch().all();
        // Constant-SQL ternary Supplier lambdas stay clean; tainted ternary branches still fire.
        // ok: java.sql-injection
        databaseClient.sql(() -> "asc".equals(sort) ? "SELECT * FROM orders ORDER BY id ASC" : "SELECT * FROM orders ORDER BY id DESC").fetch().all();
        // ok: java.sql-injection
        databaseClient.sql(() -> "asc".equals(sort) ? SQL_ASC : SQL_DESC).fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql(() -> "asc".equals(sort) ? ("SELECT * FROM orders ORDER BY " + sort) : "SELECT * FROM orders").fetch().all();
        databaseClient.sql(() -> {
            String q = "SELECT * FROM orders WHERE tenant = '" + tenant + "'";
            // ruleid: java.sql-injection
            return q;
        }).fetch().all();
        databaseClient.sql(() -> {
            String ignored = tenant;
            // ok: java.sql-injection
            return "SELECT * FROM orders";
        }).fetch().all();
        databaseClient.sql(() -> {
            // ok: java.sql-injection
            return "asc".equals(sort) ? "SELECT * FROM orders ORDER BY id ASC" : "SELECT * FROM orders ORDER BY id DESC";
        }).fetch().all();
        // ruleid: java.sql-injection
        entityTemplate.getDatabaseClient().sql("SELECT * FROM orders WHERE region = '" + region + "'").fetch().all();
        // ruleid: java.sql-injection
        entityTemplate.getDatabaseClient().sql(() -> "SELECT * FROM orders WHERE region = '" + region + "'").fetch().all();
        // ruleid: java.sql-injection
        entityOps.getDatabaseClient().sql("SELECT * FROM orders WHERE region = '" + region + "'").fetch().all();
        // ruleid: java.sql-injection
        entityOps.getDatabaseClient().sql(() -> "SELECT * FROM orders WHERE region = '" + region + "'").fetch().all();
        // ruleid: java.sql-injection
        DatabaseClient.create(connectionFactory).sql("SELECT * FROM orders WHERE status = '" + filter.status() + "'").fetch().all();
        // ruleid: java.sql-injection
        DatabaseClient.create(connectionFactory).sql(() -> "SELECT * FROM orders WHERE status = '" + filter.status() + "'").fetch().all();
        // ruleid: java.sql-injection
        DatabaseClient.builder().connectionFactory(connectionFactory).build().sql("SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();
        // ruleid: java.sql-injection
        DatabaseClient.builder().connectionFactory(connectionFactory).build().sql(() -> "SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();
        var createdClient = DatabaseClient.create(connectionFactory);
        // ruleid: java.sql-injection
        createdClient.sql("SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();
        // ruleid: java.sql-injection
        createdClient.sql(() -> "SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();
        var templateClient = entityTemplate.getDatabaseClient();
        // ruleid: java.sql-injection
        templateClient.sql("SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();
        // ruleid: java.sql-injection
        templateClient.sql(() -> "SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();
        var opsClient = entityOps.getDatabaseClient();
        // ruleid: java.sql-injection
        opsClient.sql("SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();
        // ruleid: java.sql-injection
        opsClient.sql(() -> "SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();
        var client = DatabaseClient.builder().connectionFactory(connectionFactory).build();
        // ruleid: java.sql-injection
        client.sql("SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();
        // ruleid: java.sql-injection
        client.sql(() -> "SELECT * FROM orders WHERE customer = '" + customer + "'").fetch().all();

        // Unrelated classes with sql() / createStatement() methods are not R2DBC sinks.
        SqlNote note = new SqlNote();
        // ok: java.sql-injection
        note.sql("SELECT * FROM orders WHERE customer = '" + customer + "'");
        // ok: java.sql-injection
        note.sql(() -> "SELECT * FROM orders WHERE customer = '" + customer + "'");
        // ok: java.sql-injection
        note.createStatement("SELECT * FROM orders WHERE customer = '" + customer + "'");

        // Bound parameters with constant SQL are safe.
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE customer = :customer").bind("customer", customer).fetch().all();
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE tenant = $1").bind(0, tenant).fetch().all();
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE region = :region").bindValues(Map.of("region", region)).fetch().all();
        // ok: java.sql-injection
        databaseClient.sql(() -> "SELECT * FROM orders WHERE customer = :customer").bind("customer", customer).fetch().all();
        // Scalar parameters are converted by Spring WebFlux.
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM orders LIMIT " + limit + " -- " + requestId).fetch().all();
        return Flux.empty();
    }

    @PostMapping("/reactive/orders")
    Mono<Void> create(
            @RequestBody Mono<String> noteMono,
            @RequestBody Flux<String> tagsFlux,
            @RequestBody Mono<OrderFilter> filterMono,
            @RequestBody Mono<Integer> countMono,
            @RequestBody Flux<UUID> idsFlux) {
        noteMono.flatMap(note ->
            // ruleid: java.sql-injection
            databaseClient.sql("INSERT INTO notes VALUES ('" + note + "')").then()
        );
        filterMono.map(f -> f.customer()).flatMap(c ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM orders WHERE customer = '" + c + "'").then()
        );
        tagsFlux.filter(t -> !t.isEmpty()).doOnNext(t ->
            // ruleid: java.sql-injection
            databaseClient.sql("DELETE FROM tags WHERE name = '" + t + "'").then()
        );
        noteMono.flatMapMany(note ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM notes WHERE body = '" + note + "'").fetch().all()
        );
        noteMono.flatMapIterable(note -> List.of(note)).flatMap(item ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM notes WHERE body = '" + item + "'").then()
        );
        noteMono.switchIfEmpty(Mono.just("anon")).flatMap(note ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM notes WHERE body = '" + note + "'").then()
        );
        noteMono.defaultIfEmpty("anon").flatMap(note ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM notes WHERE body = '" + note + "'").then()
        );
        noteMono.map(Integer::parseInt).flatMap(n ->
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.sql-injection
            databaseClient.sql("SELECT * FROM notes WHERE id = " + n).then()
        );
        // Reactive scalar body types cannot carry SQL.
        countMono.flatMap(count ->
            // ok: java.sql-injection
            databaseClient.sql("SELECT * FROM orders LIMIT " + count).then()
        );
        idsFlux.flatMap(id ->
            // ok: java.sql-injection
            databaseClient.sql("SELECT * FROM orders WHERE id = '" + id + "'").then()
        );
        // Bound parameter inside a reactive pipeline is safe.
        noteMono.flatMap(note ->
            // ok: java.sql-injection
            databaseClient.sql("INSERT INTO notes VALUES (:note)").bind("note", note).then()
        );
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request, Connection conn, Batch batch) {
        String q = request.getQueryParams().getFirst("q");
        // ruleid: java.sql-injection
        conn.createStatement("SELECT * FROM items WHERE name = '" + q + "'").execute();
        // ok: java.sql-injection
        conn.createStatement("SELECT * FROM items WHERE name = $1").bind(0, q).execute();
        // ruleid: java.sql-injection
        batch.add("DELETE FROM items WHERE tag = '" + request.getHeaders().getFirst("X-Tag") + "'");
        // ruleid: java.sql-injection
        conn.createBatch().add("SELECT 1").add("DELETE FROM items WHERE path = '" + request.getPath().value() + "'").execute();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM items WHERE uri = '" + request.getURI().toString() + "'").then();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM items WHERE cookie = '" + request.getCookies().getFirst("sid").getValue() + "'").then();
        request.getBody().flatMap(buf ->
            // ruleid: java.sql-injection
            databaseClient.sql("INSERT INTO raw VALUES ('" + buf.toString() + "')").then()
        );
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM audit WHERE remote = '" + request.getRemoteAddress() + "'").then();
        // getLocalAddress() is the server's own listening socket address, not attacker input.
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM audit WHERE local = '" + request.getLocalAddress() + "'").then();

        // Chained and var-held ServerWebExchange.getRequest().
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM items WHERE q = '" + exchange.getRequest().getQueryParams().getFirst("q") + "'").then();
        var req = exchange.getRequest();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM items WHERE h = '" + req.getHeaders().getFirst("X-H") + "'").then();

        // Form and multipart data on ServerWebExchange.
        exchange.getFormData().flatMap(form ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM users WHERE name = '" + form.getFirst("name") + "'").then()
        );
        exchange.getMultipartData().flatMap(parts ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM uploads WHERE key = '" + parts.getFirst("file").name() + "'").then()
        );

        // ConnectionFactory reactive pipelines (Mono.from, Flux.from, Mono.usingWhen, Flux.usingWhen).
        Mono.from(connectionFactory.create()).flatMapMany(c ->
            // ruleid: java.sql-injection
            c.createStatement("SELECT * FROM items WHERE name = '" + q + "'").execute()
        );
        Mono.from(connectionFactory.create()).flatMapMany(c ->
            // ok: java.sql-injection
            c.createStatement("SELECT * FROM items WHERE name = $1").bind(0, q).execute()
        );
        Flux.from(connectionFactory.create()).flatMap(c ->
            // ruleid: java.sql-injection
            c.createStatement("SELECT * FROM items WHERE name = '" + q + "'").execute()
        );
        Mono.usingWhen(
            connectionFactory.create(),
            c ->
                // ruleid: java.sql-injection
                c.createStatement("SELECT * FROM items WHERE name = '" + q + "'").execute(),
            c -> Mono.empty()
        );
        Flux.usingWhen(
            connectionFactory.create(),
            c ->
                // ruleid: java.sql-injection
                c.createBatch().add("DELETE FROM items WHERE name = '" + q + "'").execute(),
            c -> Mono.empty()
        );

        // Server-managed exchange attributes, contextPath (chained, typed, var), and HTTP method/request id.
        Object principal = exchange.getAttributes().get("principal");
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM users WHERE role = '" + principal + "'").then();
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM audit WHERE ctx = '" + exchange.getRequest().getPath().contextPath().value() + "'").then();
        RequestPath typedPath = request.getPath();
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM audit WHERE ctx = '" + typedPath.contextPath().value() + "'").then();
        var varPath = request.getPath();
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM audit WHERE ctx = '" + varPath.contextPath().value() + "'").then();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM audit WHERE app = '" + varPath.pathWithinApplication().value() + "'").then();
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM audit WHERE method = '" + exchange.getRequest().getMethod() + "'").then();
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM audit WHERE req_id = '" + exchange.getRequest().getId() + "'").then();
        return Mono.empty();
    }
}

// Functional WebFlux endpoints (ServerRequest and RouterFunctions).
class ReactiveOrderHandler {
    private DatabaseClient databaseClient;
    private String defaultQuery = "none";

    private String getDefaultQuery() {
        return "none";
    }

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

    private Mono<Void> runQuery(String sqlPart) {
        // A method reference passed to flatMap is not followed into the target method.
        // todoruleid: java.sql-injection
        return databaseClient.sql("SELECT * FROM items WHERE name = '" + sqlPart + "'").then();
    }

    Mono<ServerResponse> handle(ServerRequest request) {
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE id = '" + request.pathVariable("id") + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE id = '" + request.pathVariables().get("id") + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE q = '" + request.queryParam("q").orElse("none") + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE q = '" + request.queryParam("q").orElseGet(() -> "none") + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE q = '" + request.queryParam("q").orElseGet(() -> defaultQuery) + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE q = '" + request.queryParam("q").orElseGet(this::getDefaultQuery) + "'").fetch().all();
        // Constant sink inside orElseGet fallback block must stay clean; assigned variable stays tainted.
        String orElseDecl = request.queryParam("q").orElseGet(() -> {
            // ok: java.sql-injection
            databaseClient.sql("SELECT default_theme FROM config").then();
            return "default";
        });
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE q = '" + orElseDecl + "'").fetch().all();
        String orElseAssign;
        orElseAssign = request.queryParam("q").orElseGet(() -> {
            // ok: java.sql-injection
            databaseClient.sql("SELECT default_theme FROM config").then();
            return "default";
        });
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE q = '" + orElseAssign + "'").fetch().all();
        // Unrelated non-RouterFunctions object with matching method names stays clean.
        FakeReq fakeReq = new FakeReq();
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE id = '" + fakeReq.pathVariable("id") + "'").fetch().all();
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE q = '" + fakeReq.exchange().getRequest().getQueryParams() + "'").fetch().all();
        var fakeHttpReq = fakeReq.exchange().getRequest();
        // ok: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE q = '" + fakeHttpReq.getQueryParams() + "'").fetch().all();
        fakeReq.exchange().getFormData().flatMap(f ->
            // ok: java.sql-injection
            databaseClient.sql("SELECT * FROM orders WHERE f = '" + f + "'").then()
        );
        request.queryParam("q").map(String::trim).ifPresent(q ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM orders WHERE q = '" + q + "'").fetch().all()
        );
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE p = '" + request.queryParams().getFirst("p") + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE h = '" + request.headers().firstHeader("X-Key") + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE c = '" + request.cookies().getFirst("sid").getValue() + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE u = '" + request.uri().toString() + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE b = '" + request.uriBuilder().build() + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE path = '" + request.path() + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE pc = '" + request.pathContainer().value() + "'").fetch().all();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM orders WHERE ra = '" + request.remoteAddress().map(Object::toString).orElse("") + "'").fetch().all();
        request.bodyToMono(String.class).flatMap(body ->
            // ruleid: java.sql-injection
            databaseClient.sql("INSERT INTO logs VALUES ('" + body + "')").then()
        );
        // Chained Reactor pipelines from call-expression sources keep taint without poisoning constant sinks.
        request.bodyToMono(String.class).flatMapMany(s -> {
            // ok: java.sql-injection
            databaseClient.sql("SELECT 1").then();
            return Flux.just(s);
        }).flatMap(item ->
            // ruleid: java.sql-injection
            databaseClient.sql("INSERT INTO logs VALUES ('" + item + "')").then()
        );
        request.bodyToMono(String.class).concatMap(s ->
            // ruleid: java.sql-injection
            databaseClient.sql("INSERT INTO logs VALUES ('" + s + "')").then()
        );
        request.bodyToMono(String.class).switchMap(s ->
            // ruleid: java.sql-injection
            databaseClient.sql("INSERT INTO logs VALUES ('" + s + "')").then()
        );
        request.bodyToMono(String.class).filterWhen(s ->
            Mono.just(!s.isEmpty())
        ).doOnSuccess(s ->
            // ruleid: java.sql-injection
            databaseClient.sql("INSERT INTO logs VALUES ('" + s + "')").then()
        );
        request.bodyToFlux(String.class).flatMap(line ->
            // ruleid: java.sql-injection
            databaseClient.sql("INSERT INTO logs VALUES ('" + line + "')").then()
        );
        request.body(BodyExtractors.toMono(String.class)).flatMap(raw ->
            // ruleid: java.sql-injection
            databaseClient.sql("INSERT INTO logs VALUES ('" + raw + "')").then()
        );
        request.formData().flatMap(form ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM users WHERE name = '" + form.getFirst("name") + "'").then()
        );
        request.multipartData().flatMap(mp ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM uploads WHERE name = '" + mp.getFirst("f").name() + "'").then()
        );
        // Through ServerRequest.exchange().
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM logs WHERE q = '" + request.exchange().getRequest().getQueryParams().getFirst("q") + "'").then();
        var exReq = request.exchange().getRequest();
        // ruleid: java.sql-injection
        databaseClient.sql("SELECT * FROM logs WHERE h = '" + exReq.getHeaders().getFirst("X-H") + "'").then();
        request.exchange().getFormData().flatMap(form ->
            // ruleid: java.sql-injection
            databaseClient.sql("SELECT * FROM logs WHERE f = '" + form.getFirst("f") + "'").then()
        );
        // Scalar body types stay clean.
        request.bodyToMono(Integer.class).flatMap(n ->
            // ok: java.sql-injection
            databaseClient.sql("SELECT * FROM orders LIMIT " + n).then()
        );
        request.bodyToFlux(Long.class).flatMap(id ->
            // ok: java.sql-injection
            databaseClient.sql("SELECT * FROM orders WHERE id = " + id).then()
        );
        request.bodyToMono(String.class).flatMap(this::runQuery);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        RouterFunction<ServerResponse> single = RouterFunctions.route(
            RequestPredicates.GET("/fn/single/{id}"),
            req -> {
                // ruleid: java.sql-injection
                databaseClient.sql("SELECT * FROM orders WHERE id = '" + req.pathVariable("id") + "'").fetch().all();
                return ServerResponse.ok().build();
            }
        );
        return RouterFunctions.route()
            .GET("/fn/builder/{id}", req -> {
                // ruleid: java.sql-injection
                databaseClient.sql("SELECT * FROM orders WHERE id = '" + req.pathVariable("id") + "'").fetch().all();
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .GET("/nested/{id}", req -> {
                    // ruleid: java.sql-injection
                    databaseClient.sql("SELECT * FROM orders WHERE id = '" + req.pathVariable("id") + "'").fetch().all();
                    // ruleid: java.sql-injection
                    databaseClient.sql("SELECT * FROM orders WHERE q = '" + req.exchange().getRequest().getQueryParams().getFirst("q") + "'").fetch().all();
                    var nestedExReq = req.exchange().getRequest();
                    // ruleid: java.sql-injection
                    databaseClient.sql("SELECT * FROM orders WHERE h = '" + nestedExReq.getHeaders().getFirst("X-H") + "'").fetch().all();
                    req.exchange().getFormData().flatMap(form ->
                        // ruleid: java.sql-injection
                        databaseClient.sql("SELECT * FROM orders WHERE f = '" + form.getFirst("f") + "'").then()
                    );
                    return ServerResponse.ok().build();
                })
                .POST("/nested-chained/{id}", req -> {
                    // ruleid: java.sql-injection
                    databaseClient.sql("SELECT * FROM orders WHERE id = '" + req.pathVariable("id") + "'").then();
                    return ServerResponse.ok().build();
                }))
            .nest(RequestPredicates.path("/fn/v2"), b -> b
                .POST("/nested/{id}", req -> {
                    // ruleid: java.sql-injection
                    databaseClient.sql("SELECT * FROM orders WHERE id = '" + req.pathVariable("id") + "'").fetch().all();
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

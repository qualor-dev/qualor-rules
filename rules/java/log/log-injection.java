package com.acme.audit;

import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.QueryParam;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.text.StringEscapeUtils;
import org.owasp.encoder.Encode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;
import org.slf4j.event.Level;
import org.slf4j.spi.LoggingEventBuilder;
import org.springframework.http.HttpEntity;
import org.springframework.http.RequestEntity;
import org.springframework.http.server.RequestPath;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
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

// Servlet: SLF4J Logger, LoggerFactory, SLF4J 2.0 fluent LoggingEventBuilder, sanitizers.
public class AuditServlet extends HttpServlet {
    private static final Logger LOGGER = LoggerFactory.getLogger(AuditServlet.class);
    private static final Pattern CRLF_PATTERN = Pattern.compile("[\\r\\n]+");
    private static final Marker AUDIT = MarkerFactory.getMarker("AUDIT");
    private Logger injectedLogger;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String user = req.getParameter("user");
        String agent = req.getHeader("User-Agent");
        String repl = req.getParameter("repl");

        // SLF4J classic methods (concatenation and {} placeholder arguments do not escape CR/LF).
        // ruleid: java.log-injection
        LOGGER.trace("user=" + user);
        // ruleid: java.log-injection
        injectedLogger.info("injected={}", user);
        // Non-logging methods on Logger must stay quiet.
        // ok: java.log-injection
        LOGGER.equals(user);
        // ok: java.log-injection
        LOGGER.atInfo().addMarker(MarkerFactory.getMarker(user)).log("constant");
        // ruleid: java.log-injection
        LOGGER.debug("user={}", user);
        // ruleid: java.log-injection
        LOGGER.info("action={} user={}", "login", user);
        // ruleid: java.log-injection
        LOGGER.warn(AUDIT, "agent={}", agent);
        // ruleid: java.log-injection
        LOGGER.error("failed for " + user);

        // LoggerFactory inline and var-held.
        // ruleid: java.log-injection
        LoggerFactory.getLogger(AuditServlet.class).info("user={}", user);
        var localLog = LoggerFactory.getLogger("audit");
        // ruleid: java.log-injection
        localLog.warn("user={}", user);
        // ok: java.log-injection
        localLog.equals(user);

        // SLF4J 2.0 fluent API (atTrace/atDebug/atInfo/atWarn/atError/atLevel/makeLoggingEventBuilder
        // + log/addArgument/setMessage/addKeyValue, including Supplier<?> lambdas).
        // ruleid: java.log-injection
        LOGGER.atTrace().log("user={}", user);
        // ruleid: java.log-injection
        LOGGER.atDebug().setMessage("user=" + user).log();
        // ruleid: java.log-injection
        LOGGER.atInfo().log("user=" + user);
        // ruleid: java.log-injection
        LOGGER.atLevel(Level.INFO).log("user={}", user);
        // ruleid: java.log-injection
        LOGGER.makeLoggingEventBuilder(Level.WARN).addArgument(user).log("user={}");
        // ruleid: java.log-injection
        LOGGER.atWarn().addArgument(user).log("user={}");
        // Known limit: SLF4J 2.0 fluent Supplier<?> lambdas (addArgument(() -> x)) are not matched.
        // todoruleid: java.log-injection
        LOGGER.atInfo().addArgument(() -> user).log("user={}");
        // ruleid: java.log-injection
        LOGGER.atError().addKeyValue("user", user).log("failed");
        LoggingEventBuilder eb = LOGGER.atInfo();
        // ruleid: java.log-injection
        eb.log("user={}", user);
        // ok: java.log-injection
        eb.addMarker(MarkerFactory.getMarker(user)).log("constant");

        // Safe: CR + LF stripped via chained replace (String, char, mixed) with safe literal replacements.
        // ok: java.log-injection
        LOGGER.info("user={}", user.replace("\r", "").replace("\n", ""));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replace("\n", "_").replace("\r", "_"));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replace('\r', ' ').replace('\n', ' '));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replace('\n', '_').replace('\r', '_'));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replace("\r", "").replace('\n', '_'));

        // Incomplete or unsafe replace MUST still fire!
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replace("\n", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replace("\r", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replace("\t", "").replace("\n", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replace("\r", "").replace("\t", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replace("\r", repl).replace("\n", "_"));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replace("\r", "_").replace("\n", "\r"));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replace('\r', '_').replace('\n', '\n'));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replace("\r", repl).replace("\n", repl));

        // Safe: replaceAll removing both CR and LF with safe literal replacement.
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\\r\\n]+", "_"));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\r\n]", ""));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("\\R", " "));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("\\s+", " "));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("\\p{Cntrl}", ""));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\\x00-\\x1f]", ""));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[^\\x20-\\x7e]", "_"));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[^\\x20-\\x7E]+", "_"));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[^\\p{Print}]+", "_"));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("\\P{Print}+", "_"));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[^a-zA-Z0-9._-]", "_"));
        // ok: java.log-injection
        LOGGER.info("user={}", user.replaceAll("\\r|\\n", ""));
        // ok: java.log-injection
        LOGGER.info("user={}", Pattern.compile("[\\r\\n]+").matcher(user).replaceAll("_"));
        // ok: java.log-injection
        LOGGER.info("user={}", CRLF_PATTERN.matcher(user).replaceAll("_"));

        // Unsafe replaceAll patterns or backreference/newline replacements MUST still fire!
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("\\n", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\\r\\n]", "$0"));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\\r\\n]", "\n"));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[^a-z\\n]", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[^\\W]", ""));
        // Escaped backslash literals (`\\r` = literal backslash + 'r') and class intersection (`&&`)
        // do NOT strip CR/LF and must still fire.
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\\\\r\\\\n]", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\\\\r\\\\n]+", "_"));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\\\\r\\n]", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[a&&\\r\\n]", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\\r&&\\n]", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[\\\\x00-\\\\x1f]", ""));
        // ruleid: java.log-injection
        LOGGER.info("user={}", user.replaceAll("[a&&\\x00-\\x1f]", ""));

        // Safe: URL encoding, Base64, escapeJava, OWASP Encode.forJava, UUID, numeric conversions.
        // ok: java.log-injection
        LOGGER.info("user={}", URLEncoder.encode(user, StandardCharsets.UTF_8));
        // ok: java.log-injection
        LOGGER.info("user={}", Base64.getEncoder().encodeToString(user.getBytes(StandardCharsets.UTF_8)));
        // ok: java.log-injection
        LOGGER.info("user={}", Base64.getUrlEncoder().encodeToString(user.getBytes(StandardCharsets.UTF_8)));
        // ok: java.log-injection
        LOGGER.info("user={}", StringEscapeUtils.escapeJava(user));
        // ok: java.log-injection
        LOGGER.info("user={}", org.apache.commons.lang3.StringEscapeUtils.escapeJava(user));
        // ok: java.log-injection
        LOGGER.info("user={}", Encode.forJava(user));
        // ok: java.log-injection
        LOGGER.info("id={}", UUID.fromString(user));
        // ok: java.log-injection
        LOGGER.info("n={}", Integer.parseInt(user));
        // ok: java.log-injection
        LOGGER.info("d={}", Double.parseDouble(user));
        // ok: java.log-injection
        LOGGER.info("b={}", Boolean.parseBoolean(user));
        // ok: java.log-injection
        LOGGER.info("health check ok");

        // HTML encoding does NOT neutralize CR/LF in logs and must still fire.
        // ruleid: java.log-injection
        LOGGER.info("user={}", Encode.forHtml(user));

        // Nested sink inside a sanitizer call must still fire (proves exact: true).
        String encoded = URLEncoder.encode(
            ((java.util.function.Supplier<String>) () -> {
                // ruleid: java.log-injection
                LOGGER.info("nested={}", user);
                return user;
            }).get(),
            StandardCharsets.UTF_8
        );
        // ok: java.log-injection
        LOGGER.info("encoded={}", encoded);

        String cleanedRep = ((java.util.function.Supplier<String>) () -> {
            // ruleid: java.log-injection
            LOGGER.info("nested-rep={}", user);
            return user;
        }).get().replace("\r", "").replace("\n", "");
        // ok: java.log-injection
        LOGGER.info("cleanedRep={}", cleanedRep);

        String cleanedRe = ((java.util.function.Supplier<String>) () -> {
            // ruleid: java.log-injection
            LOGGER.info("nested-re={}", user);
            return user;
        }).get().replaceAll("[\\r\\n]+", "_");
        // ok: java.log-injection
        LOGGER.info("cleanedRe={}", cleanedRe);

        // Known limit: two-statement sequential replace is not tracked as combined CR+LF stripping.
        String step1 = user.replace("\r", "");
        String step2 = step1.replace("\n", "");
        // todook: java.log-injection
        LOGGER.info("step2={}", step2);
    }

    static class Outer {
        enum InnerAction {
            OPEN, CLOSE
        }
    }

    void nestedLimitCheck(HttpServletRequest req) {
        String key = req.getParameter("act");
        // Known limit: an enum nested in a nested class, named from outside that class, is not recognised.
        // todook: java.log-injection
        LOGGER.info("inner={}", Outer.InnerAction.valueOf(key));
    }

    void javaxServlet(javax.servlet.http.HttpServletRequest req) {
        // ruleid: java.log-injection
        LOGGER.info("q={}", req.getParameter("q"));
    }

    void jakartaRaw(jakarta.servlet.ServletRequest req) {
        // ruleid: java.log-injection
        LOGGER.info("q={}", req.getParameter("q"));
    }

    void javaxRaw(javax.servlet.ServletRequest req) {
        // ruleid: java.log-injection
        LOGGER.info("q={}", req.getParameter("q"));
    }
}

// Lombok @Slf4j before @RestController.
@Slf4j
@RestController
class LombokSlf4jController {
    private static final Map<String, String> EVENTS = Map.of(
        "in", "SIGN_IN",
        "out", "SIGN_OUT"
    );

    enum Action {
        CREATE, DELETE
    }

    @GetMapping("/audit/{event}")
    String record(
            @PathVariable String event,
            @RequestParam String note,
            @RequestHeader("X-Trace") String trace,
            @RequestParam long id,
            @RequestParam UUID uid) {

        // ruleid: java.log-injection
        log.info("event={} note={}", event, note);
        // ruleid: java.log-injection
        log.warn("trace=" + trace);
        // ruleid: java.log-injection
        log.atError().log("note={}", note);
        // ruleid: java.log-injection
        log.atLevel(Level.WARN).log("note={}", note);

        // StringBuilder / StringBuffer propagators.
        StringBuilder sb = new StringBuilder();
        sb.append("note=");
        sb.append(note);
        // ruleid: java.log-injection
        log.info(sb.toString());

        StringBuilder chain = new StringBuilder();
        chain.append("event=").append(event);
        // ruleid: java.log-injection
        log.info(chain.toString());

        StringBuilder ins = new StringBuilder("note=");
        ins.insert(5, note);
        // ruleid: java.log-injection
        log.info(ins.toString());

        StringBuffer rep = new StringBuffer("note=X");
        rep.replace(5, 6, note);
        // ruleid: java.log-injection
        log.info(rep.toString());

        // Safe: allow-lists (Map.of, enum valueOf) and scalar parameters.
        // ok: java.log-injection
        log.info("event={}", EVENTS.get(event));
        // ok: java.log-injection
        log.info("event={}", EVENTS.getOrDefault(event, "UNKNOWN"));
        // ok: java.log-injection
        log.info("event={}", Map.of("a", "A").get(event));
        // ok: java.log-injection
        log.info("event={}", Map.of("a", "A").getOrDefault(event, "A"));
        // Request-data fallback stays tainted.
        // ruleid: java.log-injection
        log.info("event={}", EVENTS.getOrDefault("in", note));

        // ok: java.log-injection
        log.info("action={}", Action.valueOf(event));
        // ok: java.log-injection
        log.info("action={}", Enum.valueOf(Action.class, event));
        // ok: java.log-injection
        log.info("action={}", java.lang.Enum.valueOf(Action.class, event));
        // ok: java.log-injection
        log.info("action={}", LombokSlf4jController.Action.valueOf(event));
        // ok: java.log-injection
        log.info("action={}", TopAuditKind.valueOf(event));
        // ok: java.log-injection
        log.info("id={} uid={}", id, uid);

        return "ok";
    }

    @PostMapping("/audit/body")
    void bodyLog(
            @RequestBody AuditPayload payload,
            @RequestPart("memo") String memo,
            @ModelAttribute AuditPayload model) {
        // ruleid: java.log-injection
        log.info("payload={}", payload.getNote());
        // ruleid: java.log-injection
        log.info("memo={}", memo);
        // ruleid: java.log-injection
        log.info("model={}", model.getNote());
    }

    @RequestMapping("/audit/entity")
    void entityLog(HttpEntity<String> entity, RequestEntity<String> reqEntity) {
        // ruleid: java.log-injection
        log.info("entity={}", entity.getBody());
        // ruleid: java.log-injection
        log.info("reqEntity={}", reqEntity.getBody());
    }

    @GetMapping("/audit/limits")
    void sharedLimits(String unannotated, @RequestParam List<Long> ids, @RequestParam Optional<Long> optId) {
        // todoruleid: java.log-injection
        log.info("raw={}", unannotated);
        // todook: java.log-injection
        log.info("ids={}", ids);
        // todook: java.log-injection
        log.info("opt={}", optId);
    }

    // Non-handler helper: not a source.
    void internalAudit(String msg) {
        // ok: java.log-injection
        log.info("internal={}", msg);
    }
}

// @RestController before @Slf4j (annotation order independence).
@RestController
@Slf4j
class ReorderedLombokController {
    @GetMapping("/audit/reordered")
    void reordered(@RequestParam String q) {
        // ruleid: java.log-injection
        log.debug("q={}", q);
    }
}

// Look-alikes: non-logger receivers (no @Slf4j, custom .info/.warn/.error/.log, Math.log).
@RestController
class LookalikeLogController {
    private CustomNotifier log;

    @GetMapping("/audit/lookalike")
    void lookalike(@RequestParam String msg) {
        // ok: java.log-injection
        log.info(msg);
        // ok: java.log-injection
        log.warn(msg);
        // ok: java.log-injection
        log.error(msg);
        // ok: java.log-injection
        log.log(msg);
        // ok: java.log-injection
        log.atInfo().log(msg);
        // ok: java.log-injection
        log.otherStep().log(msg);
        // ok: java.log-injection
        Math.log(Double.parseDouble(msg));
    }
}

// @Slf4j class with a custom field named log calling a non-at* chain step (kills $SLAT regex mutant).
@Slf4j
@RestController
class LombokSlf4jNonFluentStepController {
    private CustomNotifier log;

    @GetMapping("/audit/non-fluent-step")
    void check(@RequestParam String msg) {
        // ok: java.log-injection
        log.otherStep().log(msg);
    }
}

// Non-logger factory returning a var with .info() (kills $FAC regex mutant on var-bound loggers).
@RestController
class FakeFactoryController {
    @GetMapping("/audit/fake-factory")
    void check(@RequestParam String msg) {
        var fake = FakeLogFactory.getLogger("audit");
        // ok: java.log-injection
        fake.info(msg);
        // ok: java.log-injection
        fake.info(() -> msg);
    }

    static class FakeLogFactory {
        static CustomNotifier getLogger(String name) { return new CustomNotifier(); }
    }
}

// Jakarta REST (JAX-RS).
@Path("/logs")
class AuditResource {
    private static final Logger LOG = LoggerFactory.getLogger(AuditResource.class);

    @GET
    @Path("/{item}")
    public String auditGet(
            @PathParam("item") String item,
            @QueryParam("reason") String reason,
            @HeaderParam("X-Actor") String actor) {
        // ruleid: java.log-injection
        LOG.info("item={}", item);
        // ruleid: java.log-injection
        LOG.warn("reason={}", reason);
        // ruleid: java.log-injection
        LOG.error("actor={}", actor);

        // ok: java.log-injection
        LOG.info("item={}", item.replace("\r", "").replace("\n", ""));
        return "ok";
    }

    @POST
    public String auditForm(@FormParam("note") String note) {
        // ruleid: java.log-injection
        LOG.info("note={}", note);
        return "ok";
    }
}

// Spring WebFlux: reactive controllers, ServerWebExchange, ServerRequest, RouterFunctions.
@RestController
class ReactiveAuditController {
    private static final Logger LOG = LoggerFactory.getLogger(ReactiveAuditController.class);

    @PostMapping("/reactive/audit")
    Mono<Void> reactiveAudit(
            @RequestBody Mono<String> msgMono,
            @RequestBody Flux<String> msgFlux,
            @RequestBody Mono<Integer> numMono) {
        msgMono.flatMap(msg -> {
            // ruleid: java.log-injection
            LOG.info("msg={}", msg);
            return Mono.empty();
        });
        msgFlux.filter(s -> !s.isEmpty()).doOnNext(msg -> {
            // ruleid: java.log-injection
            LOG.warn("msg={}", msg);
        });
        numMono.flatMap(n -> {
            // ok: java.log-injection
            LOG.info("num={}", n);
            return Mono.empty();
        });
        msgMono.map(Integer::parseInt).flatMap(n -> {
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.log-injection
            LOG.info("num={}", n);
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) {
        // ruleid: java.log-injection
        LOG.info("q={}", request.getQueryParams().getFirst("q"));
        // ruleid: java.log-injection
        LOG.info("h={}", exchange.getRequest().getHeaders().getFirst("X-Q"));
        var req = exchange.getRequest();
        // ruleid: java.log-injection
        LOG.info("q2={}", req.getQueryParams().getFirst("q"));
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.log-injection
            LOG.info("form={}", form.getFirst("q"));
            return Mono.empty();
        });
        // ok: java.log-injection
        LOG.info("ctx={}", exchange.getRequest().getPath().contextPath().value());
        RequestPath rp = request.getPath();
        // ok: java.log-injection
        LOG.info("ctx={}", rp.contextPath().value());
        return Mono.empty();
    }

    private Mono<Void> logHelper(String msg) {
        // Known limit: method reference passed to flatMap is not followed.
        // todoruleid: java.log-injection
        LOG.info("msg={}", msg);
        return Mono.empty();
    }

    Mono<ServerResponse> functionalHandler(ServerRequest request) {
        // ruleid: java.log-injection
        LOG.info("id={}", request.pathVariable("id"));
        // ruleid: java.log-injection
        LOG.info("q={}", request.queryParam("q").orElseGet(() -> "none"));
        String qOr = request.queryParam("q").orElseGet(() -> {
            // ok: java.log-injection
            LOG.info("fallback");
            return "none";
        });
        // ruleid: java.log-injection
        LOG.info("qOr={}", qOr);
        request.bodyToMono(Integer.class).flatMap(n -> {
            // ok: java.log-injection
            LOG.info("n={}", n);
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::logHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        return RouterFunctions.route()
            .GET("/fn/audit/{q}", req -> {
                // ruleid: java.log-injection
                LOG.info("q={}", req.pathVariable("q"));
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .POST("/nested/{q}", req -> {
                    // ruleid: java.log-injection
                    LOG.info("q={}", req.exchange().getRequest().getQueryParams().getFirst("q"));
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

enum TopAuditKind {
    LOGIN, LOGOUT
}

class AuditPayload {
    private String note;

    String getNote() {
        return note;
    }
}

class CustomNotifier {
    void info(String s) {}
    void info(java.util.function.Supplier<?> s) {}
    void warn(String s) {}
    void error(String s) {}
    void log(String s) {}
    CustomNotifier atInfo() { return this; }
    CustomNotifier otherStep() { return this; }
}

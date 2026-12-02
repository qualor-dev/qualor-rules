package com.acme.scripting;

import groovy.lang.Binding;
import groovy.lang.GroovyClassLoader;
import groovy.lang.GroovyCodeSource;
import groovy.lang.GroovyShell;
import groovy.util.Eval;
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
import java.io.File;
import java.io.IOException;
import java.io.StringReader;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import javax.script.Bindings;
import javax.script.Compilable;
import javax.script.ScriptContext;
import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
import javax.script.ScriptException;
import javax.script.SimpleBindings;
import javax.script.SimpleScriptContext;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;
import org.codehaus.groovy.control.CompilerConfiguration;
import org.codehaus.groovy.control.customizers.SecureASTCustomizer;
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

// Servlet: javax.script ScriptEngine, Compilable, ScriptEngineManager.
public class ScriptServlet extends HttpServlet {
    private ScriptEngine engine;
    private ScriptEngineManager manager;

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String expr = req.getParameter("expr");
        String hdr = req.getHeader("X-Script");
        try {
            // ruleid: java.code-injection
            engine.eval(expr);
            // ruleid: java.code-injection
            engine.eval(new StringReader(expr));
            Bindings b = new SimpleBindings();
            b.put("x", 10);
            // ruleid: java.code-injection
            engine.eval(hdr, b);
            ScriptContext ctx = new SimpleScriptContext();
            // ruleid: java.code-injection
            engine.eval(new StringReader(hdr), ctx);

            // ScriptEngineManager direct and var-held engines.
            // ruleid: java.code-injection
            manager.getEngineByName("js").eval(expr);
            // ruleid: java.code-injection
            manager.getEngineByExtension("groovy").eval(expr);
            // ruleid: java.code-injection
            manager.getEngineByMimeType("text/javascript").eval(expr);
            // ruleid: java.code-injection
            new ScriptEngineManager().getEngineByName("js").eval(expr);
            var dynamicEngine = manager.getEngineByName("js");
            // ruleid: java.code-injection
            dynamicEngine.eval(expr);
            var freshEngine = new ScriptEngineManager().getEngineByExtension("js");
            // ruleid: java.code-injection
            freshEngine.eval(expr);

            // Compilable.compile (typed and cast from ScriptEngine).
            Compilable comp = (Compilable) engine;
            // ruleid: java.code-injection
            comp.compile(expr);
            // ruleid: java.code-injection
            comp.compile(new StringReader(hdr));
            // ruleid: java.code-injection
            ((Compilable) engine).compile(expr);

            // Safe: constant script with request data passed only as bound variables.
            engine.put("input", expr);
            // ok: java.code-injection
            engine.eval("input.length");

            Bindings safeBindings = new SimpleBindings(Map.of("input", expr));
            // ok: java.code-injection
            engine.eval("input + 1", safeBindings);

            ScriptContext safeCtx = new SimpleScriptContext();
            safeCtx.setAttribute("input", expr, ScriptContext.ENGINE_SCOPE);
            // ok: java.code-injection
            engine.eval("input", safeCtx);

            // Safe: constant script and numeric conversion.
            // ok: java.code-injection
            engine.eval("1 + 2");
            // ok: java.code-injection
            engine.eval("1 + " + Integer.parseInt(expr));
            // ok: java.code-injection
            comp.compile("x * 2");
        } catch (ScriptException e) {
            resp.sendError(500);
        }
    }

    static class Outer {
        enum InnerFormula {
            ADD, SUB
        }
    }

    void nestedLimitCheck(HttpServletRequest req) throws ScriptException {
        String key = req.getParameter("formula");
        // Known limit: an enum nested in a nested class, named from outside that class, is not recognised.
        // todook: java.code-injection
        engine.eval("'" + Outer.InnerFormula.valueOf(key).name() + "'");
    }

    void javaxServlet(javax.servlet.http.HttpServletRequest req) throws ScriptException {
        // ruleid: java.code-injection
        engine.eval(req.getParameter("code"));
    }

    void jakartaRaw(jakarta.servlet.ServletRequest req) throws ScriptException {
        // ruleid: java.code-injection
        engine.eval(req.getParameter("code"));
    }

    void javaxRaw(javax.servlet.ServletRequest req) throws ScriptException {
        // ruleid: java.code-injection
        engine.eval(req.getParameter("code"));
    }
}

// Spring MVC: GroovyShell, GroovyClassLoader, groovy.util.Eval, SecureASTCustomizer, allow-lists, look-alikes.
@RestController
class GroovyEvalController {
    private static final Map<String, String> FORMULAS = Map.of(
        "double", "x * 2",
        "square", "x * x"
    );

    private GroovyShell shell;
    private GroovyClassLoader classLoader;

    enum FormulaKind {
        DOUBLE, SQUARE
    }

    @GetMapping("/groovy/eval/{name}")
    Object runGroovy(
            @PathVariable String name,
            @RequestParam String code,
            @RequestHeader("X-Expr") String headerExpr,
            @RequestParam long num,
            @RequestParam UUID uid) throws Exception {

        // GroovyShell evaluate / parse / run.
        // ruleid: java.code-injection
        shell.evaluate(code);
        // ruleid: java.code-injection
        shell.evaluate(code, "user.groovy");
        // ruleid: java.code-injection
        shell.evaluate(new StringReader(code));
        // ruleid: java.code-injection
        shell.evaluate(new GroovyCodeSource(code, "user.groovy", "/groovy/script"));
        // ruleid: java.code-injection
        new GroovyShell().evaluate(headerExpr);

        // ruleid: java.code-injection
        shell.parse(code);
        // ruleid: java.code-injection
        shell.parse(new StringReader(code));
        // ruleid: java.code-injection
        shell.parse(new GroovyCodeSource(code, "user.groovy", "/groovy/script"));

        // ruleid: java.code-injection
        shell.run(code, "user.groovy", List.of("a"));
        // ruleid: java.code-injection
        shell.run(new StringReader(code), "user.groovy", new String[] {"a"});
        // ruleid: java.code-injection
        shell.run(new GroovyCodeSource(code, "user.groovy", "/groovy/script"), List.of());

        // SecureASTCustomizer is NOT a complete sandbox and MUST still be reported.
        SecureASTCustomizer customizer = new SecureASTCustomizer();
        customizer.setImportsWhitelist(List.of("java.lang.Math"));
        CompilerConfiguration config = new CompilerConfiguration();
        config.addCompilationCustomizers(customizer);
        GroovyShell restrictedShell = new GroovyShell(config);
        // ruleid: java.code-injection
        restrictedShell.evaluate(code);
        // ruleid: java.code-injection
        new GroovyShell(config).evaluate(headerExpr);

        // GroovyClassLoader.parseClass.
        // ruleid: java.code-injection
        classLoader.parseClass(code);
        // ruleid: java.code-injection
        classLoader.parseClass(code, "Dyn.groovy");
        // ruleid: java.code-injection
        classLoader.parseClass(new GroovyCodeSource(code, "Dyn.groovy", "/groovy/script"));
        // ruleid: java.code-injection
        classLoader.parseClass(new StringReader(code), "Dyn.groovy");
        // ruleid: java.code-injection
        new GroovyClassLoader().parseClass(headerExpr);

        // groovy.util.Eval: only the expression argument is a sink.
        // ruleid: java.code-injection
        Eval.me(code);
        // ruleid: java.code-injection
        Eval.me("x", 1, code);
        // ruleid: java.code-injection
        Eval.x(1, code);
        // ruleid: java.code-injection
        Eval.xy(1, 2, code);
        // ruleid: java.code-injection
        Eval.xyz(1, 2, 3, code);

        // StringBuilder / StringBuffer propagators.
        StringBuilder sb = new StringBuilder();
        sb.append("return ");
        sb.append(name);
        // ruleid: java.code-injection
        shell.evaluate(sb.toString());

        StringBuilder chain = new StringBuilder();
        chain.append("1 + ").append(name);
        // ruleid: java.code-injection
        Eval.me(chain.toString());

        StringBuilder ins = new StringBuilder("1 + ");
        ins.insert(4, name);
        // ruleid: java.code-injection
        Eval.me(ins.toString());

        StringBuffer rep = new StringBuffer("1 + x");
        rep.replace(4, 5, name);
        // ruleid: java.code-injection
        Eval.me(rep.toString());

        // Safe: constant Groovy scripts with request data passed only via Binding / Eval variables / run args.
        Binding binding = new Binding(Map.of("x", code));
        GroovyShell boundShell = new GroovyShell(binding);
        // ok: java.code-injection
        boundShell.evaluate("x.toString()");

        shell.setVariable("x", code);
        // ok: java.code-injection
        shell.evaluate("x");

        // ok: java.code-injection
        shell.run(new File("fixed.groovy"), List.of(code));

        // ok: java.code-injection
        Eval.me("x", code, "x.length()");
        // ok: java.code-injection
        Eval.x(code, "x.length()");
        // ok: java.code-injection
        Eval.xy(code, name, "x.toString() + y.toString()");
        // ok: java.code-injection
        Eval.xyz(code, name, headerExpr, "x.toString()");

        // Safe: allow-lists (Map.of and enum valueOf) and scalar parameters.
        // ok: java.code-injection
        shell.evaluate(FORMULAS.get(name));
        // ok: java.code-injection
        shell.evaluate(FORMULAS.getOrDefault(name, "0"));
        // ok: java.code-injection
        shell.evaluate(Map.of("a", "1 + 1").get(name));
        // ok: java.code-injection
        shell.evaluate(Map.of("a", "1 + 1").getOrDefault(name, "0"));
        // Request-data fallback stays tainted.
        // ruleid: java.code-injection
        shell.evaluate(FORMULAS.getOrDefault("a", code));

        // ok: java.code-injection
        Eval.me("'" + FormulaKind.valueOf(name).name() + "'");
        // ok: java.code-injection
        Eval.me("'" + Enum.valueOf(FormulaKind.class, name).name() + "'");
        // ok: java.code-injection
        Eval.me("'" + java.lang.Enum.valueOf(FormulaKind.class, name).name() + "'");
        // ok: java.code-injection
        Eval.me("'" + GroovyEvalController.FormulaKind.valueOf(name).name() + "'");
        // ok: java.code-injection
        Eval.me("'" + SharedFormula.valueOf(name).name() + "'");
        // ok: java.code-injection
        Eval.me("1 + " + num);
        // ok: java.code-injection
        Eval.me("'" + uid + "'");

        // Look-alikes: unrelated compile / evaluate / parse / run methods must stay quiet.
        // ok: java.code-injection
        Pattern.compile(code);
        XPath xpath = XPathFactory.newInstance().newXPath();
        // ok: java.code-injection
        xpath.compile(code);
        // ok: java.code-injection
        xpath.evaluate(code, (Object) null);
        // ok: java.code-injection
        LocalDate.parse(code);
        CustomRunner runner = new CustomRunner();
        // ok: java.code-injection
        runner.evaluate(code);
        // ok: java.code-injection
        runner.run(code);
        // ok: java.code-injection
        runner.parseClass(code);

        return "ok";
    }

    @PostMapping("/groovy/body")
    void fromBody(
            @RequestBody ScriptPayload payload,
            @RequestPart("script") String partScript,
            @ModelAttribute ScriptPayload model) {
        // ruleid: java.code-injection
        shell.evaluate(payload.getSource());
        // ruleid: java.code-injection
        shell.evaluate(partScript);
        // ruleid: java.code-injection
        Eval.me(model.getSource());
    }

    @RequestMapping("/groovy/entity")
    void fromEntity(HttpEntity<String> entity, RequestEntity<String> reqEntity) {
        // ruleid: java.code-injection
        shell.evaluate(entity.getBody());
        // ruleid: java.code-injection
        Eval.me(reqEntity.getBody());
    }

    @GetMapping("/groovy/limits")
    void sharedLimits(String unannotated, @RequestParam List<Long> ids, @RequestParam Optional<Long> optId) {
        // todoruleid: java.code-injection
        Eval.me(unannotated);
        // todook: java.code-injection
        Eval.me(ids.toString());
        // todook: java.code-injection
        Eval.me(optId.toString());
    }

    // Non-handler helper: not a source.
    void internalHelper(String expr) {
        // ok: java.code-injection
        shell.evaluate(expr);
        // ok: java.code-injection
        Eval.me(expr);
    }
}

// Jakarta REST (JAX-RS).
@Path("/scripts")
class ScriptResource {
    private ScriptEngine engine;
    private GroovyShell shell;

    @GET
    @Path("/{expr}")
    public Object evalGet(
            @PathParam("expr") String expr,
            @QueryParam("q") String q,
            @HeaderParam("X-Code") String hdr) throws ScriptException {
        // ruleid: java.code-injection
        engine.eval(expr);
        // ruleid: java.code-injection
        shell.evaluate(q);
        // ruleid: java.code-injection
        Eval.me(hdr);

        // ok: java.code-injection
        return Eval.x(expr, "x.toUpperCase()");
    }

    @POST
    public Object evalForm(@FormParam("code") String code) {
        // ruleid: java.code-injection
        return shell.evaluate(code);
    }
}

// Spring WebFlux: reactive controllers, ServerWebExchange, ServerRequest, RouterFunctions.
@RestController
class ReactiveScriptController {
    private GroovyShell shell;
    private ScriptEngine engine;

    @PostMapping("/reactive/eval")
    Mono<Void> reactiveEval(
            @RequestBody Mono<String> codeMono,
            @RequestBody Flux<String> codeFlux,
            @RequestBody Mono<Integer> numMono) {
        codeMono.flatMap(code -> {
            // ruleid: java.code-injection
            shell.evaluate(code);
            return Mono.empty();
        });
        codeFlux.filter(s -> !s.isEmpty()).doOnNext(code -> {
            // ruleid: java.code-injection
            Eval.me(code);
        });
        numMono.flatMap(n -> {
            // ok: java.code-injection
            Eval.me("1 + " + n);
            return Mono.empty();
        });
        codeMono.map(Integer::parseInt).flatMap(n -> {
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.code-injection
            Eval.me("1 + " + n);
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) throws ScriptException {
        // ruleid: java.code-injection
        engine.eval(request.getQueryParams().getFirst("expr"));
        // ruleid: java.code-injection
        shell.evaluate(exchange.getRequest().getHeaders().getFirst("X-Expr"));
        var req = exchange.getRequest();
        // ruleid: java.code-injection
        Eval.me(req.getQueryParams().getFirst("expr"));
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.code-injection
            shell.evaluate(form.getFirst("expr"));
            return Mono.empty();
        });
        // ok: java.code-injection
        Eval.me("'" + exchange.getRequest().getPath().contextPath().value() + "'");
        RequestPath rp = request.getPath();
        // ok: java.code-injection
        Eval.me("'" + rp.contextPath().value() + "'");
        return Mono.empty();
    }

    private Mono<Void> evalHelper(String code) {
        // Known limit: method reference passed to flatMap is not followed.
        // todoruleid: java.code-injection
        shell.evaluate(code);
        return Mono.empty();
    }

    Mono<ServerResponse> functionalHandler(ServerRequest request) {
        // ruleid: java.code-injection
        shell.evaluate(request.pathVariable("expr"));
        // ruleid: java.code-injection
        Eval.me(request.queryParam("expr").orElseGet(() -> "1"));
        String exprOr = request.queryParam("expr").orElseGet(() -> {
            // ok: java.code-injection
            Eval.me("1");
            return "1";
        });
        // ruleid: java.code-injection
        Eval.me(exprOr);
        request.bodyToMono(Integer.class).flatMap(n -> {
            // ok: java.code-injection
            Eval.me("1 + " + n);
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::evalHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        return RouterFunctions.route()
            .GET("/fn/eval/{expr}", req -> {
                // ruleid: java.code-injection
                shell.evaluate(req.pathVariable("expr"));
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .POST("/nested/{expr}", req -> {
                    // ruleid: java.code-injection
                    Eval.me(req.exchange().getRequest().getQueryParams().getFirst("expr"));
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

enum SharedFormula {
    ONE, TWO
}

class ScriptPayload {
    private String source;

    String getSource() {
        return source;
    }
}

class CustomRunner {
    Object evaluate(String s) { return s; }
    Object run(String s) { return s; }
    Class<?> parseClass(String s) { return Object.class; }
}

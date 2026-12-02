package com.acme.plugins;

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
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.http.HttpEntity;
import org.springframework.http.RequestEntity;
import org.springframework.http.server.RequestPath;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.util.ClassUtils;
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

// Servlet: Class.forName (1-, 2-, and 3-arg) and ClassLoader.loadClass.
public class PluginServlet extends HttpServlet {
    private ClassLoader pluginLoader;
    private java.lang.ClassLoader qualifiedLoader;

    static class Outer {
        enum InnerKind {
            PDF, XML
        }
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String className = req.getParameter("driver");
        String hdrName = req.getHeader("X-Handler");
        Module mod = PluginServlet.class.getModule();
        try {
            // ruleid: java.unsafe-reflection
            Class.forName(className);
            // ruleid: java.unsafe-reflection
            java.lang.Class.forName(hdrName);
            // ruleid: java.unsafe-reflection
            Class.forName("com.acme.drivers." + className);
            // ruleid: java.unsafe-reflection
            Class.forName(className, false, pluginLoader);
            // ruleid: java.unsafe-reflection
            java.lang.Class.forName(className, false, pluginLoader);
            // ruleid: java.unsafe-reflection
            Class.forName(className, true, Thread.currentThread().getContextClassLoader());
            // ruleid: java.unsafe-reflection
            Class.forName(mod, className);
            // ruleid: java.unsafe-reflection
            java.lang.Class.forName(mod, hdrName);

            // ClassLoader.loadClass via field, getClass(), class literal, Thread, system/platform loader, var.
            // ruleid: java.unsafe-reflection
            pluginLoader.loadClass(className);
            // ruleid: java.unsafe-reflection
            qualifiedLoader.loadClass(hdrName);
            // ruleid: java.unsafe-reflection
            getClass().getClassLoader().loadClass(className);
            // ruleid: java.unsafe-reflection
            this.getClass().getClassLoader().loadClass(hdrName);
            // ruleid: java.unsafe-reflection
            PluginServlet.class.getClassLoader().loadClass(className);
            // ruleid: java.unsafe-reflection
            Thread.currentThread().getContextClassLoader().loadClass(className);
            // ruleid: java.unsafe-reflection
            ClassLoader.getSystemClassLoader().loadClass(className);
            // ruleid: java.unsafe-reflection
            ClassLoader.getPlatformClassLoader().loadClass(className);
            var localLoader = getClass().getClassLoader();
            // ruleid: java.unsafe-reflection
            localLoader.loadClass(className);
            var objLoader = this.getClass().getClassLoader();
            // ruleid: java.unsafe-reflection
            objLoader.loadClass(hdrName);
            var ctxLoader = Thread.currentThread().getContextClassLoader();
            // ruleid: java.unsafe-reflection
            ctxLoader.loadClass(hdrName);

            // Known limit: an enum nested in a nested class, named from outside that class, is not recognised.
            // todook: java.unsafe-reflection
            Class.forName("com.acme." + Outer.InnerKind.valueOf(className).name());

            // Safe: constant class names and numeric/fixed dispatch.
            // ok: java.unsafe-reflection
            Class.forName("com.acme.drivers.PostgresDriver");
            // ok: java.unsafe-reflection
            Class.forName("com.acme.drivers.PostgresDriver", false, pluginLoader);
            // ok: java.unsafe-reflection
            Class.forName(mod, "com.acme.drivers.PostgresDriver");
            // ok: java.unsafe-reflection
            pluginLoader.loadClass("com.acme.drivers.PostgresDriver");
            // ok: java.unsafe-reflection
            Class.forName("com.acme.v" + Integer.parseInt(className) + ".Codec");

            String chosen;
            switch (className) {
                case "csv":
                    chosen = "com.acme.export.CsvExporter";
                    break;
                default:
                    chosen = "com.acme.export.JsonExporter";
                    break;
            }
            // ok: java.unsafe-reflection
            Class.forName(chosen);
        } catch (ClassNotFoundException e) {
            resp.sendError(404);
        }
    }

    void javaxServlet(javax.servlet.http.HttpServletRequest req) throws ClassNotFoundException {
        // ruleid: java.unsafe-reflection
        Class.forName(req.getParameter("cls"));
    }

    void jakartaRaw(jakarta.servlet.ServletRequest req) throws ClassNotFoundException {
        // ruleid: java.unsafe-reflection
        Class.forName(req.getParameter("cls"));
    }

    void javaxRaw(javax.servlet.ServletRequest req) throws ClassNotFoundException {
        // ruleid: java.unsafe-reflection
        Class.forName(req.getParameter("cls"));
    }
}

// Spring MVC: ClassUtils.forName / resolveClassName, allow-lists, StringBuilder, look-alikes.
@RestController
class HandlerRegistryController {
    private static final Map<String, String> ALLOWED_HANDLERS = Map.of(
        "csv", "com.acme.export.CsvExporter",
        "json", "com.acme.export.JsonExporter"
    );

    enum ExporterKind {
        CSV, JSON
    }

    @GetMapping("/handlers/{type}")
    Class<?> resolveHandler(
            @PathVariable String type,
            @RequestParam String impl,
            @RequestHeader("X-Codec") String codec,
            @RequestParam long version,
            @RequestParam UUID traceId) throws ClassNotFoundException {

        ClassLoader cl = ClassUtils.getDefaultClassLoader();

        // Spring ClassUtils.forName / resolveClassName.
        // ruleid: java.unsafe-reflection
        ClassUtils.forName(impl, cl);
        // ruleid: java.unsafe-reflection
        org.springframework.util.ClassUtils.forName(codec, null);
        // ruleid: java.unsafe-reflection
        ClassUtils.resolveClassName(impl, cl);
        // ruleid: java.unsafe-reflection
        org.springframework.util.ClassUtils.resolveClassName(type, cl);

        // StringBuilder / StringBuffer propagators.
        StringBuilder sb = new StringBuilder();
        sb.append("com.acme.");
        sb.append(type);
        // ruleid: java.unsafe-reflection
        Class.forName(sb.toString());

        StringBuilder chain = new StringBuilder();
        chain.append("com.acme.").append(impl);
        // ruleid: java.unsafe-reflection
        ClassUtils.forName(chain.toString(), cl);

        StringBuilder ins = new StringBuilder("com.acme.");
        ins.insert(9, impl);
        // ruleid: java.unsafe-reflection
        Class.forName(ins.toString());

        StringBuffer rep = new StringBuffer("com.acme.X");
        rep.replace(9, 10, impl);
        // ruleid: java.unsafe-reflection
        Class.forName(rep.toString());

        // Safe: Map.of allow-list lookups and enum valueOf.
        // ok: java.unsafe-reflection
        Class.forName(ALLOWED_HANDLERS.get(type));
        // ok: java.unsafe-reflection
        Class.forName(ALLOWED_HANDLERS.getOrDefault(type, "com.acme.export.JsonExporter"));
        // ok: java.unsafe-reflection
        ClassUtils.forName(Map.of("a", "com.acme.A").get(type), cl);
        // ok: java.unsafe-reflection
        ClassUtils.resolveClassName(Map.of("a", "com.acme.A").getOrDefault(type, "com.acme.A"), cl);
        // Request-data fallback stays tainted.
        // ruleid: java.unsafe-reflection
        Class.forName(ALLOWED_HANDLERS.getOrDefault("csv", impl));

        // ok: java.unsafe-reflection
        Class.forName("com.acme.export." + ExporterKind.valueOf(type).name());
        // ok: java.unsafe-reflection
        Class.forName("com.acme.export." + Enum.valueOf(ExporterKind.class, type).name());
        // ok: java.unsafe-reflection
        Class.forName("com.acme.export." + java.lang.Enum.valueOf(ExporterKind.class, type).name());
        // ok: java.unsafe-reflection
        Class.forName("com.acme.export." + HandlerRegistryController.ExporterKind.valueOf(type).name());
        // ok: java.unsafe-reflection
        Class.forName("com.acme.export." + GlobalKind.valueOf(type).name());

        // Safe: scalar parameters and constants.
        // ok: java.unsafe-reflection
        Class.forName("com.acme.v" + version + ".Codec");
        // ok: java.unsafe-reflection
        ClassUtils.forName("com.acme.Fixed", cl);
        // ok: java.unsafe-reflection
        ClassUtils.resolveClassName("com.acme.Fixed", cl);
        // ok: java.unsafe-reflection
        Class.forName("com.acme.id." + traceId);

        // Look-alikes: unrelated classes with loadClass / forName methods must stay quiet.
        CustomClassRegistry registry = new CustomClassRegistry();
        // ok: java.unsafe-reflection
        registry.loadClass(impl);
        // ok: java.unsafe-reflection
        CustomClassRegistry.forName(impl);

        return Object.class;
    }

    @PostMapping("/handlers/body")
    void fromBody(
            @RequestBody PluginRequest payload,
            @RequestPart("className") String partName,
            @ModelAttribute PluginRequest form) throws ClassNotFoundException {
        // ruleid: java.unsafe-reflection
        Class.forName(payload.getClassName());
        // ruleid: java.unsafe-reflection
        ClassUtils.forName(partName, null);
        // ruleid: java.unsafe-reflection
        ClassUtils.resolveClassName(form.getClassName(), null);
    }

    @RequestMapping("/handlers/entity")
    void fromEntity(HttpEntity<String> entity, RequestEntity<String> reqEntity) throws ClassNotFoundException {
        // ruleid: java.unsafe-reflection
        Class.forName(entity.getBody());
        // ruleid: java.unsafe-reflection
        ClassUtils.resolveClassName(reqEntity.getBody(), null);
    }

    @GetMapping("/handlers/limits")
    void sharedLimits(String unannotated, @RequestParam List<Long> ids, @RequestParam Optional<Long> optId)
            throws ClassNotFoundException {
        // todoruleid: java.unsafe-reflection
        Class.forName(unannotated);
        // todook: java.unsafe-reflection
        Class.forName("com.acme." + ids.toString());
        // todook: java.unsafe-reflection
        Class.forName("com.acme." + optId.toString());
    }

    // Non-handler helper: not a source.
    void internalLoad(String className) throws ClassNotFoundException {
        // ok: java.unsafe-reflection
        Class.forName(className);
        // ok: java.unsafe-reflection
        ClassUtils.forName(className, null);
    }
}

// Jakarta REST (JAX-RS).
@Path("/plugins")
class PluginResource {
    @GET
    @Path("/{name}")
    public Class<?> loadPlugin(
            @PathParam("name") String name,
            @QueryParam("impl") String impl,
            @HeaderParam("X-Plugin") String hdr) throws ClassNotFoundException {
        // ruleid: java.unsafe-reflection
        Class.forName(name);
        // ruleid: java.unsafe-reflection
        Thread.currentThread().getContextClassLoader().loadClass(impl);
        // ruleid: java.unsafe-reflection
        ClassUtils.resolveClassName(hdr, null);

        // ok: java.unsafe-reflection
        return Class.forName("com.acme.plugins.DefaultPlugin");
    }

    @POST
    public Class<?> loadFromForm(@FormParam("cls") String cls) throws ClassNotFoundException {
        // ruleid: java.unsafe-reflection
        return Class.forName(cls);
    }
}

// Spring WebFlux: reactive controllers, ServerWebExchange, ServerRequest, RouterFunctions.
@RestController
class ReactivePluginController {
    @PostMapping("/reactive/plugins")
    Mono<Void> reactiveLoad(
            @RequestBody Mono<String> clsMono,
            @RequestBody Flux<String> clsFlux,
            @RequestBody Mono<Integer> numMono) {
        clsMono.flatMap(cls -> {
            try {
                // ruleid: java.unsafe-reflection
                Class.forName(cls);
            } catch (ClassNotFoundException ignored) {}
            return Mono.empty();
        });
        clsFlux.filter(s -> !s.isEmpty()).doOnNext(cls -> {
            // ruleid: java.unsafe-reflection
            ClassUtils.resolveClassName(cls, null);
        });
        numMono.flatMap(n -> {
            try {
                // ok: java.unsafe-reflection
                Class.forName("com.acme.v" + n + ".Plugin");
            } catch (ClassNotFoundException ignored) {}
            return Mono.empty();
        });
        clsMono.map(Integer::parseInt).flatMap(n -> {
            try {
                // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
                // todook: java.unsafe-reflection
                Class.forName("com.acme.v" + n + ".Plugin");
            } catch (ClassNotFoundException ignored) {}
            return Mono.empty();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) throws ClassNotFoundException {
        // ruleid: java.unsafe-reflection
        Class.forName(request.getQueryParams().getFirst("cls"));
        // ruleid: java.unsafe-reflection
        ClassUtils.resolveClassName(exchange.getRequest().getHeaders().getFirst("X-Cls"), null);
        var req = exchange.getRequest();
        // ruleid: java.unsafe-reflection
        Class.forName(req.getQueryParams().getFirst("cls"));
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.unsafe-reflection
            ClassUtils.resolveClassName(form.getFirst("cls"), null);
            return Mono.empty();
        });
        // ok: java.unsafe-reflection
        Class.forName("com.acme." + exchange.getRequest().getPath().contextPath().value());
        RequestPath rp = request.getPath();
        // ok: java.unsafe-reflection
        Class.forName("com.acme." + rp.contextPath().value());
        return Mono.empty();
    }

    private Mono<Void> loadHelper(String cls) {
        // Known limit: method reference passed to flatMap is not followed.
        // todoruleid: java.unsafe-reflection
        ClassUtils.resolveClassName(cls, null);
        return Mono.empty();
    }

    Mono<ServerResponse> functionalHandler(ServerRequest request) throws ClassNotFoundException {
        // ruleid: java.unsafe-reflection
        Class.forName(request.pathVariable("cls"));
        // ruleid: java.unsafe-reflection
        ClassUtils.resolveClassName(request.queryParam("cls").orElseGet(() -> "com.acme.Fixed"), null);
        String clsOr = request.queryParam("cls").orElseGet(() -> {
            // ok: java.unsafe-reflection
            ClassUtils.resolveClassName("com.acme.Fixed", null);
            return "com.acme.Fixed";
        });
        // ruleid: java.unsafe-reflection
        Class.forName(clsOr);
        request.bodyToMono(Integer.class).flatMap(n -> {
            try {
                // ok: java.unsafe-reflection
                Class.forName("com.acme.v" + n + ".Plugin");
            } catch (ClassNotFoundException ignored) {}
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::loadHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        return RouterFunctions.route()
            .GET("/fn/plugins/{cls}", req -> {
                // ruleid: java.unsafe-reflection
                ClassUtils.resolveClassName(req.pathVariable("cls"), null);
                return ServerResponse.ok().build();
            })
            .path("/fn/api", b -> b
                .POST("/nested/{cls}", req -> {
                    // ruleid: java.unsafe-reflection
                    ClassUtils.resolveClassName(req.exchange().getRequest().getQueryParams().getFirst("cls"), null);
                    return ServerResponse.ok().build();
                }))
            .build();
    }
}

enum GlobalKind {
    ALPHA, BETA
}

class PluginRequest {
    private String className;

    String getClassName() {
        return className;
    }
}

class CustomClassRegistry {
    Class<?> loadClass(String name) { return Object.class; }
    static Class<?> forName(String name) { return Object.class; }
}

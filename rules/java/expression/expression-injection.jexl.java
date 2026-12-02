package com.acme.rules.jexl;

import java.io.IOException;
import java.io.Reader;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.Map;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import org.apache.commons.jexl3.JexlBuilder;
import org.apache.commons.jexl3.JexlContext;
import org.apache.commons.jexl3.JexlEngine;
import org.apache.commons.jexl3.JexlInfo;
import org.apache.commons.jexl3.JxltEngine;
import org.apache.commons.jexl3.MapContext;
import org.apache.commons.jexl3.introspection.JexlPermissions;
import org.apache.commons.jexl3.introspection.JexlSandbox;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

// Spring MVC: Apache Commons JEXL 3 expressions, scripts and templates.
@RestController
class JexlController {
    private static final Map<String, String> SAFE_RULES = Map.of("double", "amount * 2", "half", "amount / 2");
    private final JexlEngine defaultField = new JexlBuilder().create();
    private final JexlEngine unrestrictedField = new JexlBuilder().permissions(JexlPermissions.UNRESTRICTED).create();
    private final JexlEngine denySandboxField = new JexlBuilder().sandbox(new JexlSandbox(true)).create();
    private final JexlEngine restrictedField = new JexlBuilder().permissions(JexlPermissions.RESTRICTED).create();
    private final JexlEngine allowSandboxField = new JexlBuilder().sandbox(new JexlSandbox(false)).create();
    private final JxltEngine unsafeJxltField = defaultField.createJxltEngine();
    private final JxltEngine safeJxltField = restrictedField.createJxltEngine();
    private final JxltEngine allowJxltField = allowSandboxField.createJxltEngine();
    private JexlEngine injectedEngine;
    private JxltEngine injectedJxlt;
    private FormulaCatalog catalog;

    private static JexlEngine buildSafeEngine() {
        return new JexlBuilder().permissions(JexlPermissions.RESTRICTED).create();
    }

    @GetMapping("/jexl/eval")
    Object eval(@RequestParam String expr, @RequestParam String script, @RequestParam String tpl) {
        JexlContext ctx = new MapContext();
        ctx.set("amount", 42);
        JexlInfo info = new JexlInfo("req", 1, 1);

        // Typed JexlEngine (injected and default/unsafe fields).
        // ruleid: java.expression-injection
        injectedEngine.createExpression(expr).evaluate(ctx);
        // ruleid: java.expression-injection
        injectedEngine.createExpression(info, expr).evaluate(ctx);
        // ruleid: java.expression-injection
        injectedEngine.createScript(script).execute(ctx);
        // ruleid: java.expression-injection
        injectedEngine.createScript(script, "amount").execute(ctx, 42);
        // ruleid: java.expression-injection
        injectedEngine.createScript(info, script, "amount").execute(ctx, 42);
        // ruleid: java.expression-injection
        defaultField.createExpression(expr).evaluate(ctx);
        // ruleid: java.expression-injection
        unrestrictedField.createScript(script).execute(ctx);
        // ruleid: java.expression-injection
        denySandboxField.createExpression(expr).evaluate(ctx);

        // Inline JexlBuilder without safe permissions or allow-list sandbox.
        // ruleid: java.expression-injection
        new JexlBuilder().create().createExpression(expr).evaluate(ctx);
        // ruleid: java.expression-injection
        new JexlBuilder().cache(64).strict(true).create().createScript(script).execute(ctx);
        // ruleid: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.UNRESTRICTED).create().createExpression(expr).evaluate(ctx);
        // Empty JexlPermissions.parse() defaults to UNRESTRICTED.
        // ruleid: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.parse()).create().createExpression(expr).evaluate(ctx);

        // Denylist JexlSandbox: 0-arg and (true) allow everything not explicitly blocked.
        // ruleid: java.expression-injection
        new JexlBuilder().sandbox(new JexlSandbox()).create().createExpression(expr).evaluate(ctx);
        // ruleid: java.expression-injection
        new JexlBuilder().sandbox(new JexlSandbox(true)).create().createScript(script).execute(ctx);
        // ruleid: java.expression-injection
        new JexlBuilder().sandbox(new JexlSandbox(true, true)).create().createExpression(expr).evaluate(ctx);

        // Local var-inferred and builder-held unsafe engines.
        var varEngine = new JexlBuilder().create();
        // ruleid: java.expression-injection
        varEngine.createExpression(expr).evaluate(ctx);
        var denySb = new JexlSandbox();
        denySb.block("java.lang.System").execute("exit");
        JexlEngine fromDenySb = new JexlBuilder().sandbox(denySb).create();
        // ruleid: java.expression-injection
        fromDenySb.createExpression(expr).evaluate(ctx);
        JexlSandbox denyTrueSb = new JexlSandbox(true);
        var fromDenyTrue = new JexlBuilder().sandbox(denyTrueSb).create();
        // ruleid: java.expression-injection
        fromDenyTrue.createScript(script).execute(ctx);
        JexlPermissions unPerms = JexlPermissions.UNRESTRICTED;
        var fromUnPerms = new JexlBuilder().permissions(unPerms).create();
        // ruleid: java.expression-injection
        fromUnPerms.createExpression(expr).evaluate(ctx);
        JexlBuilder plainBuilder = new JexlBuilder();
        plainBuilder.cache(128);
        // ruleid: java.expression-injection
        plainBuilder.create().createExpression(expr).evaluate(ctx);
        var fromPlainBuilder = plainBuilder.create();
        // ruleid: java.expression-injection
        fromPlainBuilder.createExpression(expr).evaluate(ctx);

        // JxltEngine: typed, inline from JexlEngine, inline from builder, var-held.
        // ruleid: java.expression-injection
        injectedJxlt.createExpression(expr).evaluate(ctx);
        // ruleid: java.expression-injection
        injectedJxlt.createExpression(info, expr).evaluate(ctx);
        // ruleid: java.expression-injection
        injectedJxlt.createTemplate(tpl).evaluate(ctx, new StringWriter());
        // ruleid: java.expression-injection
        injectedJxlt.createTemplate(tpl, "amount").evaluate(ctx, new StringWriter(), 42);
        // ruleid: java.expression-injection
        injectedJxlt.createTemplate("$$", new StringReader(tpl)).evaluate(ctx, new StringWriter());
        Reader tplReader = new StringReader(tpl);
        // ruleid: java.expression-injection
        injectedJxlt.createTemplate("$$", tplReader).evaluate(ctx, new StringWriter());
        // ruleid: java.expression-injection
        unsafeJxltField.createTemplate(tpl).evaluate(ctx, new StringWriter());
        // ruleid: java.expression-injection
        injectedEngine.createJxltEngine().createExpression(expr).evaluate(ctx);
        // ruleid: java.expression-injection
        defaultField.createJxltEngine().createTemplate(tpl).evaluate(ctx, new StringWriter());
        // ruleid: java.expression-injection
        new JexlBuilder().create().createJxltEngine().createExpression(expr).evaluate(ctx);
        // ruleid: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.UNRESTRICTED).create().createJxltEngine().createTemplate(tpl).evaluate(ctx, new StringWriter());
        var jxltFromDefault = varEngine.createJxltEngine();
        // ruleid: java.expression-injection
        jxltFromDefault.createExpression(expr).evaluate(ctx);
        var jxltFromInjected = injectedEngine.createJxltEngine();
        // ruleid: java.expression-injection
        jxltFromInjected.createTemplate(tpl).evaluate(ctx, new StringWriter());

        // Safe: constant expressions/scripts/templates with request data only in JexlContext.
        JexlContext userCtx = new MapContext();
        userCtx.set("expr", expr);
        userCtx.set("tpl", tpl);
        // ok: java.expression-injection
        injectedEngine.createExpression("expr.length()").evaluate(userCtx);
        // ok: java.expression-injection
        injectedEngine.createScript("return expr").execute(userCtx);
        // ok: java.expression-injection
        injectedJxlt.createExpression("Hello ${expr}").evaluate(userCtx);
        // ok: java.expression-injection
        injectedJxlt.createTemplate("Hello ${tpl}").evaluate(userCtx, new StringWriter());
        // ok: java.expression-injection
        injectedEngine.createExpression(SAFE_RULES.get(expr)).evaluate(ctx);
        // ok: java.expression-injection
        injectedEngine.createExpression("amount + " + Integer.parseInt(expr)).evaluate(ctx);

        // Safe: explicit allow-list JexlSandbox(false) (block by default).
        // ok: java.expression-injection
        new JexlBuilder().sandbox(new JexlSandbox(false)).create().createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        new JexlBuilder().sandbox(new JexlSandbox(false, true)).create().createScript(script).execute(ctx);
        // ok: java.expression-injection
        new JexlBuilder().sandbox(new JexlSandbox(false)).create().createJxltEngine().createTemplate(tpl).evaluate(ctx, new StringWriter());
        // ok: java.expression-injection
        allowSandboxField.createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        allowSandboxField.createJxltEngine().createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        allowJxltField.createTemplate(tpl).evaluate(ctx, new StringWriter());
        JexlEngine allowLocal = new JexlBuilder().sandbox(new JexlSandbox(false)).create();
        // ok: java.expression-injection
        allowLocal.createExpression(expr).evaluate(ctx);
        var allowVar = new JexlBuilder().sandbox(new JexlSandbox(false)).create();
        // ok: java.expression-injection
        allowVar.createScript(script).execute(ctx);
        JxltEngine allowLocalJxlt = allowLocal.createJxltEngine();
        // ok: java.expression-injection
        allowLocalJxlt.createTemplate(tpl).evaluate(ctx, new StringWriter());
        var allowVarJxlt = allowVar.createJxltEngine();
        // ok: java.expression-injection
        allowVarJxlt.createExpression(expr).evaluate(ctx);
        JexlSandbox allowSb = new JexlSandbox(false);
        allowSb.allow("com.acme.rules.jexl.Order");
        JexlEngine fromAllowSb = new JexlBuilder().sandbox(allowSb).create();
        // ok: java.expression-injection
        fromAllowSb.createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        new JexlBuilder().sandbox(allowSb).create().createScript(script).execute(ctx);
        // ok: java.expression-injection
        new JexlBuilder().sandbox(allowSb).create().createJxltEngine().createExpression(expr).evaluate(ctx);
        JexlBuilder allowBuilder = new JexlBuilder();
        allowBuilder.sandbox(new JexlSandbox(false));
        // ok: java.expression-injection
        allowBuilder.create().createScript(script).execute(ctx);
        JexlEngine fromAllowBuilder = allowBuilder.create();
        // ok: java.expression-injection
        fromAllowBuilder.createExpression(expr).evaluate(ctx);

        // Safe: explicit JexlPermissions (RESTRICTED, SECURE, NONE, parse(...), create(...), compose(...)).
        // ok: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.RESTRICTED).create().createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.RESTRICTED).create().createJxltEngine().createTemplate(tpl).evaluate(ctx, new StringWriter());
        // ok: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.SECURE).create().createScript(script).execute(ctx);
        // ok: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.NONE).create().createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.RESTRICTED.compose("com.acme.*")).create().createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.SECURE.compose("java.time +{}")) .create().createScript(script).execute(ctx);
        // ok: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.NONE.compose("com.acme.*")).create().createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.parse("com.acme.*")).create().createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        new JexlBuilder().permissions(JexlPermissions.create("com.acme.*")).create().createScript(script).execute(ctx);
        // ok: java.expression-injection
        restrictedField.createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        restrictedField.createJxltEngine().createTemplate(tpl).evaluate(ctx, new StringWriter());
        // ok: java.expression-injection
        safeJxltField.createExpression(expr).evaluate(ctx);
        JexlEngine restrictedLocal = new JexlBuilder().permissions(JexlPermissions.RESTRICTED).create();
        // ok: java.expression-injection
        restrictedLocal.createExpression(expr).evaluate(ctx);
        JxltEngine restrictedLocalJxlt = restrictedLocal.createJxltEngine();
        // ok: java.expression-injection
        restrictedLocalJxlt.createTemplate(tpl).evaluate(ctx, new StringWriter());
        JexlPermissions parsedPerms = JexlPermissions.parse("com.acme.*");
        JexlEngine fromParsedPerms = new JexlBuilder().permissions(parsedPerms).create();
        // ok: java.expression-injection
        fromParsedPerms.createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        new JexlBuilder().permissions(parsedPerms).create().createJxltEngine().createExpression(expr).evaluate(ctx);
        JexlPermissions restrictedPerms = JexlPermissions.RESTRICTED;
        // ok: java.expression-injection
        new JexlBuilder().permissions(restrictedPerms).create().createScript(script).execute(ctx);
        JexlBuilder permBuilder = new JexlBuilder();
        permBuilder.permissions(JexlPermissions.RESTRICTED);
        var fromPermBuilder = permBuilder.create();
        // ok: java.expression-injection
        fromPermBuilder.createExpression(expr).evaluate(ctx);
        // ok: java.expression-injection
        permBuilder.create().createScript(script).execute(ctx);

        // Known limit: a safe JexlEngine returned by a helper method is not recognised.
        JexlEngine helperEngine = buildSafeEngine();
        // todook: java.expression-injection
        helperEngine.createExpression(expr).evaluate(ctx);

        // Look-alike methods on an unrelated class.
        // ok: java.expression-injection
        catalog.createExpression(expr);
        // ok: java.expression-injection
        catalog.createScript(script);
        // ok: java.expression-injection
        catalog.createTemplate(tpl);
        return null;
    }
}

class FormulaCatalog {
    Object createExpression(String s) { return s; }
    Object createScript(String s) { return s; }
    Object createTemplate(String s) { return s; }
}

// Servlet: legacy Apache Commons JEXL 2 (org.apache.commons.jexl2.*).
class LegacyJexl2Servlet extends HttpServlet {
    private final org.apache.commons.jexl2.JexlEngine jexl2Field = new org.apache.commons.jexl2.JexlEngine();
    private org.apache.commons.jexl2.UnifiedJEXL unifiedField;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String expr = request.getParameter("expr");
        String script = request.getParameter("script");
        org.apache.commons.jexl2.JexlContext ctx = new org.apache.commons.jexl2.MapContext();
        ctx.set("input", expr);

        // ruleid: java.expression-injection
        jexl2Field.createExpression(expr).evaluate(ctx);
        // ruleid: java.expression-injection
        jexl2Field.createScript(script).execute(ctx);
        // ruleid: java.expression-injection
        new org.apache.commons.jexl2.JexlEngine().createExpression(expr).evaluate(ctx);
        var localJexl2 = new org.apache.commons.jexl2.JexlEngine();
        // ruleid: java.expression-injection
        localJexl2.createScript(script, null, new String[] { "x" }).execute(ctx, 1);
        // ruleid: java.expression-injection
        unifiedField.parse(expr).evaluate(ctx);
        // ruleid: java.expression-injection
        new org.apache.commons.jexl2.UnifiedJEXL(jexl2Field).parse("Hello ${" + expr + "}").evaluate(ctx);

        // ok: java.expression-injection
        jexl2Field.createExpression("input.length()").evaluate(ctx);
        // ok: java.expression-injection
        jexl2Field.createScript("return input").execute(ctx);
        // ok: java.expression-injection
        unifiedField.parse("Hello ${input}").evaluate(ctx);
    }
}

// Jakarta REST: JEXL 3 expression from query parameter.
@Path("/jexl")
class JexlResource {
    private final JexlEngine engine = new JexlBuilder().create();

    @GET
    public Object run(@QueryParam("q") String q) {
        // ruleid: java.expression-injection
        return engine.createExpression(q).evaluate(new MapContext());
    }
}

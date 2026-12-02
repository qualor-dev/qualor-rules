package com.acme.catalog.dom4j;

import java.io.IOException;
import java.io.StringReader;
import java.util.Map;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.QueryParam;
import org.dom4j.Branch;
import org.dom4j.Document;
import org.dom4j.DocumentException;
import org.dom4j.DocumentHelper;
import org.dom4j.Element;
import org.dom4j.Node;
import org.dom4j.XPath;
import org.dom4j.io.SAXReader;
import org.jaxen.SimpleVariableContext;
import org.jdom2.filter.Filters;
import org.jdom2.xpath.XPathBuilder;
import org.jdom2.xpath.XPathExpression;
import org.jdom2.xpath.XPathFactory;
import org.owasp.esapi.ESAPI;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

// Spring MVC: dom4j and JDOM2 XPath sinks and safe forms.
@RestController
class XmlXPathController {
    private static final Map<String, String> SAFE_PATHS = Map.of("title", "//book/title", "author", "//book/author");
    private Document dom4jDoc;
    private Element dom4jElem;
    private Node dom4jNode;
    private Branch dom4jBranch;
    private org.jdom2.Document jdomDoc;
    private XPathFactory jdomFactory = XPathFactory.instance();
    private XPathFactory injectedJdomFactory;
    private CustomTree customTree;

    @GetMapping("/dom4j")
    Object dom4jQuery(@RequestParam String user, @RequestParam String expr, @RequestParam String n) throws DocumentException {
        // dom4j Document, Element, Node, Branch typed receivers.
        // ruleid: java.xpath-injection
        dom4jDoc.selectNodes("//user[@name='" + user + "']");
        // ruleid: java.xpath-injection
        dom4jDoc.selectSingleNode("//user[@name='" + user + "']");
        // ruleid: java.xpath-injection
        dom4jElem.selectObject("//user[@name='" + user + "']");
        // ruleid: java.xpath-injection
        dom4jElem.valueOf("//user[@name='" + user + "']/email");
        // ruleid: java.xpath-injection
        dom4jNode.numberValueOf("count(//user[@name='" + user + "'])");
        // ruleid: java.xpath-injection
        dom4jNode.matches(expr);
        // ruleid: java.xpath-injection
        dom4jBranch.selectNodes("//user[@role='" + user + "']");
        // ruleid: java.xpath-injection
        dom4jDoc.createXPath("//user[@name='" + user + "']").selectNodes(dom4jDoc);
        // ruleid: java.xpath-injection
        DocumentHelper.createXPath("//user[@name='" + user + "']").selectSingleNode(dom4jDoc);
        SimpleVariableContext dummyCtx = new SimpleVariableContext();
        // ruleid: java.xpath-injection
        DocumentHelper.createXPath("//user[@name='" + user + "']", dummyCtx).selectNodes(dom4jDoc);

        // dom4j var-inferred receivers from DocumentHelper.parseText, SAXReader.read, getRootElement.
        var parsedDoc = DocumentHelper.parseText("<users/>");
        // ruleid: java.xpath-injection
        parsedDoc.selectNodes("//user[@name='" + user + "']");
        // ruleid: java.xpath-injection
        DocumentHelper.parseText("<users/>").selectSingleNode("//user[@name='" + user + "']");
        var rootElem = dom4jDoc.getRootElement();
        // ruleid: java.xpath-injection
        rootElem.valueOf("//user[@name='" + user + "']/email");
        // ruleid: java.xpath-injection
        dom4jDoc.getRootElement().selectNodes("//user[@name='" + user + "']");
        SAXReader reader = new SAXReader();
        var readDoc = reader.read(new StringReader("<users/>"));
        // ruleid: java.xpath-injection
        readDoc.selectSingleNode("//user[@name='" + user + "']");
        // ruleid: java.xpath-injection
        new SAXReader().read(new StringReader("<users/>")).selectNodes("//user[@name='" + user + "']");

        // Safe dom4j: SimpleVariableContext with constant XPath expression.
        XPath safeXp = dom4jDoc.createXPath("//user[@name=$u]");
        SimpleVariableContext varCtx = new SimpleVariableContext();
        varCtx.setVariableValue("u", user);
        safeXp.setVariableContext(varCtx);
        // ok: java.xpath-injection
        safeXp.selectNodes(dom4jDoc);
        // ok: java.xpath-injection
        DocumentHelper.createXPath("//user[@name=$u]", varCtx).selectNodes(dom4jDoc);
        // Safe dom4j: constants, allow-lists, integer parse, ESAPI encoding.
        // ok: java.xpath-injection
        dom4jDoc.selectNodes("//user[@active='true']");
        // ok: java.xpath-injection
        dom4jDoc.selectNodes(SAFE_PATHS.get(expr));
        // ok: java.xpath-injection
        dom4jDoc.selectSingleNode("//user[@id=" + Integer.parseInt(n) + "]");
        // ok: java.xpath-injection
        dom4jDoc.selectNodes("//user[@name='" + ESAPI.encoder().encodeForXPath(user) + "']");

        // Safe look-alikes: String.valueOf, String.matches, unrelated classes MUST NOT fire!
        // ok: java.xpath-injection
        String text = String.valueOf(user);
        // ok: java.xpath-injection
        boolean matched = text.matches(expr);
        // ok: java.xpath-injection
        boolean literalMatched = "abc".matches(user);
        // ok: java.xpath-injection
        customTree.selectNodes("//user[@name='" + user + "']");
        // ok: java.xpath-injection
        customTree.valueOf(user);
        // ok: java.xpath-injection
        customTree.matches(expr);
        return matched;
    }

    @GetMapping("/jdom2")
    Object jdom2Query(@RequestParam String user, @RequestParam String expr, @RequestParam String n) {
        // JDOM2 XPathFactory.compile (typed field/local, inline instance/newInstance, var-inferred).
        // ruleid: java.xpath-injection
        injectedJdomFactory.compile("//user[@name='" + user + "']").evaluate(jdomDoc);
        // ruleid: java.xpath-injection
        jdomFactory.compile("//user[@name='" + user + "']").evaluate(jdomDoc);
        // ruleid: java.xpath-injection
        jdomFactory.compile("//user[@name='" + user + "']", Filters.element()).evaluate(jdomDoc);
        // ruleid: java.xpath-injection
        XPathFactory.instance().compile("//user[@name='" + user + "']", Filters.element(), Map.of()).evaluate(jdomDoc);
        // ruleid: java.xpath-injection
        XPathFactory.newInstance("org.jdom2.xpath.jaxen.JaxenXPathFactory").compile(expr, Filters.element()).evaluate(jdomDoc);
        var varFactory = XPathFactory.instance();
        // ruleid: java.xpath-injection
        varFactory.compile("//user[@name='" + user + "']", Filters.element()).evaluate(jdomDoc);
        var varFactory2 = XPathFactory.newInstance("org.jdom2.xpath.jaxen.JaxenXPathFactory");
        // ruleid: java.xpath-injection
        varFactory2.compile("//user[@name='" + user + "']").evaluate(jdomDoc);
        // JDOM2 XPathBuilder (parameterized, diamond, and raw).
        // ruleid: java.xpath-injection
        new XPathBuilder<org.jdom2.Element>("//user[@name='" + user + "']", Filters.element()).compileWith(jdomFactory);
        // ruleid: java.xpath-injection
        new XPathBuilder<>("//user[@name='" + user + "']", Filters.element()).compileWith(XPathFactory.instance());
        // ruleid: java.xpath-injection
        new XPathBuilder("//user[@name='" + user + "']", Filters.element()).compileWith(jdomFactory);

        // Safe JDOM2: constant expression with request data passed in variables map or setVariable.
        // ok: java.xpath-injection
        XPathFactory.instance().compile("//user[@name=$u]", Filters.element(), Map.of("u", user)).evaluate(jdomDoc);
        XPathExpression<org.jdom2.Element> bound = XPathFactory.instance().compile("//user[@name=$u]", Filters.element(), Map.of("u", ""));
        bound.setVariable("u", user);
        // ok: java.xpath-injection
        bound.evaluate(jdomDoc);
        // ok: java.xpath-injection
        new XPathBuilder<org.jdom2.Element>("//user[@name=$u]", Filters.element()).setVariable("u", user).compileWith(jdomFactory);
        // ok: java.xpath-injection
        jdomFactory.compile("//user[@id=" + Integer.parseInt(n) + "]", Filters.element()).evaluate(jdomDoc);
        // ok: java.xpath-injection
        jdomFactory.compile("//user[@name='" + ESAPI.encoder().encodeForXPath(user) + "']", Filters.element()).evaluate(jdomDoc);
        // ok: java.xpath-injection
        jdomFactory.compile(SAFE_PATHS.get(expr), Filters.element()).evaluate(jdomDoc);

        // Safe look-alike: Pattern.compile is not JDOM2 XPathFactory.compile.
        // ok: java.xpath-injection
        java.util.regex.Pattern.compile(java.util.regex.Pattern.quote(expr));
        return bound;
    }
}

class CustomTree {
    Object selectNodes(String s) { return s; }
    String valueOf(String s) { return s; }
    boolean matches(String s) { return false; }
}

// Servlet & Jakarta REST coverage for dom4j and JDOM2, plus Jaxen known limit.
class XmlXPathServlet extends HttpServlet {
    private Document dom4jDoc;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        // ruleid: java.xpath-injection
        dom4jDoc.selectNodes("//item[@name='" + name + "']");
        // ruleid: java.xpath-injection
        XPathFactory.instance().compile("//item[@name='" + name + "']", Filters.element());
        // ok: java.xpath-injection
        XPathFactory.instance().compile("//item[@name=$n]", Filters.element(), Map.of("n", name));
    }
}

@Path("/xml")
class XmlXPathResource {
    @GET
    public Object find(@QueryParam("q") String q, org.dom4j.Element root) throws Exception {
        // ruleid: java.xpath-injection
        root.selectSingleNode("//entry[@k='" + q + "']");
        // ruleid: java.xpath-injection
        XPathFactory.instance().compile("//entry[@k='" + q + "']");
        // Known limit: direct Jaxen APIs are not checked.
        // todoruleid: java.xpath-injection
        return new org.jaxen.dom.DOMXPath("//entry[@k='" + q + "']").selectNodes(root);
    }
}

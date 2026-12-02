package com.acme.xml;

import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;

// Look-alike Document classes (org.w3c.dom.Document and a custom Document class) must never match.
@RestController
class DomDocumentLookalikeController {
    @GetMapping("/xml/doc")
    void domDoc(@RequestParam String raw) {
        // Non-BSON Document (org.w3c.dom.Document) must not match org.bson.Document sinks.
        // ok: java.nosql-injection
        Document.parse(raw);
        // ok: java.nosql-injection
        new Document("$where", raw);
        // ok: java.nosql-injection
        CustomDocument.parse(raw);
        // ok: java.nosql-injection
        new CustomDocument("$where", raw);
        CustomDocument cd = new CustomDocument();
        // ok: java.nosql-injection
        cd.append("$where", raw);
        // ok: java.nosql-injection
        cd.put("$where", raw);
        // ok: java.nosql-injection
        LocalFilters.where(raw);
    }

    @PostMapping("/xml/find")
    void customCollection(@RequestBody Map<String, Object> filter, Document domDoc) {
        CustomCollection col = new CustomCollection();
        // ok: java.nosql-injection
        col.find(filter);
        // ok: java.nosql-injection
        col.find(domDoc);
    }

    @GetMapping("/xml/qualified-bson")
    void qualifiedBson(@RequestParam String raw) {
        // Explicit org.bson.Document.parse must still fire even when org.w3c.dom.Document is imported.
        // ruleid: java.nosql-injection
        org.bson.Document.parse(raw);
    }
}

class CustomDocument {
    CustomDocument() {}
    CustomDocument(String k, Object v) {}
    static CustomDocument parse(String s) { return new CustomDocument(); }
    CustomDocument append(String k, Object v) { return this; }
    void put(String k, Object v) {}
}

class LocalFilters {
    static String where(String s) { return s; }
}

class CustomCollection {
    void find(Object o) {}
}

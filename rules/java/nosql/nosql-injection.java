package com.acme.catalog;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mongodb.BasicDBObject;
import com.mongodb.DBCollection;
import com.mongodb.DBObject;
import com.mongodb.client.MongoClient;
import com.mongodb.client.MongoCollection;
import com.mongodb.client.MongoDatabase;
import com.mongodb.client.model.Filters;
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
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.bson.BsonDocument;
import org.bson.BsonString;
import org.bson.Document;
import org.bson.conversions.Bson;
import org.bson.json.JsonObject;
import org.bson.types.ObjectId;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.data.mongodb.core.MongoTemplate;
import org.springframework.data.mongodb.core.ReactiveMongoTemplate;
import org.springframework.data.mongodb.core.query.BasicQuery;
import org.springframework.data.mongodb.core.query.BasicUpdate;
import org.springframework.data.mongodb.core.query.Criteria;
import org.springframework.data.mongodb.core.query.Query;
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

// Servlet: raw JSON parsers, BasicQuery, BasicUpdate, Filters.where, and parameter map filters.
public class CatalogServlet extends HttpServlet {
    private MongoCollection<Document> items;
    private MongoTemplate mongoTemplate;
    private DBCollection legacyItems;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String sku = req.getParameter("sku");
        String fields = req.getHeader("X-Fields");
        String expr = req.getQueryString();

        // ruleid: java.nosql-injection
        Document parsed = Document.parse("{ \"sku\": \"" + sku + "\" }");
        items.find(parsed);

        // ruleid: java.nosql-injection
        BsonDocument bson = BsonDocument.parse("{ \"sku\": \"" + fields + "\" }");
        items.find(bson);

        // ruleid: java.nosql-injection
        BasicDBObject legacy = BasicDBObject.parse("{ \"sku\": \"" + expr + "\" }");
        legacyItems.find(legacy);

        // ruleid: java.nosql-injection
        JsonObject rawJson = new JsonObject("{ \"sku\": \"" + sku + "\" }");
        items.find(rawJson);

        // ruleid: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{ \"sku\": \"" + sku + "\" }"), ItemDoc.class);

        // ruleid: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{}", fields), ItemDoc.class);

        // ruleid: java.nosql-injection
        mongoTemplate.updateFirst(new Query(), new BasicUpdate("{ \"$set\": { \"tag\": \"" + sku + "\" } }"), ItemDoc.class);

        // ruleid: java.nosql-injection
        items.find(Filters.where("this.sku == '" + sku + "'"));

        // Unvalidated Servlet parameter map passed as a whole filter document.
        // ruleid: java.nosql-injection
        items.find(new Document(req.getParameterMap()));

        // Safe forms: typed String value in Filters.eq / Document / Criteria / BasicQuery(Document).
        // ok: java.nosql-injection
        items.find(Filters.eq("sku", sku));

        // ok: java.nosql-injection
        items.find(new Document("sku", sku));

        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery(new Document("sku", sku)), ItemDoc.class);

        Document typedFilter = new Document("sku", sku);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery(typedFilter), ItemDoc.class);

        Document typedUpdate = new Document("$set", new Document("tag", sku));
        // ok: java.nosql-injection
        mongoTemplate.updateFirst(new Query(), new BasicUpdate(typedUpdate), ItemDoc.class);

        DBObject typedDbObj = new BasicDBObject("sku", sku);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery(typedDbObj), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.updateFirst(new Query(), new BasicUpdate(typedDbObj), ItemDoc.class);

        BasicDBObject typedBasicObj = new BasicDBObject("sku", sku);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery(typedBasicObj), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.updateFirst(new Query(), new BasicUpdate(typedBasicObj), ItemDoc.class);

        // Safe: ObjectId validation, UUID validation, numeric parsing, constants.
        // ok: java.nosql-injection
        items.find(Document.parse("{ \"_id\": \"" + new ObjectId(sku) + "\" }"));

        // ok: java.nosql-injection
        items.find(Document.parse("{ \"ref\": \"" + UUID.fromString(sku) + "\" }"));

        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{ \"qty\": " + Integer.parseInt(sku) + " }"), ItemDoc.class);

        // ok: java.nosql-injection
        items.find(Document.parse("{ \"active\": true }"));
    }

    static class Sizes {
        enum Size {
            SMALL, LARGE
        }
    }

    void nestedLimitCheck(HttpServletRequest req) {
        String key = req.getParameter("size");
        // Known limit: an enum nested in a nested class, named from outside that class, is not recognised.
        // todook: java.nosql-injection
        Document.parse("{ \"size\": \"" + Sizes.Size.valueOf(key).name() + "\" }");
    }

    void javaxServlet(javax.servlet.http.HttpServletRequest req) {
        // ruleid: java.nosql-injection
        Document.parse("{ \"sku\": \"" + req.getParameter("sku") + "\" }");
        // ruleid: java.nosql-injection
        items.find(new Document(req.getParameterMap()));
    }

    void jakartaRaw(jakarta.servlet.ServletRequest req) {
        // ruleid: java.nosql-injection
        Document.parse("{ \"sku\": \"" + req.getParameter("sku") + "\" }");
        // ruleid: java.nosql-injection
        items.find(new Document(req.getParameterMap()));
    }

    void javaxRaw(javax.servlet.ServletRequest req) {
        // ruleid: java.nosql-injection
        Document.parse("{ \"sku\": \"" + req.getParameter("sku") + "\" }");
        // ruleid: java.nosql-injection
        items.find(new Document(req.getParameterMap()));
    }
}

// Spring MVC: $where / $function / $accumulator, unvalidated Map/Document filters, HttpEntity.
@RestController
class ItemNoSqlController {
    private static final Map<String, String> FILTERS = Map.of(
        "active", "{ \"active\": true }",
        "archived", "{ \"active\": false }"
    );

    private MongoCollection<Document> items;
    private MongoDatabase database;
    private MongoClient mongoClient;
    private com.mongodb.client.ClientSession clientSession;
    private MongoTemplate mongoTemplate;
    private DBCollection legacyCollection;
    private ObjectMapper objectMapper;

    enum Preset {
        ACTIVE, ARCHIVED
    }

    static class Nested {
        enum InnerPreset {
            FAST, SLOW
        }
    }

    @GetMapping("/items/where")
    List<ItemDoc> searchWhere(
            @RequestParam String expr,
            @PathVariable String tag,
            @RequestHeader("X-Filter") String headerFilter,
            @RequestParam long limit,
            @RequestParam UUID traceId) {

        // ruleid: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("$where").is(expr)), ItemDoc.class);

        // ruleid: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("$where").isValue(expr)), ItemDoc.class);

        // ruleid: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("active").is(true).and("$where").is(expr)), ItemDoc.class);

        Criteria base = Criteria.where("active").is(true);
        // ruleid: java.nosql-injection
        base.and("$where").is(headerFilter);

        // ruleid: java.nosql-injection
        items.find(new Document("$where", expr));

        // ruleid: java.nosql-injection
        items.find(new Document("active", true).append("$where", tag));

        Document built = new Document();
        // ruleid: java.nosql-injection
        built.put("$where", expr);

        var varDoc = new Document();
        // ruleid: java.nosql-injection
        varDoc.append("$where", expr);

        // ruleid: java.nosql-injection
        legacyCollection.find(new BasicDBObject("$where", expr));

        BasicDBObject dbo = new BasicDBObject();
        // ruleid: java.nosql-injection
        dbo.append("$where", expr);
        // ruleid: java.nosql-injection
        dbo.put("$where", tag);

        // ruleid: java.nosql-injection
        items.find(new BsonDocument("$where", new BsonString(expr)));

        BsonDocument bd = new BsonDocument();
        // ruleid: java.nosql-injection
        bd.append("$where", new BsonString(expr));
        // ruleid: java.nosql-injection
        bd.put("$where", new BsonString(tag));

        // Server-side JS via $function and $accumulator in Document / BasicDBObject / BsonDocument.
        Document fnSpec = new Document("body", expr).append("args", List.of("$sku")).append("lang", "js");
        // ruleid: java.nosql-injection
        new Document("$function", fnSpec);

        // ruleid: java.nosql-injection
        new Document().append("$accumulator", new Document("init", expr));

        // ruleid: java.nosql-injection
        new BasicDBObject("$function", fnSpec);

        // ruleid: java.nosql-injection
        new BsonDocument("$accumulator", new BsonDocument("init", new BsonString(expr)));

        // Safe: Criteria / Filters with constant field name and typed String or scalar.
        // ok: java.nosql-injection
        Criteria.where("$where").ne(expr);
        // ok: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("tag").is(tag)), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("active").is(true).and("tag").is(tag)), ItemDoc.class);
        // ok: java.nosql-injection
        items.find(Filters.eq("tag", tag));
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{ \"limit\": " + limit + " }"), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{ \"trace\": \"" + traceId + "\" }"), ItemDoc.class);

        // Allow-list lookups: Map.of and enum valueOf.
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery(FILTERS.get(expr)), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery(FILTERS.getOrDefault(expr, "{}")), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery(Map.of("a", "{ \"a\": 1 }").get(expr)), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery(Map.of("a", "{ \"a\": 1 }").getOrDefault(expr, "{}")), ItemDoc.class);
        // Request-data fallback stays tainted.
        // ruleid: java.nosql-injection
        mongoTemplate.find(new BasicQuery(FILTERS.getOrDefault("a", expr)), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{ \"preset\": \"" + Preset.valueOf(expr).name() + "\" }"), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{ \"preset\": \"" + Enum.valueOf(Preset.class, expr).name() + "\" }"), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{ \"preset\": \"" + java.lang.Enum.valueOf(Preset.class, expr).name() + "\" }"), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{ \"preset\": \"" + ItemNoSqlController.Preset.valueOf(expr).name() + "\" }"), ItemDoc.class);
        // ok: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{ \"preset\": \"" + TopLevelPreset.valueOf(expr).name() + "\" }"), ItemDoc.class);

        // Plain java.util.HashMap with "$where" key is not a MongoDB BSON Document.
        Map<String, Object> plainMap = new HashMap<>();
        // ok: java.nosql-injection
        plainMap.put("$where", expr);

        // StringBuilder / StringBuffer propagators.
        StringBuilder sb1 = new StringBuilder();
        sb1.append("{ \"tag\": \"");
        sb1.append(tag);
        sb1.append("\" }");
        // ruleid: java.nosql-injection
        Document.parse(sb1.toString());

        StringBuilder sb2 = new StringBuilder();
        sb2.append("{ \"tag\": \"").append(tag).append("\" }");
        // ruleid: java.nosql-injection
        new BasicQuery(sb2.toString());

        StringBuilder sb3 = new StringBuilder("{}");
        sb3.insert(1, tag);
        // ruleid: java.nosql-injection
        Document.parse(sb3.toString());

        StringBuffer sb4 = new StringBuffer("{x}");
        sb4.replace(1, 2, tag);
        // ruleid: java.nosql-injection
        Document.parse(sb4.toString());

        return List.of();
    }

    @PostMapping("/items/search")
    void searchUnvalidatedMap(
            @RequestBody Map<String, Object> filterMap,
            @RequestBody Document filterDoc,
            @RequestBody BsonDocument filterBson,
            @RequestBody BasicDBObject filterDbo,
            @RequestBody List<Document> pipeline,
            @RequestBody Collection<Bson> stages,
            @RequestBody List<Map<String, Object>> mapPipeline,
            @RequestBody ItemSearchDto dto,
            @RequestPart("query") String partQuery) throws Exception {

        // Unvalidated @RequestBody Map / Document / BsonDocument passed as query filter.
        // ruleid: java.nosql-injection
        items.find(new Document(filterMap));

        Document wrapped = new Document(filterMap);
        // ruleid: java.nosql-injection
        items.find(wrapped);

        // ruleid: java.nosql-injection
        items.find(filterDoc);

        // ruleid: java.nosql-injection
        items.find(filterBson);

        // ruleid: java.nosql-injection
        items.deleteOne(new Document(filterMap));

        // ruleid: java.nosql-injection
        items.deleteMany(filterDoc);

        // ruleid: java.nosql-injection
        items.countDocuments(filterDoc);

        // ruleid: java.nosql-injection
        items.updateOne(filterDoc, new Document("$set", new Document("seen", true)));

        // ruleid: java.nosql-injection
        items.updateMany(new Document("active", true), new Document(filterMap));

        // ruleid: java.nosql-injection
        items.findOneAndUpdate(filterDoc, new Document("$set", new Document("seen", true)));

        // ruleid: java.nosql-injection
        items.findOneAndDelete(filterDoc);

        // ruleid: java.nosql-injection
        items.findOneAndReplace(filterDoc, new Document("sku", "fixed"));

        // ruleid: java.nosql-injection
        items.replaceOne(filterDoc, new Document("sku", "fixed"));

        // ruleid: java.nosql-injection
        items.distinct("sku", filterDoc, String.class);

        // ruleid: java.nosql-injection
        items.aggregate(List.of(filterDoc));

        // ruleid: java.nosql-injection
        database.runCommand(filterDoc);

        // ruleid: java.nosql-injection
        database.getCollection("items").find(filterDoc);

        // ruleid: java.nosql-injection
        mongoClient.getDatabase("shop").getCollection("items").find(filterDoc);

        var localCol = database.getCollection("items");
        // ruleid: java.nosql-injection
        localCol.find(filterDoc);

        // ruleid: java.nosql-injection
        mongoTemplate.find(new BasicQuery(filterDoc), ItemDoc.class);

        // ruleid: java.nosql-injection
        mongoTemplate.find(new BasicQuery(new Document(filterMap)), ItemDoc.class);

        // ruleid: java.nosql-injection
        mongoTemplate.updateFirst(new Query(), new BasicUpdate(filterDoc), ItemDoc.class);

        // Unvalidated Map/Object passed as value into Filters / Criteria can carry {"$ne": null}.
        // ruleid: java.nosql-injection
        Bson eqFilter = Filters.eq("owner", filterMap);
        // ruleid: java.nosql-injection
        Criteria.where("owner").is(filterMap);
        // ruleid: java.nosql-injection
        Criteria.where("active").is(true).and("owner").is(filterMap);
        Criteria baseCrit = Criteria.where("active").is(true);
        // ruleid: java.nosql-injection
        baseCrit.and("owner").is(filterMap);

        // Legacy DBCollection filter and non-filter insert.
        // ruleid: java.nosql-injection
        legacyCollection.find(new BasicDBObject(filterMap));
        // ok: java.nosql-injection
        legacyCollection.insert(new BasicDBObject(filterMap));

        // @RequestPart raw JSON query.
        // ruleid: java.nosql-injection
        new BasicQuery(partQuery);

        // Safe: inserting a user-provided document is storing data, not querying (including 2-arg session overload).
        // ok: java.nosql-injection
        items.insertOne(new Document(filterMap));
        // ok: java.nosql-injection
        items.insertOne(clientSession, new Document(filterMap));
        // ok: java.nosql-injection
        database.getCollection("items").insertOne(new Document(filterMap));
        // ok: java.nosql-injection
        items.insertMany(List.of(new Document(filterMap)));

        // Safe: typed String field from a DTO passed to Filters.eq / Criteria.where().is().
        // ok: java.nosql-injection
        items.find(Filters.eq("sku", dto.getSku()));
        // ok: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("sku").is(dto.getSku())), ItemDoc.class);

        // Safe: explicit String coercion of a Map entry for equality filter (inline and via local).
        // ok: java.nosql-injection
        items.find(Filters.eq("owner", (String) filterMap.get("owner")));
        // ok: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("owner").is(String.valueOf(filterMap.get("owner")))), ItemDoc.class);
        String ownerVal = String.valueOf(filterMap.get("owner"));
        // ok: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("owner").is(ownerVal)), ItemDoc.class);
        String ownerObj = java.util.Objects.toString(filterMap.get("owner"), "");
        // ok: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("owner").is(ownerObj)), ItemDoc.class);

        // String coercion does NOT protect server-side JS $where, nor a nested raw-JSON sink.
        // ruleid: java.nosql-injection
        items.find(Filters.where((String) filterMap.get("expr")));
        // ruleid: java.nosql-injection
        items.find(Filters.where(String.valueOf(filterMap.get("expr"))));
        // ruleid: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("owner").is(String.valueOf(Document.parse(partQuery)))), ItemDoc.class);

        // Jackson ObjectMapper decoding untrusted JSON body into Map/Document vs typed DTO.
        Map<String, Object> decoded = objectMapper.readValue(partQuery, Map.class);
        // ruleid: java.nosql-injection
        items.find(new Document(decoded));

        Document decodedDoc = objectMapper.readValue(partQuery, Document.class);
        // ruleid: java.nosql-injection
        items.find(decodedDoc);

        String decodedStr = objectMapper.readValue(partQuery, String.class);
        // ok: java.nosql-injection
        items.find(Filters.eq("sku", decodedStr));

        ItemSearchDto decodedDto = objectMapper.readValue(partQuery, ItemSearchDto.class);
        // ok: java.nosql-injection
        items.find(Filters.eq("sku", decodedDto.getSku()));

        // Known limit: untyped Map field on a strongly-typed @RequestBody DTO is not tracked as MAP_DOC.
        // todoruleid: java.nosql-injection
        items.find(new Document(dto.getExtra()));

        // Safe: MongoDB typed getString() and scalar getters on Document / BsonDocument / BasicDBObject.
        String safeUser = filterDoc.getString("user");
        // ok: java.nosql-injection
        items.find(Filters.eq("user", safeUser));
        // ok: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("user").is(safeUser)), ItemDoc.class);
        // ok: java.nosql-injection
        items.find(new Document("user", safeUser));
        // ok: java.nosql-injection
        items.find(Filters.eq("user", filterDoc.getString("user")));
        // ok: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("user").is(filterDoc.getString("user"))), ItemDoc.class);
        // ok: java.nosql-injection
        items.find(new Document("user", filterDoc.getString("user")));
        // ok: java.nosql-injection
        items.find(Filters.eq("user", filterBson.getString("user")));
        // ok: java.nosql-injection
        items.find(Filters.eq("user", filterDbo.getString("user")));

        // Safe: typed scalar getters cannot carry operator documents, raw JSON, or JS.
        // ok: java.nosql-injection
        items.find(Filters.eq("count", filterDoc.getInteger("count")));
        // ok: java.nosql-injection
        Document.parse("{ \"count\": " + filterDoc.getInteger("count") + " }");
        // ok: java.nosql-injection
        Document.parse("{ \"id\": " + filterDoc.getLong("id") + ", \"ok\": " + filterDoc.getBoolean("ok") + " }");
        // ok: java.nosql-injection
        items.find(Filters.eq("price", filterDoc.getDouble("price")));
        // ok: java.nosql-injection
        items.find(Filters.eq("_id", filterDoc.getObjectId("_id")));
        // ok: java.nosql-injection
        items.find(Filters.eq("n", filterBson.getInt32("n")));
        // ok: java.nosql-injection
        items.find(Filters.eq("n", filterDbo.getInt("n")));

        // getString() STILL fires for raw JSON parsing and server-side JS $where.
        // ruleid: java.nosql-injection
        Document.parse(safeUser);
        // ruleid: java.nosql-injection
        Document.parse(filterDoc.getString("raw"));
        // ruleid: java.nosql-injection
        items.find(Filters.where(filterDoc.getString("expr")));
        // ruleid: java.nosql-injection
        items.find(Filters.where(filterDbo.getString("expr")));

        // Untyped .get(...) on Document / BsonDocument / BasicDBObject can still carry operators.
        // ruleid: java.nosql-injection
        items.find(Filters.eq("x", filterDoc.get("x")));
        // ruleid: java.nosql-injection
        items.find(Filters.eq("x", filterBson.get("x")));
        // ruleid: java.nosql-injection
        items.find(Filters.eq("x", filterDbo.get("x")));

        // Combined filters: CLEAN_STR sibling must not suppress an unvalidated filter sibling.
        // ruleid: java.nosql-injection
        items.find(Filters.and(Filters.eq("name", safeUser), filterDoc));
        // ruleid: java.nosql-injection
        items.find(Filters.or(Filters.eq("name", safeUser), filterDoc));
        // ruleid: java.nosql-injection
        items.find(Filters.nor(Filters.eq("name", safeUser), filterDoc));
        // ruleid: java.nosql-injection
        items.find(Filters.not(filterDoc));
        // ok: java.nosql-injection
        items.find(Filters.and(Filters.eq("name", safeUser), Filters.eq("role", filterDoc.getString("role"))));
        // Non-combinator Filters / non-equality Criteria methods stay quiet.
        // ok: java.nosql-injection
        Filters.ne("owner", filterMap);
        // ok: java.nosql-injection
        Criteria.where("owner").ne(filterMap);

        // Nested sinks inside exact sanitizers / CLEAN_STR must still fire (proves exact: true).
        // ruleid: java.nosql-injection
        String.valueOf(Filters.eq("owner", filterMap));
        // ruleid: java.nosql-injection
        new ObjectId(Document.parse(partQuery).getString("_id"));
        // ruleid: java.nosql-injection
        UUID.fromString(Document.parse(partQuery).getString("id"));
        // ruleid: java.nosql-injection
        filterDoc.getInteger(Document.parse(partQuery).getString("k"));
        // ruleid: java.nosql-injection
        filterBson.getInt32(Document.parse(partQuery).getString("k"));
        // ruleid: java.nosql-injection
        filterDbo.getInt(Document.parse(partQuery).getString("k"));

        // Inline new Document(...).append(...) with CLEAN_STR sibling plus unvalidated sibling.
        // ruleid: java.nosql-injection
        items.find(new Document("name", safeUser).append("filter", filterDoc.get("filter")));
        // ruleid: java.nosql-injection
        items.find(new Document("filter", filterDoc.get("filter")).append("name", safeUser));
        // ok: java.nosql-injection
        items.find(new Document("name", safeUser).append("role", filterDoc.getString("role")));
        // ok: java.nosql-injection
        items.find(new Document("name", (String) filterMap.get("name")).append("role", (String) filterMap.get("role")));
        // ok: java.nosql-injection
        items.insertOne(new Document("name", safeUser).append("filter", filterDoc.get("filter")));
        // ok: java.nosql-injection
        Bson safeEq = Filters.eq("user", filterDoc.getString("user"));
        // ok: java.nosql-injection
        Bson safeCastEq = Filters.eq("user", (String) filterMap.get("user"));
        // ok: java.nosql-injection
        Bson safeObjStrEq = Filters.eq("user", java.util.Objects.toString(filterMap.get("user"), ""));
        // ok: java.nosql-injection
        Bson safeBsonEq = Filters.eq("user", filterBson.getString("user"));
        // ok: java.nosql-injection
        Bson safeDboEq = Filters.eq("user", filterDbo.getString("user"));

        // Known limit: mixing CLEAN_STR and unvalidated values on the same Document variable across
        // separate statements merges CLEAN_STR onto the variable.
        Document mixedDoc = new Document("name", safeUser);
        mixedDoc.append("filter", filterDoc.get("filter"));
        // todoruleid: java.nosql-injection
        items.find(mixedDoc);

        // List / Collection of Document / Bson / Map aggregation pipelines.
        // ruleid: java.nosql-injection
        items.aggregate(pipeline);
        // ruleid: java.nosql-injection
        items.aggregate(stages);
        // ruleid: java.nosql-injection
        items.aggregate(mapPipeline.stream().map(Document::new).toList());
    }

    // Non-request annotations and non-mapping methods must not become MAP_DOC sources.
    void diInjected(@Qualifier("defaults") Map<String, Object> defaults) {
        // ok: java.nosql-injection
        items.find(new Document(defaults));
    }

    @Bean
    void nonMappingEntity(HttpEntity<Map<String, Object>> entity) {
        // ok: java.nosql-injection
        items.find(new Document(entity.getBody()));
    }

    @PostMapping("/items/entity")
    void entityFilter(
            HttpEntity<Map<String, Object>> entity,
            RequestEntity<Document> reqEntity,
            HttpEntity<List<Document>> entityPipeline) {
        // ruleid: java.nosql-injection
        items.find(new Document(entity.getBody()));
        // ruleid: java.nosql-injection
        items.find(reqEntity.getBody());
        // ruleid: java.nosql-injection
        items.aggregate(entityPipeline.getBody());
    }

    @RequestMapping("/items/entity-str")
    void entityString(HttpEntity<String> entity) {
        // ruleid: java.nosql-injection
        Document.parse(entity.getBody());
    }

    @GetMapping("/items/model")
    void modelAttr(@ModelAttribute ItemSearchDto form) {
        // ruleid: java.nosql-injection
        new BasicQuery("{ \"sku\": \"" + form.getSku() + "\" }");
    }

    // Known limits inherited from the shared Java source block.
    @GetMapping("/items/limits")
    void sharedLimits(String unannotated, @RequestParam List<Long> ids, @RequestParam Optional<Long> optId) {
        // Unannotated Spring MVC parameter is not a source.
        // todoruleid: java.nosql-injection
        Document.parse(unannotated);
        // Non-scalar generic wrapper over Long is still a source.
        // todook: java.nosql-injection
        new BasicQuery("{ \"ids\": \"" + ids.toString() + "\" }");
        // todook: java.nosql-injection
        new BasicQuery("{ \"id\": \"" + optId.toString() + "\" }");
    }

    // Non-handler helper: not a source.
    void internalHelper(Map<String, Object> localFilter, String fixedQuery) {
        // ok: java.nosql-injection
        items.find(new Document(localFilter));
        // ok: java.nosql-injection
        Document.parse(fixedQuery);
    }
}

// Jakarta REST (JAX-RS).
@Path("/products")
class ProductNoSqlResource {
    private MongoCollection<Document> products;
    private MongoTemplate mongoTemplate;

    @GET
    @Path("/{code}")
    public void getProduct(
            @PathParam("code") String code,
            @QueryParam("raw") String raw,
            @HeaderParam("X-Js") String js) {
        // ruleid: java.nosql-injection
        products.find(Document.parse(raw));
        // ruleid: java.nosql-injection
        products.find(Filters.where("this.code == '" + js + "'"));
        // ruleid: java.nosql-injection
        mongoTemplate.find(new BasicQuery("{ \"code\": \"" + code + "\" }"), ItemDoc.class);

        // ok: java.nosql-injection
        products.find(Filters.eq("code", code));
        // ok: java.nosql-injection
        mongoTemplate.find(new Query(Criteria.where("code").is(code)), ItemDoc.class);
    }

    @POST
    public void formFilter(@FormParam("filter") String filter) {
        // ruleid: java.nosql-injection
        Document.parse(filter);
    }
}

// Spring WebFlux: reactive controllers, ServerWebExchange, ServerRequest, RouterFunctions.
@RestController
class ReactiveNoSqlController {
    private com.mongodb.reactivestreams.client.MongoCollection<Document> reactiveItems;
    private com.mongodb.reactivestreams.client.MongoDatabase reactiveDb;
    private com.mongodb.reactivestreams.client.MongoClient reactiveClient;
    private ReactiveMongoTemplate reactiveTemplate;

    @PostMapping("/reactive/items")
    Mono<Void> reactiveQuery(
            @RequestBody Mono<String> rawMono,
            @RequestBody Flux<String> rawFlux,
            @RequestBody Mono<Map<String, Object>> mapMono,
            @RequestBody Mono<List<Document>> pipelineMono,
            @RequestBody Mono<Integer> numMono) {
        pipelineMono.flatMap(p -> {
            // ruleid: java.nosql-injection
            return Mono.from(reactiveItems.aggregate(p)).then();
        });
        rawMono.flatMap(raw -> {
            // ruleid: java.nosql-injection
            return reactiveTemplate.find(new BasicQuery(raw), ItemDoc.class).then();
        });
        rawFlux.filter(s -> !s.isEmpty()).doOnNext(raw -> {
            // ruleid: java.nosql-injection
            Document.parse(raw);
        });
        mapMono.flatMap(map -> {
            String safeKey = String.valueOf(map.get("name"));
            // ruleid: java.nosql-injection
            Mono.from(reactiveItems.find(new Document("name", safeKey).append("filter", map.get("filter"))));
            // ruleid: java.nosql-injection
            Mono.from(reactiveItems.find(new Document("filter", map.get("filter")).append("name", safeKey)));
            // ruleid: java.nosql-injection
            Mono.from(reactiveItems.find(new Document(map)));
            // ruleid: java.nosql-injection
            Mono.from(reactiveItems.updateOne(new Document("active", true), new Document(map)));
            // ruleid: java.nosql-injection
            Mono.from(reactiveDb.getCollection("items").find(new Document(map)));
            // ruleid: java.nosql-injection
            Mono.from(reactiveClient.getDatabase("shop").getCollection("items").find(new Document(map)));
            var localReactive = reactiveDb.getCollection("items");
            // ruleid: java.nosql-injection
            Mono.from(localReactive.find(new Document(map)));
            // ruleid: java.nosql-injection
            return Mono.from(reactiveDb.runCommand(new Document(map))).then();
        });
        numMono.flatMap(n -> {
            // ok: java.nosql-injection
            return reactiveTemplate.find(new BasicQuery("{ \"id\": " + n + " }"), ItemDoc.class).then();
        });
        rawMono.map(Integer::parseInt).flatMap(n -> {
            // Known limit: .map(...) on a tainted publisher keeps the publisher tainted.
            // todook: java.nosql-injection
            return reactiveTemplate.find(new BasicQuery("{ \"id\": " + n + " }"), ItemDoc.class).then();
        });
        return Mono.empty();
    }

    @GetMapping("/reactive/exchange")
    Mono<Void> fromExchange(ServerWebExchange exchange, ServerHttpRequest request) {
        // ruleid: java.nosql-injection
        Document.parse(request.getQueryParams().getFirst("q"));
        // ruleid: java.nosql-injection
        Document.parse(exchange.getRequest().getHeaders().getFirst("X-Q"));
        var req = exchange.getRequest();
        // ruleid: java.nosql-injection
        new BasicQuery(req.getQueryParams().getFirst("q"));
        exchange.getFormData().flatMap(form -> {
            // ruleid: java.nosql-injection
            Document.parse(form.getFirst("q"));
            return Mono.empty();
        });
        // RequestPath.contextPath() is server-configured, safe.
        // ok: java.nosql-injection
        Document.parse("{ \"ctx\": \"" + exchange.getRequest().getPath().contextPath().value() + "\" }");
        RequestPath rp = request.getPath();
        // ok: java.nosql-injection
        Document.parse("{ \"ctx\": \"" + rp.contextPath().value() + "\" }");
        return Mono.empty();
    }

    private Mono<Void> handleRawHelper(String raw) {
        // Known limit: method reference passed to flatMap is not followed.
        // todoruleid: java.nosql-injection
        Document.parse(raw);
        return Mono.empty();
    }

    Mono<ServerResponse> functionalHandler(ServerRequest request) {
        // ruleid: java.nosql-injection
        Document.parse(request.pathVariable("q"));
        // ruleid: java.nosql-injection
        new BasicQuery(request.queryParam("q").orElseGet(() -> "{}"));
        String qOr = request.queryParam("q").orElseGet(() -> {
            // ok: java.nosql-injection
            Document.parse("{}");
            return "{}";
        });
        // ruleid: java.nosql-injection
        Document.parse(qOr);
        request.bodyToMono(Map.class).flatMap(m -> {
            // ruleid: java.nosql-injection
            return Mono.from(reactiveItems.find(new Document(m))).then();
        });
        request.bodyToFlux(Map.class).flatMap(m -> {
            // ruleid: java.nosql-injection
            return Mono.from(reactiveItems.find(new Document(m))).then();
        });
        request.bodyToMono(Document.class).flatMap(d -> {
            // ruleid: java.nosql-injection
            return Mono.from(reactiveItems.find(d)).then();
        });
        request.bodyToMono(String.class).flatMap(s -> {
            // ok: java.nosql-injection
            return Mono.from(reactiveItems.find(Filters.eq("sku", s))).then();
        });
        request.bodyToMono(Integer.class).flatMap(n -> {
            // ok: java.nosql-injection
            Document.parse("{ \"n\": " + n + " }");
            return Mono.empty();
        });
        request.bodyToMono(String.class).flatMap(this::handleRawHelper);
        return ServerResponse.ok().build();
    }

    RouterFunction<ServerResponse> routes() {
        return RouterFunctions.route()
            .GET("/fn/items/{q}", req -> {
                // ruleid: java.nosql-injection
                Document.parse(req.pathVariable("q"));
                return ServerResponse.ok().build();
            })
            .POST("/fn/search", req -> req.bodyToMono(Map.class).flatMap(m -> {
                // ruleid: java.nosql-injection
                Mono.from(reactiveItems.find(new Document(m)));
                return ServerResponse.ok().build();
            }))
            .POST("/fn/stream", req -> req.bodyToFlux(Document.class).flatMap(d -> {
                // ruleid: java.nosql-injection
                Mono.from(reactiveItems.find(d));
                return ServerResponse.ok().build();
            }).then(ServerResponse.ok().build()))
            .POST("/fn/safe", req -> req.bodyToMono(String.class).flatMap(s -> {
                // ok: java.nosql-injection
                Mono.from(reactiveItems.find(Filters.eq("sku", s)));
                return ServerResponse.ok().build();
            }))
            .path("/fn/api", b -> b
                .POST("/nested/{q}", req -> {
                    // ruleid: java.nosql-injection
                    Filters.where(req.exchange().getRequest().getQueryParams().getFirst("q"));
                    return ServerResponse.ok().build();
                }))
            .build();
    }

    void nonRouterBodyToMono(FakeRequest fakeReq) {
        fakeReq.bodyToMono(Map.class).flatMap(m -> {
            // ok: java.nosql-injection
            return Mono.from(reactiveItems.find(new Document(m))).then();
        });
        fakeReq.bodyToFlux(Map.class).flatMap(m -> {
            // ok: java.nosql-injection
            return Mono.from(reactiveItems.find(new Document(m))).then();
        });
    }
}

class FakeRequest {
    <T> Mono<T> bodyToMono(Class<T> cls) {
        return Mono.empty();
    }

    <T> Flux<T> bodyToFlux(Class<T> cls) {
        return Flux.empty();
    }
}

enum TopLevelPreset {
    ONE, TWO
}

class ItemDoc {
    String sku;
}

class ItemSearchDto {
    private String sku;
    private Map<String, Object> extra;

    String getSku() {
        return sku;
    }

    Map<String, Object> getExtra() {
        return extra;
    }
}

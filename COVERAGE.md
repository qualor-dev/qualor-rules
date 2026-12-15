# Coverage map

What the rules should cover, security rules (OpenGrep, `rules/`) and code-quality rules (ast-grep,
`quality/`), and how to choose the next rows of `BACKLOG.md`. `/write-rules`
reads this file when fewer `todo` rows remain than it was asked to write.

## Extending the backlog

1. Collect the `candidate` cells of the matrix below (only the requested language's column, if
   the run names one).
2. Drop a candidate whose id is already in `BACKLOG.md`, whatever its status. A new framework or
   API for a category that already has a rule is a maintenance row `<lang>.<name>#<topic>` on that
   rule, never a second rule.
3. Apply the doc gate: open the official documentation (the allowed sources below) and confirm it
   describes the source (for taint rules), the dangerous API or setting, and the safe form. No
   such page: leave the cell `candidate`, add "(no docs found: <what is missing>)" to it, and go
   on. For a large extension (more than ten rows) you may give the doc gate of each language to
   one read-only subagent with this section and the language's candidate cells; it returns the
   rows it would add, with the doc URLs that passed the gate, and you write them.
4. Rank what is left with the priority rules, take as many as the run needs plus five, and append
   them below the last `todo` row in rank order. Maintenance rows go above the first `todo` rule
   row instead. A row takes the cell's id, `dir` (the category directory) and kind as they stand.
5. In the matrix, replace each `candidate` you used by the new id.
6. `npm run check`, then commit `BACKLOG.md` and `COVERAGE.md` alone:
   `git commit -s -m "docs(backlog): add <k> rows from COVERAGE.md"`.

When no candidate passes the gate, stop and ask the maintainer which category or framework to add
next ("Growing the map" below); do not invent rows outside the map.

## Priority rules

Apply them in this order; a later rule only breaks ties of the earlier ones.

1. **Known defects first.** Maintenance rows on shipped rules (a false-positive shape, a missed
   source of an in-scope framework, a limit to record) come before new rules.
2. **Taint before misuse before hotspots.** Taint `issue` rules, then definite-misuse `issue`
   rules, then `hotspot` rules.
3. **Weight of the weakness.** Prefer categories high in the current CWE Top 25
   (https://cwe.mitre.org/top25/) and in the current OWASP Top 10 (https://owasp.org/Top10/).
   Within taint rules: injection into an interpreter (code, command, SQL, NoSQL, template,
   expression language) before file and network access (path, archive, SSRF), before output
   (XSS, open redirect, headers), before the rest (XPath, LDAP, regex).
4. **Framework popularity.** Cover the in-scope frameworks of a language (below) in every rule
   before adding a framework. Within a language, the most used framework's shapes go into the
   fixture first.
5. **Balance the languages.** Among equals, take the language with the fewest `todo` + `done`
   rows.
6. **One rule per language, category and sink family**, named `<lang>.<category-ish-name>` like
   the rows already there (`js.path-traversal`, `java.zip-slip`). Never reuse an id.
7. **Docs or nothing.** A row exists only if official docs describe its sources, sinks and safe
   APIs (the doc gate above).

## The matrix

Cells hold the backlog id, `candidate: <id> — <API lead>` (the id the row would get), or `n/a` with
the reason. A cell with a rule id may also list maintenance candidates on that rule,
`candidate: <id>#<topic> — <lead>` (a framework or API to add; it becomes a maintenance row).
`dir` is the category directory under `rules/<lang>/`; `kind` applies to every cell of the row.
Hints in cells are leads for the doc gate, not facts.

| category | dir | CWE | kind | js | python | java | go | csharp |
|---|---|---|---|---|---|---|---|---|
| SQL injection | sql | CWE-89 | issue | js.sql-injection | python.sql-injection | java.sql-injection | go.sql-injection | csharp.sql-injection |
| NoSQL injection | nosql | CWE-943 | issue | js.nosql-injection | python.nosql-injection | java.nosql-injection | go.nosql-injection | csharp.nosql-injection |
| Command injection | command | CWE-78 | issue | js.command-injection | python.command-injection | java.command-injection | go.command-injection | csharp.command-injection |
| Code injection | code | CWE-94, CWE-95 | issue | js.code-injection; js.code-injection#browser | python.code-injection | java.code-injection | n/a: no eval in the standard library | csharp.code-injection |
| Template injection | template | CWE-1336, CWE-94 | issue | js.template-injection | python.template-injection; python.template-injection#mako; python.template-injection#compile-expression | java.template-injection (spring view names n/a: Thymeleaf 3.0.12+ checks view names against request input and uses restricted mode; no in-file view-resolver signal) | go.template-injection | csharp.template-injection |
| Expression language injection | expression | CWE-917 | issue | n/a | n/a | java.expression-injection; java.expression-injection#jexl | n/a | n/a: no expression language in ASP.NET Core |
| Unsafe reflection | reflection | CWE-470 | issue | js.unsafe-require | python.unsafe-import | java.unsafe-reflection | n/a | csharp.unsafe-reflection |
| Path traversal | path | CWE-22 | issue | js.path-traversal | python.path-traversal | java.path-traversal | go.path-traversal | csharp.path-traversal |
| Archive extraction (zip slip), taint from the entry name | archive | CWE-22 | issue | js.zip-slip | n/a: zipfile sanitises names; tar is the hotspot row below | java.zip-slip; java.zip-slip#zipfs | go.zip-slip | csharp.zip-slip |
| Archive extraction without a filter | archive | CWE-22 | hotspot | n/a | python.tar-extraction | n/a | n/a | n/a |
| SSRF | ssrf | CWE-918 | issue | js.ssrf | python.ssrf | java.ssrf | go.ssrf | csharp.ssrf |
| XSS | xss | CWE-79 | issue | js.xss | python.xss | java.xss | go.xss | csharp.xss |
| DOM XSS (browser) | xss | CWE-79 | issue | js.dom-xss | n/a | n/a | n/a | n/a |
| Raw HTML props (review) | xss | CWE-79 | hotspot | js.react-dangerous-html | n/a | n/a | n/a | csharp.razor-raw-html |
| Open redirect | redirect | CWE-601 | issue | js.open-redirect | python.open-redirect | java.open-redirect | go.open-redirect | csharp.open-redirect |
| Header injection, response splitting | header | CWE-113 | issue | n/a: Node http and Fetch Headers reject CR/LF in header names and values (TypeError ERR_INVALID_CHAR) | n/a: Django (BadHeaderError), Werkzeug/Flask (ValueError) and Starlette/Uvicorn (h11/httptools) reject CR/LF in headers | n/a: Tomcat, Jetty, Undertow and Reactor Netty sanitise or reject CR/LF in response headers by default | n/a: net/http Header.WriteSubset replaces CR/LF with spaces and drops invalid names (HTTP/2 rejects CR/LF) | n/a: Kestrel, HTTP.sys/IIS and System.Web (EnableHeaderChecking default) reject or encode CR/LF in response headers |
| XXE (parser configuration) | xxe | CWE-611, CWE-776 | issue | js.xxe | python.xxe | java.xxe | n/a: encoding/xml does not resolve external entities (confirm in the docs) | csharp.xxe |
| XXE: DTD loading or lifted parser limits (review) | xxe | CWE-611, CWE-776 | hotspot | n/a: js.xxe reports DTD-loading and entity-substitution options as an issue | python.xxe-dtd-options | n/a: java.xxe reports DTD-enabled parsers as an issue | n/a: encoding/xml has no DTD processing | n/a: csharp.xxe reports DTD-enabled parsers as an issue |
| XPath injection | xpath | CWE-643 | issue | js.xpath-injection | python.xpath-injection | java.xpath-injection; java.xpath-injection#dom4j-jdom | n/a: no XPath in the standard library | csharp.xpath-injection |
| LDAP injection | ldap | CWE-90 | issue | js.ldap-injection | python.ldap-injection | java.ldap-injection; java.ldap-injection#dn | go.ldap-injection | csharp.ldap-injection |
| Unsafe deserialization of request data | deserialization | CWE-502 | issue | js.unsafe-deserialization | python.unsafe-deserialization | java.unsafe-deserialization | n/a: encoding/gob and encoding/json build data only (confirm) | n/a: csharp.unsafe-deserialization reports the unsafe formatters on any data |
| Unsafe deserializer configuration | deserialization | CWE-502 | issue | js.unsafe-yaml-schema | python.unsafe-yaml-load | java.jackson-default-typing | n/a | csharp.unsafe-deserialization |
| Prototype pollution | prototype | CWE-1321 | issue | js.prototype-pollution | n/a | n/a | n/a | n/a |
| Regex injection (ReDoS) | regex | CWE-1333, CWE-400 | issue | js.regex-injection | python.regex-injection; python.regex-injection#regex-module; python.regex-injection#django-lookups | java.regex-injection | n/a: the regexp package (RE2) runs in linear time | csharp.regex-injection |
| Log injection | log | CWE-117 | hotspot | js.log-injection | python.log-injection | java.log-injection | go.log-injection | csharp.log-injection |
| TLS verification disabled | tls | CWE-295 | issue | js.tls-verification-disabled | python.tls-verification-disabled | java.tls-verification-disabled | go.tls-verification-disabled | csharp.tls-verification-disabled |
| Weak cipher or mode | crypto | CWE-327 | issue | js.weak-cipher | python.weak-cipher | java.weak-cipher; java.weak-cipher#bouncycastle | go.weak-cipher | csharp.weak-cipher |
| Weak hash | crypto | CWE-328 | hotspot | js.weak-hash | python.weak-hash | java.weak-hash | go.weak-hash | csharp.weak-hash |
| Insecure randomness | random | CWE-330, CWE-338 | hotspot | js.insecure-random | python.insecure-random | java.insecure-random | go.insecure-random | csharp.insecure-random |
| JWT signature not verified | jwt | CWE-347 | issue | js.jwt-unverified | python.jwt-unverified | java.jwt-unverified | go.jwt-unverified | csharp.jwt-unverified |
| Insecure cookie flags | cookie | CWE-614, CWE-1004 | hotspot | js.insecure-cookie | python.insecure-cookie | java.insecure-cookie | go.insecure-cookie; go.insecure-cookie#gorilla-sessions; go.insecure-cookie#gin-sessions | csharp.insecure-cookie |
| CORS: any origin with credentials | cors | CWE-942 | hotspot | js.cors-credentials | python.cors-credentials | java.cors-credentials | go.cors-credentials | csharp.cors-credentials |
| CSRF protection disabled | csrf | CWE-352 | hotspot | n/a | python.csrf-disabled | java.csrf-disabled | n/a | csharp.csrf-disabled |
| Debug mode on | debug | CWE-489, CWE-215 | hotspot | n/a | python.debug-enabled | n/a | n/a | csharp.debug-enabled |
| Hard-coded secrets | — | CWE-798 | — | n/a: Gitleaks covers it in Qualor | n/a: Gitleaks | n/a: Gitleaks | n/a: Gitleaks | n/a: Gitleaks |

## Frameworks in scope (design spec §7)

| lang | frameworks | where the source block lives |
|---|---|---|
| js | Node `http`, Express 4 and 5, Next.js API routes (pages router `(req, res)` and App Router route handlers), Fastify, NestJS (https://docs.nestjs.com/controllers), Koa (https://koajs.com/#context), Browser DOM (https://developer.mozilla.org/en-US/docs/Web/API/Location; for `js.dom-xss` and `js.code-injection`) | `rules/js/sql/sql-injection.yml`: Express-style handlers `(req, res, ...)`, Next.js App Router route handlers, Fastify routes, NestJS controllers, Koa handlers, and handlers that destructure the request. |
| python | Django, Flask, FastAPI | `rules/python/sql/sql-injection.yml`: `flask.request.*`, the parameters of route-decorated views (which also matches FastAPI path operations), and Django views in a module that imports Django. |
| java | Servlet (javax and jakarta), Spring MVC, Jakarta REST (JAX-RS), Spring WebFlux (https://docs.spring.io/spring-framework/reference/web/webflux.html) | `rules/java/sql/sql-injection.yml`: servlet request getters, annotated controller parameters except scalar types (`@RequestPart` included), `HttpEntity`/`RequestEntity` bodies, and Spring WebFlux `ServerHttpRequest`/`ServerWebExchange`/`ServerRequest` sources. |
| go | `net/http`, Gin, Echo, Fiber v2 and v3 (https://docs.gofiber.io/api/ctx/) (also chi and gorilla/mux route variables) | `rules/go/sql/sql-injection.yml`: request fields and methods, Gin/Echo/Fiber getters, binders (by side effect, also inside a condition) and the encoding/json propagators. The test-support skip lives in `rules/go/path/path-traversal.yml`. |
| csharp | ASP.NET Core (MVC and Web API controllers, Minimal APIs, Razor Pages) and classic ASP.NET (`System.Web`, MVC 5, Web API 2; https://learn.microsoft.com/en-us/dotnet/api/system.web.httprequest) | `rules/csharp/sql/sql-injection.yml`: controller action parameters (scalar types excluded), `[From*]` parameters, Minimal API handler parameters, Razor Pages `[BindProperty]` properties and handler parameters, ASP.NET Core and `System.Web` `Request` members. |

### Source blocks

OpenGrep has no includes, so every taint rule of a language carries its own copy of the
language's request sources.

The rules are tested and run with OpenGrep's `--taint-intrafile` (package.json `taintIntrafile`,
written into the pack's manifest), so a helper or wrapper in the same file is followed and only
other files are not. That mode models `get`-like calls as container reads: the Python shared block
therefore carries two `dict.get` propagators (key and default into the dict), identical in the 11
Python taint rules, and a rule whose sink argument comes from such a call (`Paths.get`, an HTTP
client's `get`) needs a propagator of its own.

- A new taint (request) rule starts from a verbatim copy of the `pattern-sources` (and the
  request propagators) of its language's SQL rule, then adds what the category needs. A taint rule
  with another source (zip slip: the archive entry name) does not copy the request block.
- Implementers propose source-block changes in their reports; only the controller edits this
  file. When a rule's source block gains a framework or a missed source (a maintenance row), the
  controller adds a maintenance row `<lang>.<rule>#<topic>` for every other `done` taint
  (request) rule of that language whose block does not match yet, so the copies stay the same.
- Sources are request objects of real handlers only: never "any parameter of any function".
  Path parameters, query strings, form fields, headers, cookies and JSON bodies bound through the
  framework's decoder or binder all belong in the block.
- Not in scope yet: Hapi; aiohttp, Tornado, Starlette
  without FastAPI; Quarkus-specific APIs beyond the Jakarta REST annotations, Micronaut; Beego; Blazor. Each is a framework to add.
  Razor markup: engine only (`qualor dotnet end`; compiled `.cshtml` views and pages, not Blazor's
  `MarkupString`); the OpenGrep rules do not read it.
- The shared items (sources, request propagators, shared sanitizers) must stay **byte-identical**
  in every rule that carries them. Compare them with a script after every change to the block,
  and run the per-alternative mutation sweep (rule-procedure.md step 4) on each rule. Items that
  belong to one rule only follow the shared ones (Python marks the end with the comment
  `# (End of the shared Python source block; the items below are this rule's own.)`).

What each language's block holds today (2026-10-11 run):

- **js** (11 rules: sql, nosql, command, path, ssrf, xss, open-redirect, code, template,
  prototype-pollution, regex). Express-style handlers, Next.js pages and App Router handlers,
  Fastify routes, and handlers that **destructure** the request, in the parameter list (shorthand,
  renamed, nested, typed; Fastify and Next.js forms too) or in a declaration
  (`const { query: { q } } = req`). The parameter forms are one branch whose handler and field
  tests are exclusions plus a whole-file field condition: keep it that way, a positive condition
  there costs the prefilter. Limit to copy into each new rule: a field with a default value in a
  destructured parameter (`todoruleid:`). **Awaited calls** (xss, open-redirect, regex): the value
  of an awaited method or of an awaited helper given the response object is stored data, not
  request data; when a function is passed to such a call, only the call's value is clean (an
  `exact: true` twin), so sinks written inside the callback are still checked.
- **python** (11 rules: sql, command, path, ssrf, xss, unsafe-deserialization, open-redirect,
  code, template, xpath, regex). Flask `request`, route-decorated views (FastAPI too), and Django
  views in a module that imports Django. **Slices** are sources themselves (OpenGrep carries no
  taint through a slice): of a request chain, of a variable assigned one, of a view parameter;
  a variable assigned again after the request value is not. **Middleware** (python-1): in a
  Starlette `BaseHTTPMiddleware.dispatch()` or an `@app.middleware("http")` function, the request's
  URL (not its scheme, port or `is_secure`), query and path params, headers, cookies, `json()`,
  `body()`, `form()` and `stream()`, the middleware context written as an exclusion (one
  prefilter condition); python.open-redirect takes the request's own URL there for this site's URL
  and its path and query as its own sources. **Containers** (intrafile, python-4): `dict.get`
  key and default, an item write `$D[$K] = $X`, and `pop()`/`setdefault()` key and default carry
  request data into the receiver (receiver form only: a `to:` on the call costs 2–3×).
  **Allow-lists**: a lookup in a dict
  (or list or tuple) literal of literals, with r/b/u prefixes and comments, assigned to an
  upper-case name the module never changes (the "assigned again" exclusions start at a
  `$ALLOWED = {...}` assignment), with no default or a literal default; or a ternary of
  constants. **The Django module check is `pattern-inside: import django` + `...`**, a literal that
  binds no metavariable and also matches `from django.x import y`. The old form
  (`from $DJ import $NAME` plus a regex) counted every finding once per imported name toward
  OpenGrep's 10,000-match limit per file; a large Django module went over it and reported nothing
  (python.sql-injection#django-import-match-limit). A Django import nested in `if TYPE_CHECKING:`
  or `try:` does not count.
- **java** (12 rules: sql, command, path, ssrf, xss, open-redirect, ldap, template, expression,
  unsafe-deserialization, xpath, regex). Three shared sources (servlet getters; annotated
  controller parameters except scalar types, `@RequestPart` included; `HttpEntity`/`RequestEntity`
  bodies), three propagators (`append`, an append chain, and `insert`/`replace` on a typed
  `StringBuilder`/`StringBuffer`), shared sanitizers (four number conversions, two `Map.of`
  allow-lists, `Enum.valueOf` twice, and an enum declared in the file: before or after a class, or
  nested in a class or interface and named by it from any class of the file, one-argument
  `valueOf` only). In intrafile mode a two-argument `insert` on a class without a body in the file
  (a MyBatis `SqlSession`) counts as a container write (a Known limit in all 12 rules).
  java.ssrf and java.open-redirect add the **builder fixed-origin model**: a `StringBuilder` or
  `StringBuffer` created with a fixed origin or local path, or given it by its first append, is
  clean unless edited (`setLength`, `delete`, `replace`, `insert`, `setCharAt`) or assigned again.
  `insert` and `replace` carry taint since java.sql-injection#builder-insert (2026-10-11).
- **go** (7 rules: sql, command, path, ssrf, xss, open-redirect, template). Request fields and
  methods, Gin and Echo getters, binders by side effect, encoding/json propagators, and the
  number/boolean type sanitizer, which is `exact: true` (go.sql-injection#sink-in-comparison,
  2026-10-11): only the number's or boolean's own value is clean, so a sink called inside a
  comparison, nested in a compared call or inside a callback of one is still checked, and the
  struct a bind fills inside a condition stays a source (the earlier bind-call `metavariable-regex`
  is gone). **Test support**: findings inside a function with a `*testing.T`, `B`, `F`, `M` or
  `testing.TB` parameter are skipped (ruling F6), in all 7 rules. Both items are byte-identical in
  the 7 rules. go.xss carries a verbatim copy of go.command-injection's sinks as sanitizers;
  python.xss carries one of python.command-injection's sinks (python-3): a sink change there must
  be copied in the same commit.
- **csharp** (14 request-taint carriers: `sql-injection`, `command-injection`, `path-traversal`,
  `ssrf`, `xss`, `open-redirect`, `ldap-injection`, `xpath-injection`, `regex-injection`,
  `code-injection`, `log-injection`, `nosql-injection`, `template-injection`, `unsafe-reflection`;
  `zip-slip` is archive-taint; 12 misuse/hotspot rules carry no shared source block; updated
  2026-12-13..2026-12-15; spec 2026-10-13 §5.1). **Three shared regions**, each copied byte for byte
  and each ended by its own comment: `pattern-sources` up to `# (End of the shared C# source block;
  the items below are this rule's own.)`, `pattern-propagators` up to `# (End of the shared C#
  propagators; the items below are this rule's own.)`, and `pattern-sanitizers` up to `# (End of
  the shared C# sanitizers; the items below are this rule's own.)`; a rule's own items follow each
  marker (`csharp.ssrf` adds `Request.Host` as its own source). Sources:
  (1) **controller actions, Razor Pages handlers and attribute-bound parameters** (merged into one
  shared item in 2026-12-13 to cut large-file cost): parameters of public methods of a class whose
  (first) base class's name ends in `Controller` or `ControllerBase` (generic bases too:
  `CrudController<T>`), of a class without a base list whose own name ends in `Controller`, or of a
  class marked `[ApiController]`/`[Controller]` (`[NonController]` excepted; a `*Controller` class
  with another base is not one), excluding `[FromServices]`/`[FromKeyedServices]` parameters and
  `[NonAction]`/`[ChildActionOnly]` methods; Razor Pages `On<Verb>...` handlers of `*PageModel`
  (`FromServices` excepted); and attribute-bound parameters (`[FromQuery]`, `[FromRoute]`,
  `[FromForm]`, `[FromHeader]`, `[FromBody]`, `[FromUri]`, `[AsParameters]`, also qualified or with
  `Attribute`) of any method or lambda; (2) **`[BindProperty]` properties** (with or without
  arguments or an initializer) in any class, and every public property of a `[BindProperties]`
  class, used as `P` or `this.P`; (3) **Minimal API handlers** given to
  `MapGet/Post/Put/Delete/Patch/Methods`: a lambda with an expression or a block body (`async` is
  transparent), or a method group that is a local function of the top-level program mapped before
  it, a method of the class whose extension method (`MapXxx(this IEndpointRouteBuilder b)`) maps it,
  or a static method of another class in the same file (`csharp.sql-injection#method-group-other-class`);
  only the types `string`, `string?`, `string[]`, `StringValues`, `IFormFile`, `IFormFileCollection`,
  `IFormCollection`, `Stream`, `PipeReader` count (a DTO bound implicitly from the body cannot be
  told from a DI service: Known limit); (4) **the request**: `Request.X`, `ctx.Request.X`,
  null-conditional `HttpContext?.Request.X` / `Request?.X` (`csharp.sql-injection#null-conditional-request`),
  `(HttpRequest r).X`, and `r.X` after `var r = ctx.Request;` or `var r = Request;`, plus Classic
  ASP.NET (`System.Web`) equivalents, for X in `Query`, `Form`, `Headers`, `Cookies`, `RouteValues`,
  `Path`, `PathBase`, `QueryString`, `Body`, `BodyReader`, `ReadFormAsync`, `ReadFromJsonAsync(<T>)`.
  **Scalar types** (not sources in (1)–(2)): `byte`, `sbyte`, `short`, `ushort`, `int`, `uint`,
  `long`, `ulong`, `decimal`, `double`, `float`, `bool`, `char`, `Guid`, `DateTime`,
  `DateTimeOffset`, `DateOnly`, `TimeOnly`, `TimeSpan`, `Version` / `System.Version`
  (`csharp.sql-injection#version-scalar`) and the `System.Int32`-style names, nullable, as arrays,
  and as `List`/`IList`/`IEnumerable`/`ICollection`/`IReadOnlyList`/`IReadOnlyCollection`/`HashSet`/`ISet`
  of them; also `CancellationToken` and interfaces (DI services), except the `IForm*` types and
  the collection interfaces; and in (1) an enum declared earlier in the file. **Propagators**:
  `StringBuilder` `Append` (also later in an `Append` chain), `AppendLine`, `AppendFormat`, and the
  out value of `TryGetValue` on a request collection. **Sanitizers**: `int`/`long`/`Guid`/`DateTime`/`Version.Parse`,
  `Convert.ToInt32/64`, `Enum.Parse<T>`/`Enum.Parse`, and **allow-lists**: a `static readonly`
  `Dictionary`, `HashSet`, list or array of regular or verbatim (`@"..."`) string/number literals
  (`csharp.sql-injection#verbatim-allow-list`), or a top-level local `HashSet` of literals in a
  Minimal API `Program.cs` (`csharp.sql-injection#local-hashset-allow-list`), that no code mutates
  (`Add`, `TryAdd`, `AddRange`, `Insert`, `InsertRange`, `UnionWith`, `SymmetricExceptWith`,
  indexer write or reassignment); clean are its indexer lookups, `GetValueOrDefault(k, <literal>)`,
  `T.Contains(x) ? x : <literal>` (`ContainsKey` too), and `x` after `if (!T.Contains(x))` whose
  body always leaves the method (`return`/`throw` after at most two top-level statements).
  **OpenGrep facts** (2026-10-13..2026-12-15): a method-name metavariable binds generic arguments
  too (`Query<User>`), so name regexes end in `(<.*>)?`; `[$A(...)]` matches an attribute with or
  without arguments; `=> $BODY` matches expression bodies only and `=> { ... }` block bodies;
  `class $C { ... }` also matches a class with a base list; **no taint leaves an expression-bodied
  method (`=> expr`) or any property getter**, while block-bodied methods work; a throw expression
  outside a ternary arm (`?? throw`, `?.X ?? throw`, switch-expression `_ => throw`) stops all
  later taint on the same path in OpenGrep 1.30 (`csharp.sql-injection#null-coalescing-throw`,
  recorded as `todoruleid:` across all 14 carriers); `mode: taint` skips C# class/property
  declaration attributes (`[JsonProperty(...)]`), so `csharp.unsafe-deserialization` stays
  `mode: search` with an HTTP-request-scoped search check for `XmlSerializer`/`DataContractSerializer`
  `GetType`. **Prefilter**: the source block gives no words, so a C# taint rule's prefilter is its
  sinks' alone and every sink item needs a word. **Limits to copy into each new rule as todo
  lines**: a Minimal API DTO bound from the body without `[FromBody]`, a `*Controller` class whose
  base class is named otherwise, a helper written as an expression-bodied method, a property getter
  that reads the request, a value assigned again after an allow-list guard, a `?? throw` expression
  before the sink (`todoruleid:`); an enum declared after its use, an equality guard, a static
  `Enumerable.Contains` check (`todook:`); and as comments without lines: other files (intrafile),
  `$$"""` raw strings, body-less types (`class X : Y;`) and some multi-line collection expressions.
- **csharp, the Roslyn engine** (`engine/dotnet`, models in `models/csharp`, spec 2026-10-13 of
  the engine plan): under `qualor dotnet end` the engine runs all 27 C# security rules in OpenGrep's
  place on the projects the build compiled (the OpenGrep rules stay for other C# files and as the
  fallback). It follows request data across methods, files and projects, through properties,
  expression-bodied members, local-variable lambdas (`csharp.sql-injection#lambda-in-local`), and
  DI-registered services, and into compiled Razor views and pages (`.cshtml`), with request-scoped
  heap data and high or medium confidence. Updated in 2026-12-13..2026-12-15: path-segment guards
  reject `.`/`..` on directory sinks and require Windows volume checks (`:` or `IsPathRooted`),
  containment checks refuse unguarded `OrdinalIgnoreCase` on case-sensitive filesystems and accept
  `is false` / `||` guards, `Uri` membership guards clean only compared components, XSS models
  track residual encodings (`html`, `url`, `js` including `JavaScriptEncoder`) undone by decoders,
  and `LocalConstantsBefore`/`PropertyConstantsBefore` narrow conditional sink constants soundly
  across closures, `try`/`catch`/`finally`, `switch` sections, headers and `goto`. Its models mirror
  each rule's sources, sinks and sanitizers, and every difference is commented in the model file
  (`models/README.md`); a change to a C# rule's sources, sinks, sanitizers or fixture lines goes
  into the model and `engine/dotnet/expectations.yml` in the same commit, checked by
  `npm run test:engine` (not part of `npm test`).

### Test code

Misuse and hotspot rules skip test code at rule level with `paths: exclude` (rulings F10 and J3):
a test that turns TLS verification off or uses a weak cipher on purpose is not a finding. Taint
rules do not: request data in a test is still a flow (Go skips test-support functions instead,
see above). The globs in use, the same in every rule of a language:

- **go:** `*_test.go`.
- **python:** `test_*.py`, `*_test.py`, `conftest.py`, `tests.py`, `tests/`, `test/`.
- **js:** `*.test.*`, `*.spec.*`, `*-test.*`, `*_test.*`, `__tests__/`, `test/`, `tests/`.
- **java:** `src/test/`, `src/testFixtures/`, `src/integrationTest/`, `src/intTest/` (Maven and
  Gradle layouts), `*Test.java`, `*Tests.java`, `*TestCase.java`, `*IT.java`, `*ITCase.java`
  (Surefire and Failsafe defaults). Their `Test*.java` and `IT*.java` defaults are left out: they
  also hit production names (`TestimonialService`, `ITunesClient`).
- **csharp:** `test/`, `tests/`, `Test/`, `Tests/`, `UnitTests/`, `unitTests/`, `unittests/`,
  `IntegrationTests/`, `integrationTests/`, `integrationtests/`, `*.Tests/`, `*.tests/`,
  `*.UnitTests/`, `*.IntegrationTests/`, `*.Test/`, `*.Specs/`, `*Tests.cs`, `*Test.cs` (18 globs,
  synced across all 13 C# misuse/hotspot rules and Roslyn models; `TestCode.cs` matches directory
  globs case-insensitively while keeping `*Tests.cs`/`*Test.cs` case-sensitive).

A new misuse or hotspot rule copies its language's list; the page says that test code is skipped.
Rules that skip it today: the five TLS rules, csharp.xxe, csharp.unsafe-deserialization, java.weak-cipher, go.weak-cipher, go.weak-hash,
go.insecure-cookie, js.insecure-cookie, python.xxe-dtd-options and python.tar-extraction. Not
yet: java.xxe, python.xxe and js.react-dangerous-html (decide when the
rule is next changed).

## Growing the map

- **A framework.** Only with the maintainer's word (it widens what Qualor claims to cover): propose
  it in the run report with its docs. Once agreed: add it to "Frameworks in scope" with the URL of
  its request API docs, add a `REFERENCE.md` project that uses it, and add a maintenance row
  `<lang>.<rule>#<framework>` for each `done` taint rule of the language.
- **A category.** Add a matrix row with its `dir`, CWE, kind and one cell per language
  (`candidate: <id> — <API lead>`, or `n/a` with the reason) after the doc gate. One kind per row:
  a category with an issue form and a hotspot form gets two rows. A category outside the CWE Top
  25 and the OWASP Top 10 needs the maintainer's word.
- Commit map changes with the backlog rows they produce.
- **Tooling** is not a map or backlog item (`BACKLOG.md` ids are rule ids). Open follow-ups from
  the 2026-10-06 run, for a setup change (the prefilter check is `npm run test:prefilter` since
  2026-10-07): a per-alternative mutation sweep in tools/ (remove one pattern item or
  alternative at a time, the rule's test must fail; implementers wrote it three times in
  `.tmp/`); `--timeout 0` in `npm run probe` and `npm run measure` (OpenGrep's 5 s default times
  out on a loaded host and drops findings); generators for the shared source blocks of JS, Java
  and Python, as tools/xxe-exclusions.mjs does for java.xxe, so the copies stay byte-identical.
  Added by the 2026-10-11 run: a check that go.xss's and python.xss's copied command sinks equal
  their command-injection rules' sinks; `.mjs` and `.cjs` in the js test-file extensions of
  tools/rules.mjs (check and the pages' Tests links skip them today); a generated 400–800-view
  Python module and a large minified JS file in `npm run measure`; the sweep with conjunct
  removal (written again in `.tmp/sweep.mjs` by go-1, java-1, java-2 and python-1).
- **Tooling from the 2026-11-29 quality run** (open; the batch that found each in brackets):
  - ast-grep 0.51.3 pitfalls to add to `quality-procedure.md`:
    - Metavariables are not shared into `stopBy`. To stop at the same call on the same receiver,
      use `not: follows` of a call that itself follows the first one (go-1).
    - In an `any`, a failing metavariable `constraints` after an alternative matched drops the node
      instead of trying the next alternative; a failing `matches`, `has` or `inside` falls through.
      Keep type checks in `has: { field: type, regex }` utils (csharp-18; java-1 met it counting
      arguments).
    - `constraints` cannot name a metavariable that occurs only inside `has` or `any` (csharp-11). A
      metavariable bound inside `has` does not reach later sibling rules: bind it by `pattern`
      (python-2).
    - A plain `nthChild: n` counts comments between siblings. Count arguments with
      `nthChild: { position: n, ofRule: { kind: argument } }` (csharp-16); csharp.invalid-format-string
      and python.count-instead-of-in-or-any still use the plain form (maintenance rows).
    - `if ($C) $A else $A` does not parse ("multiple AST nodes"), and `$C ? $A : $A` needs YAML
      quoting: use two sibling `has` on the branch fields that share `$A` (csharp-10).
    - `has: { field: X }` checks only the first node of a repeated field (a for loop's several
      updates); `kind: ';'` is refused, use `regex: '^;$'`; `follows` takes no `field` (java-15).
    - Go: a `{}` body in a for_statement pattern matches only an empty body, write `{ $$$B }`; in an
      assignment `$S` binds an expression_list, so `kind: int_literal` on it never matches (go-5).
    - C#: a rule that enters on an identifier needs a cheap structural `inside` first, or it costs
      about 7 ms per 1 000 lines on a large file (csharp-7).
    - A deep `has` or `inside` search with a rule-valued `stopBy` overflows ast-grep's stack on a very
      long `+` chain and aborts every rule of the scan: start at the leaf and walk up, or read a
      bounded number of levels (js-1, js-8, js-10).
    - A string literal's content can bind a metavariable and be compared with a name (csharp-18,
      "Expressibility marks" above).
  - `tools/docs.mjs`: `microsoft.extensions.logging` is missing from the framework-name table, so
    the csharp.logging-interpolated-template page shows it as code (csharp-19).
  - `tools/test-quality.mjs`: a test file with invalid YAML or a garbled `invalid:` key drops its
    rule from the count and still prints ok (csharp-10, java-7). Check that every rule has a loaded
    test.
  - Generators: csharp.logging-placeholder-count (20 branches) and python.useless-super-delegation
    (44 patterns) were generated by scripts that stayed in the batches' git-ignored `.tmp/`. A
    generator in tools/ for argument-count and arity rules, as for java.xxe, or hand edits.
  - `tools/scanner.mjs` (lines 13 and 105) calls Qualor's default test list "narrower" than the
    rules' test globs: reword it as "Code-quality rules", "Scope" below does.
  - JS/TS: a second, typescript-grammar copy of each js rule under the same key would lift the
    angle-bracket assertion limit ("Code-quality rules" below); a CLI and release-tool change.

## Kind and severity (ruling M1 of 6A)

Taint data flow and definite misuse are `issue` (they count in the quality gate); "review this
usage", where context decides, is `hotspot` (never counted).

| shape | kind | metadata severity | OpenGrep `severity` |
|---|---|---|---|
| Request data into code, commands, SQL, NoSQL, templates, expressions, deserialisation, files, URLs fetched by the server, HTML output, XML parsers, LDAP and XPath queries | issue | high | ERROR |
| Request data into redirects, headers, regular expressions | issue | medium | WARNING |
| Definite misuse: TLS verification off, broken ciphers or modes, XXE-enabled parser configuration | issue | high (TLS, XXE) or medium (ciphers) | ERROR or WARNING |
| Hotspots: weak hashes, cookie flags, CORS, randomness, debug mode, unfiltered archive extraction, raw-HTML React props | hotspot | medium or low | WARNING or INFO |

- "TLS verification off" includes a host-name check turned off (CWE-297 in substance; ruling P1):
  an issue in the language's TLS rule, CWE-295 as its row, not a rule of its own.
- `blocker` is not used for single rules. `info` only for rules that inform, not warn.
- `confidence: high` when sources are request objects of real handlers and sinks are typed or
  bound in the same function; `medium` when a sink is matched by method name only; a rule that
  would need `low` is not shipped: narrow it or block the row.
- `owasp`: the current Top 10 category and the 2021 one, as in the SQL rules (`['A05:2025',
  'A03:2021']`). Take both from the owasp.org category pages ("List of Mapped CWEs"); a CWE mapped
  in neither gets `owasp: []`.

## Allowed sources (clean room)

The binding text is `CLEAN-ROOM.md`. In short:

- **Allowed:** CWE (cwe.mitre.org); OWASP Top 10, Cheat Sheet Series, ASVS; the official
  documentation of the languages, frameworks, drivers and libraries (their own sites, API
  references, pkg.go.dev, javadocs, docs.python.org, nodejs.org, developer.mozilla.org); our own
  fixtures.
- **Never open:** semgrep-rules, opengrep-rules, the semgrep.dev registry, CodeQL queries,
  SonarSource rule descriptions, any other vendor's or project's rule set, blog posts that
  reproduce rules.
- Backlog and map entries of security rules name categories, CWEs and official doc pages only,
  never another vendor's rule id or text (quality rows follow "Code-quality rules" below).

## Code-quality rules

Quality rules (`quality/<lang>/<category>/<name>.yml`, ast-grep, tests in `<name>.test.yml` next to
the rule) queue in the `## Quality rules` table of `BACKLOG.md`. Their procedure is
`.claude/skills/write-rules/quality-procedure.md`, their acceptance is REFERENCE.md "Code-quality
rules", their sources are CLEAN-ROOM.md "Quality rules".

JS/TS (2026-11-29): one `language: tsx` rule per defect in `quality/js/`, run on every JavaScript and
TypeScript file, since ast-grep refuses an id twice and tsx parses JS, JSX and TS. The cost: inside a
`.ts` generic arrow `<T>(…) =>`, or from an angle-bracket assertion `<T>value` to the end of its block, a rule may miss a match.

### Targets

| language | rules | release |
|---|---|---|
| C# | 60–70 | 0.18 |
| Java | 50–60 | 0.18 |
| Python | 20–30 | 0.18 |
| JS/TS | 20–30 | 0.18 |
| Go | 15–20 | 0.18 |

A target, not a quota. Every language ships in 0.18, in one release (D8).

### Scope

- Syntax only: no types, no flow across functions.
- Priority: bugs (reliability) before smells; findings no editor engine gives before those it
  does; precise before broad.
- What the editor gives already: C# nothing while typing; Java PMD on save; Python Ruff; JS/TS
  sonarjs; Go staticcheck and go vet on save. Overlaps with engines the scanner runs are noted in
  the row (the qualor-cc equivalence pair is the batch plan's).
- Test code is not a target: Qualor scans main files, and the probe leaves out what a default Qualor
  scan calls test code: `TEST_GLOBS` (`tools/scanner.mjs`), a copy of Qualor's default `tests.include`,
  one list for every language; on qualor-cc, qualor-cc's own `tests.include`. That list differs from
  "Test code" above (the security rules' `paths: exclude`). It is mostly narrower: Python `tests/`
  (but `test_*.py`) and `tests.py`, C# `test/`, `tests/` and `*Tests.cs`, Java `*Test.java` outside
  `src/test/` are main code here. Since it applies to every language, it is wider in a few corners:
  `src/androidTest/`, `src/*Test/`, any directory ending in `Tests` (`ApiTests/`), `__tests__/`. A
  rule has no `files` or `ignores`.
- Candidate gate: the language's docs (or an allowed project's rule docs, CLEAN-ROOM.md "Quality
  rules") describe the defect and its correct form. A row about one library (Django, pytz, React) may rest on
  that library's own documentation instead; its rule names the library in `frameworks`.
- Python rows add what Ruff has no rule for: a Ruff rule that flags the same call for another
  reason does not count, and is named under `Overlap:`.

### Categories

The `category` of a quality row is its directory, `quality/<lang>/<category>/`. A row takes one of
these; a new category is added here first.

| category | holds |
|---|---|
| `conditions` | comparisons, boolean logic, branches, loop headers, null checks |
| `exceptions` | throwing, catching, finally blocks, exception types |
| `concurrency` | async and await, tasks, threads, locks, thread-local state |
| `collections` | collections, LINQ and streams, iteration |
| `strings` | strings, format strings, regular expressions, culture and charsets |
| `numbers` | arithmetic, floating point, shifts, numeric literals, random numbers |
| `dates` | date and time APIs and patterns |
| `contracts` | what overrides of Object members, Dispose, finalizers, compareTo, clone and serialization must do |
| `members` | how members call each other: recursion, constructors, initialization order |
| `dead-code` | code without effect: ignored results, self-assignment, empty blocks, calls dropped from Release builds |
| `design` | type and API design: visible fields, static state, constructors, null collections, Optional fields and parameters |
| `naming` | naming conventions |
| `simplification` | code with a shorter equivalent |
| `resources` | disposal, connection reuse, stack allocation, the garbage collector |
| `logging` | logger calls |
| `api-misuse` | standard-library calls that do not do what they read as |

### Candidate rows

- The C# and Java rows (2026-11-27) are ordered per language: C# reliability, then C# maintainability;
  Java reliability without a PMD quickstart rule, then with one, then maintainability in the same two
  steps. Within a block: certain failures, then wrong results, then risky shapes; precise before broad.
- `source` may name a project of another language (PMD, Error Prone or ESLint in a C# row) when the
  defect is the same; the notes then also give the language's own docs.
- Overlap in the notes always starts with `Overlap:` (C# and Java rows alike) and names the engines
  the scanner runs; an overlap that names no engine, or "none known", means no overlap is known:

  | engine | how a note names it |
  |---|---|
  | Roslynator (C#) | rule id; "equivalence pair" |
  | .NET SDK analyzers (C#, `AnalysisMode=All` in qualor/scanner-dotnet) | CA id; "to confirm" (the topic matches the rule's page on learn.microsoft.com; the pair is not decided) |
  | PMD (Java) | "PMD quickstart" for a rule of the quickstart set, which the scanner runs; "PMD rule not run (not in quickstart)" otherwise |
  | SonarAnalyzer.CSharp | topic only: "Sonar likely" (a common topic, unchecked; its rules are never opened) |
  | SpotBugs (Java) | topic only: "SpotBugs likely (topic only, to confirm)" (LGPL, never opened) |

  Pairs with Sonar and SpotBugs come from running the scanner on the reference projects.
- `(all)` in the notes: the sub-rules share a metavariable. ast-grep 0.51.3 bound it when the
  sub-rules were listed under `all`, not as sibling keys (checked 2026-11-27).
- Expressibility marks in the notes:

  | mark | meaning |
  |---|---|
  | not syntax-only | needs a text comparison across nodes: drop or defer. First check whether a literal's content can bind a metavariable that is compared with a name (`new $_("$N"$$$)`, as in csharp.argument-literal-name, 2026-11-29) |
  | partly expressible | a fixed list of shapes, or one branch per argument count up to a limit |
  | precision-bound | matched by method names, receiver types unknown: the probe decides |
  | first-probe checkpoint | relies on a name shared between a declaration and its use under `all`: check it first |

### Severity and metadata

| shape | metadata `severity` | ast-grep `severity` |
|---|---|---|
| certain crash or data loss | `high` | `error` |
| reliability defect | `medium` | `warning` |
| maintainability | `low` | `info` |
| maintainability, informational | `info` | `hint` |

- `kind` is always `issue`.
- `frameworks: [stdlib]` for rules about the language and its standard library.
- `cwe` only when one CWE names exactly the defect.
- `quality` is `reliability` or `maintainability`.

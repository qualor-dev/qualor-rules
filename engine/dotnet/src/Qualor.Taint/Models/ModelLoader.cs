using System.Globalization;
using System.Text.RegularExpressions;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace Qualor.Taint;

/// Reads models/csharp (format v1, models/README.md): sources.yml and propagators.yml (shared) and one
/// `<name>.yml` per rule `csharp.<name>`. Strict: an unknown or missing key, a wrong value or a malformed member name
/// throws ModelException with the file and the line of the offending node. The YAML representation model (not a
/// deserializer into classes) is used so that every error, the semantic ones too, carries its line.
public static class ModelLoader
{
    public const string SourcesFile = "sources.yml";
    public const string PropagatorsFile = "propagators.yml";
    public const string RulePrefix = "csharp.";

    /// The values of propagators.yml's `unmodelled-external`.
    public static readonly IReadOnlyList<string> UnmodelledPolicies = new[] { "string-or-collection-return", "none" };

    /// Loads the models of `modelsDir` (the directory holding sources.yml, i.e. models/csharp).
    public static ModelSet Load(string modelsDir)
    {
        var sourcesFile = Path.Combine(modelsDir, SourcesFile);
        var sources = ReadSources(Doc.Open(sourcesFile));
        var propagatorsFile = Path.Combine(modelsDir, PropagatorsFile);
        var propagatorsDoc = Doc.Open(propagatorsFile);
        var (propagators, unmodelled, knownTexts, onlyForNodes) = ReadPropagators(propagatorsDoc);

        string[] files;
        try
        {
            files = Directory.GetFiles(modelsDir);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            throw new ModelException(modelsDir, 1, "cannot list the models: " + e.Message, e);
        }
        Array.Sort(files, StringComparer.Ordinal);
        var rules = new List<RuleModel>();
        foreach (var file in files)
        {
            var name = Path.GetFileName(file);
            if (name is SourcesFile or PropagatorsFile) continue;
            if (name.EndsWith(".yaml", StringComparison.OrdinalIgnoreCase)) throw new ModelException(file, 1, "a model file ends in .yml");
            if (!name.EndsWith(".yml", StringComparison.Ordinal)) continue;
            rules.Add(ReadRule(Doc.Open(file), RulePrefix + name[..^4]));
        }
        // `only-for:` names rules of these models (a misspelt id would clean the propagator's result for every rule).
        var ruleIds = rules.Select(r => r.RuleId).ToHashSet(StringComparer.Ordinal);
        foreach (var (node, id) in onlyForNodes)
            if (!ruleIds.Contains(id)) throw propagatorsDoc.Error(node, $"only-for: {id} is no rule of these models");
        return new ModelSet(sources, propagators, unmodelled, rules) { KnownTexts = knownTexts };
    }

    private static SourceModel ReadSources(Doc doc)
    {
        var top = doc.Fields(doc.Root, "controllers", "razor-pages", "bound-properties", "minimal-api", "binding-attributes",
            "not-source-attributes", "parameter-types", "members", "validation");

        var c = doc.Fields(top.Required("controllers"), "bases", "base-name-suffixes", "name-suffixes", "class-attributes",
            "not-class-attributes", "not-method-attributes", "public-methods-only");
        var controllers = new ControllerSources(doc.Types(c.Required("bases")), doc.Names(c.Required("base-name-suffixes")),
            doc.Names(c.Required("name-suffixes")), doc.Types(c.Required("class-attributes")), doc.Types(c.Required("not-class-attributes")),
            doc.Types(c.Required("not-method-attributes")), doc.Bool(c.Required("public-methods-only")));

        var r = doc.Fields(top.Required("razor-pages"), "bases", "handler-prefixes", "public-methods-only");
        var razor = new RazorPageSources(doc.Types(r.Required("bases")), doc.Names(r.Required("handler-prefixes")), doc.Bool(r.Required("public-methods-only")));

        var b = doc.Fields(top.Required("bound-properties"), "property-attributes", "class-attributes");
        var bound = new BoundPropertySources(doc.Types(b.Required("property-attributes")), doc.Types(b.Required("class-attributes")));

        var m = doc.Fields(top.Required("minimal-api"), "map-methods", "source-types", "body");
        var mapMethods = doc.Sequence(m.Required("map-methods")).Select(n => doc.Pattern(n, MemberKind.Method)).ToList();
        if (mapMethods.Any(p => p.Kind != MemberKind.Method)) throw doc.Error(m.Required("map-methods"), "map-methods are methods");
        var minimal = new MinimalApiSources(mapMethods, doc.Types(m.Required("source-types"), arrays: true))
        {
            Body = m.Optional("body") is { } bodyNode ? ReadBody(doc, bodyNode, mapMethods) : null,
        };

        var t = doc.Fields(top.Required("parameter-types"), "scalars", "scalar-collections", "not-scalar-elements", "enums-are-scalar",
            "not-source-types", "interfaces-are-services", "source-interfaces");
        var types = new ParameterTypes(doc.Types(t.Required("scalars")), doc.Types(t.Required("scalar-collections")),
            doc.Types(t.Required("not-scalar-elements")), doc.Bool(t.Required("enums-are-scalar")), doc.Types(t.Required("not-source-types")),
            doc.Bool(t.Required("interfaces-are-services")), doc.Types(t.Required("source-interfaces")));

        var members = doc.Sequence(top.Required("members")).Select(n => doc.Member(n, new[] { "method", "property-get" }).Pattern).ToList();

        return new SourceModel(controllers, razor, bound, minimal, doc.Types(top.Required("binding-attributes")),
            doc.Types(top.Required("not-source-attributes")), types, members)
        {
            Validation = top.Optional("validation") is { } vn ? ReadValidation(doc, vn) : null,
        };
    }

    /// sources.yml (4) `body:` (Task 34): its map methods and verbs method name map methods of (4).
    private static MinimalApiBody ReadBody(Doc doc, YamlNode node, IReadOnlyList<MemberPattern> mapMethods)
    {
        var b = doc.Fields(node, "map-methods", "verbs-method", "no-body-verbs", "verb-fields", "special-types", "registrars",
            "registration-types", "service-bases", "library-body-types");
        var known = mapMethods.Select(p => p.MemberName).ToHashSet(StringComparer.Ordinal);
        var bodyMethods = doc.Names(b.Required("map-methods"));
        var verbsMethod = doc.Name(b.Required("verbs-method"));
        foreach (var name in bodyMethods.Append(verbsMethod))
            if (!known.Contains(name)) throw doc.Error(node, $"{name}: no map method of minimal-api map-methods");
        return new MinimalApiBody(bodyMethods, verbsMethod, doc.Names(b.Required("no-body-verbs")), doc.Type(b.Required("verb-fields")),
            doc.Types(b.Required("special-types")), doc.Types(b.Required("registrars")), doc.Types(b.Required("registration-types")),
            doc.Types(b.Required("service-bases")), doc.Types(b.Required("library-body-types")));
    }

    /// sources.yml (7) `validation:` (Task 31).
    private static ValidationSources ReadValidation(Doc doc, YamlNode node)
    {
        var v = doc.Fields(node, "model-state", "is-valid", "try-validate", "keeps-validity", "model-state-holders", "api-controller-attributes", "suppress-option",
            "response-factory", "options-type", "not-validated-attributes", "range", "regular-expression", "enum-data-type");
        var modelState = doc.Sequence(v.Required("model-state")).Select(n => doc.Pattern(n, MemberKind.PropertyGet)).ToList();
        var tryValidate = doc.Sequence(v.Required("try-validate")).Select(n => doc.Pattern(n, MemberKind.Method)).ToList();
        foreach (var p in modelState.Concat(tryValidate))
            if (p.Prefix) throw doc.Error(node, $"{p}: validation names whole members, no prefix");
        var isValidNode = v.Required("is-valid");
        var isValid = doc.Pattern(isValidNode, MemberKind.PropertyGet);
        if (isValid.Prefix) throw doc.Error(isValidNode, $"{isValid}: is-valid names a whole property");
        return new ValidationSources(modelState, isValid, tryValidate, doc.Types(v.Required("api-controller-attributes")),
            doc.Name(v.Required("suppress-option")), doc.Name(v.Required("response-factory")), doc.Name(v.Required("options-type")),
            doc.Names(v.Required("keeps-validity")), doc.Types(v.Required("model-state-holders")), doc.Types(v.Required("not-validated-attributes")), doc.Type(v.Required("range")),
            doc.Type(v.Required("regular-expression")), doc.Type(v.Required("enum-data-type")));
    }

    /// A rule's `validation:` (Task 31): `metacharacters:`, one .NET regular expression character class (`[...]`).
    private static Regex ReadMetacharacters(Doc doc, YamlNode node)
    {
        var f = doc.Fields(node, "metacharacters");
        var classNode = f.Required("metacharacters");
        var text = doc.String(classNode);
        if (!text.StartsWith('[') || !text.EndsWith(']')) throw doc.Error(classNode, "metacharacters is one character class, [...]");
        doc.Regex(classNode);
        // One class: the whole text matches a single character (a `]` inside would end it early: `[a]b]`).
        var regex = new Regex("^(?:" + text + ")$", RegexOptions.CultureInvariant);
        var single = false;
        for (var c = 0; c <= char.MaxValue && !single; c++) single = regex.IsMatch(((char)c).ToString());
        if (!single) throw doc.Error(classNode, "metacharacters is one character class, [...]");
        return regex;
    }

    private static (IReadOnlyList<PropagatorModel>, string, IReadOnlyDictionary<string, string>, List<(YamlNode Node, string Id)>) ReadPropagators(Doc doc)
    {
        var top = doc.Fields(doc.Root, "propagators", "unmodelled-external", "known-text");
        var list = new List<PropagatorModel>();
        var onlyForNodes = new List<(YamlNode Node, string Id)>();
        foreach (var node in doc.Sequence(top.Required("propagators")))
        {
            var (pattern, f) = doc.Member(node, new[] { "method", "property-get", "property-set" }, "from", "to", "key", "only-for", "param-types",
                "drop-key-only", "entry");
            if (pattern.Kind == MemberKind.PropertySet)
            {
                // A property set (ruling R-E40): the assigned value is written into the receiver; nothing else to say.
                foreach (var key in new[] { "from", "to", "key", "only-for", "param-types", "drop-key-only", "entry" })
                    if (f.Optional(key) is { } extra) throw doc.Error(extra, $"{key} does not belong to a property-set propagator (the value reaches the receiver)");
                list.Add(new PropagatorModel(pattern, new[] { "args" }, new[] { "this" }));
                continue;
            }
            var from = f.Optional("from") is { } fromNode
                ? doc.Positions(fromNode, "from", "this", "args")
                : pattern.Kind switch { MemberKind.Constructor => new[] { "args" }, MemberKind.PropertyGet => new[] { "this" }, _ => new[] { "this", "args" } };
            var to = f.Optional("to") is { } toNode ? doc.Positions(toNode, "to", "return", "this", "out") : new[] { "return" };
            IReadOnlyList<int> keys = Array.Empty<int>();
            if (f.Optional("key") is { } keyNode)
            {
                var ordinals = doc.Sequence(keyNode).Select(n => doc.Ordinal(n, "key")).ToList();
                if (ordinals.Count == 0 || ordinals.Distinct().Count() != ordinals.Count) throw doc.Error(keyNode, "key must be distinct parameter ordinals, at least one");
                if (from.Contains("args")) throw doc.Error(keyNode, "key needs from without args (args would pass the key whatever the value's type)");
                var overlap = ordinals.FirstOrDefault(o => from.Contains(o.ToString(CultureInfo.InvariantCulture)), -1);
                if (overlap >= 0) throw doc.Error(keyNode, $"key: {overlap} is also in from");
                keys = ordinals;
            }
            IReadOnlyList<string> onlyFor = Array.Empty<string>();
            if (f.Optional("only-for") is { } onlyNode)
            {
                var ids = doc.Sequence(onlyNode).Select(n => (Node: n, Id: doc.String(n))).ToList();
                if (ids.Count == 0) throw doc.Error(onlyNode, "only-for must name at least one rule");
                foreach (var (n, id) in ids)
                    if (!id.StartsWith(RulePrefix, StringComparison.Ordinal)) throw doc.Error(n, $"only-for: {id} is no rule id (csharp.<name>)");
                onlyFor = ids.Select(x => x.Id).ToList();
                onlyForNodes.AddRange(ids);
            }
            IReadOnlyList<string> paramTypes = Array.Empty<string>();
            if (f.Optional("param-types") is { } ptNode)
            {
                if (pattern.Kind == MemberKind.PropertyGet || f.Optional("from") is null || from.Any(x => x is "this" or "args"))
                    throw doc.Error(ptNode, "param-types needs a method propagator whose from names parameter ordinals only");
                paramTypes = doc.Types(ptNode, arrays: true);
                if (paramTypes.Count == 0) throw doc.Error(ptNode, "param-types must not be empty");
            }
            var dropKeyOnly = f.Optional("drop-key-only") is { } dropNode && doc.Bool(dropNode);
            var entry = f.Optional("entry") is { } entryNode && doc.Bool(entryNode);
            if (entry && pattern.Kind != MemberKind.Method) throw doc.Error(node, "entry belongs to a method propagator");
            list.Add(new PropagatorModel(pattern, from, to) { Keys = keys, OnlyFor = onlyFor, ParamTypes = paramTypes, DropKeyOnly = dropKeyOnly, Entry = entry });
        }
        var policyNode = top.Required("unmodelled-external");
        var policy = doc.String(policyNode);
        if (!UnmodelledPolicies.Contains(policy)) throw doc.Error(policyNode, $"unmodelled-external must be one of {string.Join(", ", UnmodelledPolicies)}");
        var texts = new Dictionary<string, string>(StringComparer.Ordinal);
        if (top.Optional("known-text") is { } kn)
        {
            foreach (var item in doc.Sequence(kn))
            {
                var k = doc.Fields(item, "member", "text");
                var memberNode = k.Required("member");
                var member = ValuePattern(doc, memberNode);
                var textNode = k.Required("text");
                if (textNode is not YamlScalarNode { Value: { } text }) throw doc.Error(textNode, "text is a string");
                if (!texts.TryAdd(member.ToString(), text)) throw doc.Error(memberNode, $"{member}: duplicate known-text");
            }
        }
        return (list, policy, texts, onlyForNodes);
    }

    private static RuleModel ReadRule(Doc doc, string expectedId)
    {
        var top = doc.Fields(doc.Root, "rule", "kind", "own-sources-only", "test-code", "sources", "sinks", "sanitizers", "decoders", "guards", "misuse", "validation");
        var idNode = top.Required("rule");
        var id = doc.String(idNode);
        if (id != expectedId) throw doc.Error(idNode, $"rule must be {expectedId} (the file's name)");
        var kindNode = top.Required("kind");
        var kind = doc.String(kindNode) switch
        {
            "taint" => RuleKind.Taint,
            "misuse" => RuleKind.Misuse,
            _ => throw doc.Error(kindNode, "kind must be taint or misuse"),
        };

        var ownSourcesOnly = false;
        if (top.Optional("own-sources-only") is { } osoNode)
        {
            if (kind != RuleKind.Taint) throw doc.Error(osoNode, "own-sources-only belongs to a taint rule");
            ownSourcesOnly = doc.Bool(osoNode);
        }

        IReadOnlyList<string> testCode = Array.Empty<string>();
        if (top.Optional("test-code") is { } tcNode)
        {
            if (kind != RuleKind.Taint) throw doc.Error(tcNode, "test-code at top level belongs to a taint rule (put misuse test-code under misuse:)");
            testCode = doc.Sequence(tcNode).Select(doc.String).ToList();
        }

        var sinks = new List<SinkModel>();
        var sinksNode = kind == RuleKind.Taint ? top.Required("sinks") : top.Optional("sinks");
        if (sinksNode != null)
        {
            foreach (var node in doc.Sequence(sinksNode))
            {
                var (pattern, f) = doc.Member(node, new[] { "method", "property-set" }, "args", "param-types", "param-names", "type-args", "when", "message", "directory");
                var argsNode = f.Optional("args");
                IReadOnlyList<int> args;
                if (pattern.Kind == MemberKind.PropertySet)
                {
                    if (argsNode != null) throw doc.Error(argsNode, "a property-set sink has no args (its assigned value is the sink)");
                    args = Array.Empty<int>();
                }
                else
                {
                    if (argsNode == null) throw doc.Error(node, "a method sink needs args (parameter ordinals)");
                    var ordinals = doc.Sequence(argsNode).Select(n => doc.Ordinal(n, "args")).ToList();
                    if (ordinals.Count == 0 || ordinals.Distinct().Count() != ordinals.Count) throw doc.Error(argsNode, "args must be distinct parameter ordinals, at least one");
                    args = ordinals;
                }
                var paramTypes = f.Optional("param-types") is { } pt ? doc.Types(pt, arrays: true) : Array.Empty<string>();
                if (pattern.Kind == MemberKind.PropertySet && f.Optional("param-names") is { } pnNode) throw doc.Error(pnNode, "param-names belong to a method sink");
                var paramNames = f.Optional("param-names") is { } pn ? doc.Names(pn) : Array.Empty<string>();
                var typeArgs = new List<TypeArgCheck>();
                if (f.Optional("type-args") is { } taNode)
                {
                    if (pattern.Kind != MemberKind.Method) throw doc.Error(taNode, "type-args belong to a method sink");
                    foreach (var elem in doc.Sequence(taNode))
                    {
                        var e = doc.Fields(elem, "arg", "type");
                        typeArgs.Add(new TypeArgCheck(doc.Ordinal(e.Required("arg"), "arg"), doc.Type(e.Required("type"))));
                    }
                    if (typeArgs.Count == 0) throw doc.Error(taNode, "type-args must not be empty");
                }
                var directory = false;
                if (f.Optional("directory") is { } dirNode)
                {
                    if (pattern.Kind == MemberKind.PropertySet) throw doc.Error(dirNode, "directory belongs to a method sink");
                    directory = doc.Bool(dirNode);
                }
                var when = f.Optional("when") is { } wn ? ReadConditions(doc, wn, pattern) : Array.Empty<SinkCondition>();
                var message = f.Optional("message") is { } messageNode ? doc.String(messageNode) : null;
                sinks.Add(new SinkModel(pattern, args) { ParamTypes = paramTypes, ParamNames = paramNames, TypeArgs = typeArgs, When = when, Message = message, Directory = directory });
            }
            if (kind == RuleKind.Taint && sinks.Count == 0) throw doc.Error(sinksNode, "a taint rule needs at least one sink");
        }

        var sanitizers = new List<MemberPattern>();
        var segmentSanitizers = new List<MemberPattern>();
        var stringSanitizers = new List<StringSanitizer>();
        var lookups = new List<Regex>();
        var awaitedLookups = new List<Regex>();
        var receiverSanitizers = new List<(MemberPattern, string)>();
        var typedSanitizers = new List<(MemberPattern, IReadOnlyList<string>)>();
        var keepingSanitizers = new List<(MemberPattern, IReadOnlyList<string>)>();
        var namedSanitizers = new List<(string, string)>();
        var keySanitizers = new List<KeySanitizer>();
        var stripCharSanitizers = new List<string>();
        var encodingSanitizers = new List<EncodingSanitizer>();
        var allowLists = false;
        if (top.Optional("sanitizers") is { } sn)
        {
            var sanitizerKinds = new[] { "method", "property-get", "string-prefix", "lookup", "by-name", "allow-list", "strip-chars" };
            foreach (var n in doc.Sequence(sn))
            {
                var f = doc.Fields(n, "method", "property-get", "string-prefix", "type", "lookup", "awaited", "receiver-type", "param-types", "by-name", "allow-list", "strip-chars", "key", "key-is",
                    "keep-members", "segment-only", "encoding", "clears");
                var present = sanitizerKinds.Where(k => f.Optional(k) != null).ToList();
                if (present.Count != 1) throw doc.Error(n, $"a sanitizer names exactly one of {string.Join(", ", sanitizerKinds)}");
                var sanitizerKind = present[0];
                string[] allowed = sanitizerKind switch
                {
                    "string-prefix" => new[] { "type" },
                    "lookup" => new[] { "awaited" },
                    "method" => new[] { "receiver-type", "param-types", "key", "key-is", "keep-members", "segment-only", "encoding", "clears" },
                    "property-get" => new[] { "key", "key-is" },
                    _ => Array.Empty<string>(),
                };
                foreach (var key in new[] { "type", "awaited", "receiver-type", "param-types", "key", "key-is", "keep-members", "segment-only", "encoding", "clears" })
                    if (f.Optional(key) is { } extra && Array.IndexOf(allowed, key) < 0) throw doc.Error(extra, $"{key} does not belong to a {sanitizerKind} sanitizer");
                switch (sanitizerKind)
                {
                    case "string-prefix":
                        stringSanitizers.Add(new StringSanitizer(doc.Regex(f.Required("string-prefix")), f.Optional("type") is { } t ? doc.Type(t) : null));
                        break;
                    case "lookup":
                        (f.Optional("awaited") is { } aw && doc.Bool(aw) ? awaitedLookups : lookups).Add(doc.Regex(f.Required("lookup")));
                        break;
                    case "by-name":
                    {
                        var node = f.Required("by-name");
                        var text = doc.String(node);
                        var parts = text.Split('.');
                        if (parts.Length != 2 || !parts.All(SimpleName.IsMatch)) throw doc.Error(node, $"{text}: by-name is Type.Method, two simple names");
                        namedSanitizers.Add((parts[0], parts[1]));
                        break;
                    }
                    case "allow-list":
                    {
                        var node = f.Required("allow-list");
                        if (doc.String(node) != "literal-tables") throw doc.Error(node, "allow-list must be literal-tables");
                        allowLists = true;
                        break;
                    }
                    case "strip-chars":
                        stripCharSanitizers.Add(doc.String(f.Required("strip-chars")));
                        break;
                    case "property-get" or "method" when f.Optional("key") != null || f.Optional("key-is") != null:
                    {
                        // A keyed read: an indexer (`property-get: T.Item`), or a method whose `out` values are the entry
                        // read (`method: T.TryGetValue`, with `receiver-type:` naming the dictionary's type).
                        if (f.Optional("key") != null && f.Optional("key-is") != null) throw doc.Error(n, "a keyed sanitizer has key or key-is (one of them)");
                        if (sanitizerKind == "method" && f.Optional("receiver-type") == null)
                            throw doc.Error(n, "a keyed method sanitizer names its receiver-type (the dictionary's type)");
                        var pattern = doc.Member(n, new[] { "property-get", "method" }, "key", "key-is", "receiver-type").Pattern;
                        keySanitizers.Add(new KeySanitizer(pattern,
                            f.Optional("key") is { } kr ? doc.Regex(kr) : null,
                            f.Optional("key-is") is { } ki ? ValuePattern(doc, ki) : null)
                        {
                            ReceiverType = f.Optional("receiver-type") is { } krt ? doc.Type(krt) : null,
                        });
                        break;
                    }
                    default:
                    {
                        var pattern = doc.Member(n, new[] { "method", "property-get" }, "receiver-type", "param-types", "keep-members", "segment-only", "encoding", "clears").Pattern;
                        var segmentOnlyNode = f.Optional("segment-only");
                        if (segmentOnlyNode != null && (f.Optional("param-types") != null || f.Optional("keep-members") != null || f.Optional("receiver-type") != null || f.Optional("encoding") != null))
                            throw doc.Error(segmentOnlyNode, "segment-only does not go with param-types, receiver-type, keep-members or encoding");
                        var segmentOnly = segmentOnlyNode != null && doc.Bool(segmentOnlyNode);
                        var encodingNode = f.Optional("encoding");
                        var clearsNode = f.Optional("clears");
                        if (clearsNode != null && encodingNode == null) throw doc.Error(clearsNode, "clears requires encoding");
                        if (encodingNode != null)
                        {
                            if (pattern.Kind != MemberKind.Method) throw doc.Error(encodingNode, "encoding belongs to a method sanitizer");
                            if (f.Optional("param-types") != null || f.Optional("keep-members") != null)
                                throw doc.Error(encodingNode, "encoding does not go with param-types or keep-members");
                            var enc = EncodingName(doc, encodingNode);
                            var clears = clearsNode == null ? (IReadOnlyList<string>)Array.Empty<string>() : ReadEncodings(doc, clearsNode, "clears", enc);
                            var receiverType = f.Optional("receiver-type") is { } encRt ? doc.Type(encRt) : null;
                            encodingSanitizers.Add(new EncodingSanitizer(pattern, enc, clears, receiverType));
                        }
                        else if (f.Optional("param-types") is { } pt)
                        {
                            if (f.Optional("receiver-type") != null || f.Optional("keep-members") != null)
                                throw doc.Error(pt, "param-types does not go with receiver-type or keep-members");
                            var pts = doc.Types(pt, arrays: true);
                            if (pts.Count == 0) throw doc.Error(pt, "param-types must not be empty");
                            typedSanitizers.Add((pattern, pts));
                        }
                        else if (f.Optional("keep-members") is { } km)
                        {
                            if (f.Optional("receiver-type") != null) throw doc.Error(km, "keep-members does not go with receiver-type");
                            var kept = doc.Names(km);
                            if (kept.Count == 0) throw doc.Error(km, "keep-members must name at least one property");
                            keepingSanitizers.Add((pattern, kept));
                            sanitizers.Add(pattern);
                        }
                        else if (f.Optional("receiver-type") is { } rt) receiverSanitizers.Add((pattern, doc.Type(rt)));
                        else
                        {
                            sanitizers.Add(pattern);
                            if (segmentOnly) segmentSanitizers.Add(pattern);
                        }
                        break;
                    }
                }
            }
        }

        var decoders = new List<DecoderModel>();
        if (top.Optional("decoders") is { } dn)
        {
            foreach (var node in doc.Sequence(dn))
            {
                var (pattern, f) = doc.Member(node, new[] { "method" }, "undoes");
                if (pattern.Kind != MemberKind.Method) throw doc.Error(node, "a decoder is a method");
                decoders.Add(new DecoderModel(pattern, ReadEncodings(doc, f.Required("undoes"), "undoes", own: null)));
            }
        }

        var ruleSources = new List<RuleSource>();
        if (top.Optional("sources") is { } srcNode)
        {
            foreach (var node in doc.Sequence(srcNode))
            {
                var (pattern, f) = doc.Member(node, new[] { "method", "property-get" }, "receiver");
                ruleSources.Add(new RuleSource(pattern) { Receiver = f.Optional("receiver") is { } rn ? ReceiverPattern(doc, rn) : null });
            }
            if (ruleSources.Count == 0) throw doc.Error(srcNode, "sources must not be empty");
        }
        if (ownSourcesOnly && ruleSources.Count == 0)
            throw doc.Error(top.Required("own-sources-only"), "own-sources-only: true requires sources: (at least one)");

        var guards = new List<GuardModel>();
        if (top.Optional("guards") is { } gn)
        {
            foreach (var node in doc.Sequence(gn))
            {
                var (pattern, f) = doc.Member(node, new[] { "method" }, "arg", "clean-when", "when");
                if (pattern.Kind != MemberKind.Method) throw doc.Error(node, "a guard is a method");
                var argNode = f.Required("arg");
                var arg = argNode is YamlScalarNode { Value: "this" } ? -1 : doc.Ordinal(argNode, "arg");
                var cleanNode = f.Required("clean-when");
                var notNull = cleanNode is YamlScalarNode { Value: "not-null" };
                var cleanWhen = notNull || doc.Bool(cleanNode);
                if (notNull && arg < 0) throw doc.Error(argNode, "a not-null guard checks an argument of the call");
                var when = f.Optional("when") is { } wn ? ReadGuardConditions(doc, wn) : Array.Empty<GuardCondition>();
                guards.Add(new GuardModel(pattern, arg, cleanWhen) { Kind = notNull ? GuardKind.NotNull : GuardKind.Result, When = when });
            }
        }

        MisuseModel? misuse = null;
        if (top.Optional("misuse") is { } mn)
        {
            if (kind != RuleKind.Misuse) throw doc.Error(mn, "misuse: belongs to a rule of kind misuse");
            misuse = ReadMisuse(doc, mn);
        }
        else if (kind == RuleKind.Misuse)
        {
            throw doc.Error(doc.Root, "a misuse rule needs misuse: (its checks)");
        }
        // A misuse rule may also have a taint form (Task 29: `sinks:`, with sanitizers and sources of its own): request data
        // reaching them is reported under the misuse rule's id. Guards stay a taint rule's.
        if (kind == RuleKind.Misuse && top.Optional("guards") is { } misuseGuards)
            throw doc.Error(misuseGuards, "guards belong to a taint rule (a misuse rule's taint form has sinks and sanitizers only)");
        if (kind == RuleKind.Misuse && sinks.Count == 0)
        {
            foreach (var key in new[] { "sanitizers", "decoders", "sources" })
                if (top.Optional(key) is { } extra) throw doc.Error(extra, $"{key} need sinks: (a misuse rule's taint form)");
        }
        return new RuleModel(id, kind, sinks, sanitizers, guards, misuse)
        {
            StringSanitizers = stringSanitizers,
            LookupSanitizers = lookups,
            AwaitedLookupSanitizers = awaitedLookups,
            ReceiverSanitizers = receiverSanitizers,
            TypedSanitizers = typedSanitizers,
            KeepingSanitizers = keepingSanitizers,
            NamedSanitizers = namedSanitizers,
            AllowLists = allowLists,
            KeySanitizers = keySanitizers,
            ValidationMetacharacters = top.Optional("validation") is { } vn and not YamlScalarNode ? ReadMetacharacters(doc, vn) : null,
            ValidationNever = top.Optional("validation") is YamlScalarNode never
                && (doc.String(never) == "never" ? true : throw doc.Error(never, "validation is never or a mapping with metacharacters")),
            Sources = ruleSources,
            OwnSourcesOnly = ownSourcesOnly,
            TestCode = testCode,
            StripCharSanitizers = stripCharSanitizers,
            SegmentSanitizers = segmentSanitizers,
            EncodingSanitizers = encodingSanitizers,
            Decoders = decoders,
        };
    }

    private static readonly Regex SimpleName = new(@"^[A-Za-z_][A-Za-z0-9_]*$", RegexOptions.CultureInvariant);
    private static readonly Regex EncodingPattern = new(@"^[a-z][a-z0-9-]*$", RegexOptions.CultureInvariant);

    private static string EncodingName(Doc doc, YamlNode node)
    {
        var text = doc.String(node);
        if (!EncodingPattern.IsMatch(text)) throw doc.Error(node, $"{text}: an encoding name is lowercase letters and digits");
        return text;
    }

    private static IReadOnlyList<string> ReadEncodings(Doc doc, YamlNode node, string key, string? own)
    {
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in doc.Sequence(node))
        {
            var name = EncodingName(doc, item);
            if (own != null && name == own) throw doc.Error(item, $"{key} cannot include the sanitizer's own encoding {own}");
            if (!seen.Add(name)) throw doc.Error(item, $"{key} has duplicate encoding {name}");
            list.Add(name);
        }
        if (list.Count == 0) throw doc.Error(node, $"{key} must not be empty");
        return list;
    }

    /// A misuse rule's `misuse:` mapping (models/README.md): `test-code` (required), `calls`, `enum-values`, `values`,
    /// `attributes`, `accepts-all-methods`.
    private static MisuseModel ReadMisuse(Doc doc, YamlNode node)
    {
        var f = doc.Fields(node, "test-code", "calls", "enum-values", "values", "attributes", "accepts-all-methods");
        var testCode = doc.Sequence(f.Required("test-code")).Select(doc.String).ToList();

        var calls = new List<CallCheck>();
        if (f.Optional("calls") is { } cn)
        {
            foreach (var item in doc.Sequence(cn))
            {
                var (pattern, c) = doc.Member(item, new[] { "method", "property-get" }, "param-count", "type-args", "non-constant-args", "safe-arg-calls", "outside-if", "with-call", "without-call", "missing-properties", "unless-deleted-cookie", "unless-passed-to", "message");
                int? paramCount = null;
                if (c.Optional("param-count") is { } pcNode)
                {
                    if (pattern.Kind == MemberKind.PropertyGet)
                        throw doc.Error(pcNode, "param-count belongs to a method or constructor call check");
                    paramCount = doc.Ordinal(pcNode, "param-count");
                }
                var typeArgs = new List<TypeArgCheck>();
                if (c.Optional("type-args") is { } taNode)
                {
                    if (pattern.Kind != MemberKind.Method)
                        throw doc.Error(taNode, "type-args belongs to a method call check");
                    foreach (var elem in doc.Sequence(taNode))
                    {
                        var e = doc.Fields(elem, "arg", "type");
                        typeArgs.Add(new TypeArgCheck(doc.Ordinal(e.Required("arg"), "arg"), doc.Type(e.Required("type"))));
                    }
                    if (typeArgs.Count == 0) throw doc.Error(taNode, "type-args must not be empty");
                }
                IReadOnlyList<int> nonConstantArgs = Array.Empty<int>();
                if (c.Optional("non-constant-args") is { } ncaNode)
                {
                    if (pattern.Kind == MemberKind.PropertyGet)
                        throw doc.Error(ncaNode, "non-constant-args belongs to a method call check");
                    var ordinals = doc.Sequence(ncaNode).Select(n => doc.Ordinal(n, "non-constant-args")).ToList();
                    if (ordinals.Count == 0 || ordinals.Distinct().Count() != ordinals.Count)
                        throw doc.Error(ncaNode, "non-constant-args must be distinct parameter ordinals, at least one");
                    nonConstantArgs = ordinals;
                }
                IReadOnlyList<MemberPattern> safeArgCalls = Array.Empty<MemberPattern>();
                if (c.Optional("safe-arg-calls") is { } sacNode)
                {
                    if (nonConstantArgs.Count == 0)
                        throw doc.Error(sacNode, "safe-arg-calls requires non-constant-args");
                    safeArgCalls = ReadMethodPatterns(doc, sacNode, "safe-arg-calls");
                }
                var outsideIf = c.Optional("outside-if") is { } oiNode ? ReadOutsideIfGuards(doc, oiNode) : Array.Empty<OutsideIfGuard>();
                var withCall = c.Optional("with-call") is { } wcNode ? ReadMethodPatterns(doc, wcNode, "with-call") : Array.Empty<MemberPattern>();
                var withoutCall = c.Optional("without-call") is { } wocNode ? ReadMethodPatterns(doc, wocNode, "without-call") : Array.Empty<MemberPattern>();
                IReadOnlyList<string> missingProperties = Array.Empty<string>();
                if (c.Optional("missing-properties") is { } mpNode)
                {
                    if (pattern.Kind != MemberKind.Constructor)
                        throw doc.Error(mpNode, "missing-properties belongs to a constructor call check");
                    var names = doc.Names(mpNode);
                    if (names.Count == 0) throw doc.Error(mpNode, "missing-properties must not be empty");
                    missingProperties = names;
                }
                var unlessDeletedCookie = false;
                if (c.Optional("unless-deleted-cookie") is { } udcNode)
                {
                    if (pattern.Kind != MemberKind.Constructor)
                        throw doc.Error(udcNode, "unless-deleted-cookie belongs to a constructor call check");
                    unlessDeletedCookie = doc.Bool(udcNode) ? true : throw doc.Error(udcNode, "unless-deleted-cookie: true, or leave it out");
                }
                IReadOnlyList<MemberPattern> unlessPassedTo = Array.Empty<MemberPattern>();
                if (c.Optional("unless-passed-to") is { } uptNode)
                {
                    if (pattern.Kind != MemberKind.Constructor)
                        throw doc.Error(uptNode, "unless-passed-to belongs to a constructor call check");
                    unlessPassedTo = ReadMethodPatterns(doc, uptNode, "unless-passed-to");
                }
                var message = c.Optional("message") is { } msgNode ? doc.String(msgNode) : null;
                calls.Add(new CallCheck(pattern)
                {
                    ParamCount = paramCount,
                    TypeArgs = typeArgs,
                    NonConstantArgs = nonConstantArgs,
                    SafeArgCalls = safeArgCalls,
                    OutsideIf = outsideIf,
                    WithCall = withCall,
                    WithoutCall = withoutCall,
                    MissingProperties = missingProperties,
                    UnlessDeletedCookie = unlessDeletedCookie,
                    UnlessPassedTo = unlessPassedTo,
                    Message = message,
                });
            }
        }

        var enums = new List<EnumValueCheck>();
        if (f.Optional("enum-values") is { } en)
        {
            foreach (var item in doc.Sequence(en))
            {
                var e = doc.Fields(item, "type", "safe");
                enums.Add(new EnumValueCheck(doc.Type(e.Required("type")), doc.Names(e.Required("safe"))));
            }
        }

        var values = new List<ValueCheck>();
        if (f.Optional("values") is { } vn)
        {
            foreach (var item in doc.Sequence(vn))
            {
                var (pattern, v) = doc.Member(item, new[] { "method", "property-set" }, "args", "created", "accepts-all", "returns-only", "constant", "matches", "is", "typeof", "with", "without", "outside-if", "with-call", "unless-deleted-cookie", "unless-passed-to", "at", "message");
                var kindCount = (v.Optional("created") != null ? 1 : 0) + (v.Optional("accepts-all") != null ? 1 : 0) + (v.Optional("returns-only") != null ? 1 : 0) + (v.Optional("constant") != null ? 1 : 0) + (v.Optional("matches") != null ? 1 : 0) + (v.Optional("is") != null ? 1 : 0) + (v.Optional("typeof") != null ? 1 : 0);
                if (kindCount != 1) throw doc.Error(item, "a value check names created or accepts-all or returns-only or constant or matches or is or typeof (one of them)");
                IReadOnlyList<int> args = Array.Empty<int>();
                if (pattern.Kind == MemberKind.PropertySet)
                {
                    if (v.Optional("args") is { } a) throw doc.Error(a, "a property-set value check has no args (its assigned value is checked)");
                }
                else
                {
                    var argsNode = v.Optional("args") ?? throw doc.Error(item, "a method value check needs args (parameter ordinals)");
                    var ordinals = doc.Sequence(argsNode).Select(n => doc.Ordinal(n, "args")).ToList();
                    if (ordinals.Count == 0 || ordinals.Distinct().Count() != ordinals.Count) throw doc.Error(argsNode, "args must be distinct parameter ordinals, at least one");
                    args = ordinals;
                    foreach (var key in new[] { "with", "without", "unless-deleted-cookie", "unless-passed-to", "at" })
                        if (v.Optional(key) is { } extra) throw doc.Error(extra, $"{key} belongs to a property-set value check (the object written to)");
                }
                var acceptsAll = v.Optional("accepts-all") is { } aa && (doc.Bool(aa) ? true : throw doc.Error(aa, "accepts-all: true, or leave it out"));
                var returnsOnly = v.Optional("returns-only") is { } roNode ? ReadCallablePatterns(doc, roNode, "returns-only") : Array.Empty<MemberPattern>();
                var constant = v.Optional("constant") is { } constNode ? doc.Constant(constNode) : null;
                var matches = v.Optional("matches") is { } matchNode ? doc.Regex(matchNode) : null;
                var isMember = v.Optional("is") is { } isNode ? ValuePattern(doc, isNode) : null;
                IReadOnlyList<string> typeOf = Array.Empty<string>();
                if (v.Optional("typeof") is { } toNode)
                {
                    typeOf = doc.Types(toNode);
                    if (typeOf.Count == 0) throw doc.Error(toNode, "typeof must not be empty");
                }
                var outsideIf = v.Optional("outside-if") is { } oiNode ? ReadOutsideIfGuards(doc, oiNode) : Array.Empty<OutsideIfGuard>();
                var withCall = v.Optional("with-call") is { } wcNode ? ReadMethodPatterns(doc, wcNode, "with-call") : Array.Empty<MemberPattern>();
                var unlessDeletedCookie = v.Optional("unless-deleted-cookie") is { } udcNode && (doc.Bool(udcNode) ? true : throw doc.Error(udcNode, "unless-deleted-cookie: true, or leave it out"));
                var unlessPassedTo = v.Optional("unless-passed-to") is { } uptNode ? ReadMethodPatterns(doc, uptNode, "unless-passed-to") : Array.Empty<MemberPattern>();
                var atObject = false;
                if (v.Optional("at") is { } at)
                {
                    if (doc.String(at) != "object") throw doc.Error(at, "at must be object (or left out: the assignment)");
                    atObject = true;
                }
                var message = v.Optional("message") is { } msgNode ? doc.String(msgNode) : null;
                values.Add(new ValueCheck(pattern, args)
                {
                    Created = v.Optional("created") is { } c ? doc.Types(c) : Array.Empty<string>(),
                    AcceptsAll = acceptsAll,
                    ReturnsOnly = returnsOnly,
                    Constant = constant,
                    Matches = matches,
                    Is = isMember,
                    TypeOf = typeOf,
                    With = v.Optional("with") is { } w ? ReadPropertyValues(doc, w) : null,
                    Without = v.Optional("without") is { } wo ? ReadPropertyValues(doc, wo) : null,
                    OutsideIf = outsideIf,
                    WithCall = withCall,
                    UnlessDeletedCookie = unlessDeletedCookie,
                    UnlessPassedTo = unlessPassedTo,
                    AtObject = atObject,
                    Message = message,
                });
            }
        }

        var attributes = new List<AttributeCheck>();
        if (f.Optional("attributes") is { } an)
        {
            foreach (var item in doc.Sequence(an))
            {
                var a = doc.Fields(item, "type", "args", "named", "message");
                var type = doc.Type(a.Required("type"));
                var argChecks = new List<AttributeArgCheck>();
                if (a.Optional("args") is { } argsNode)
                {
                    foreach (var elem in doc.Sequence(argsNode))
                    {
                        var e = doc.Fields(elem, "arg", "constant", "matches");
                        var ordinal = doc.Ordinal(e.Required("arg"), "arg");
                        if ((e.Optional("constant") == null) == (e.Optional("matches") == null))
                            throw doc.Error(elem, "an attribute arg check names constant or matches (one of them)");
                        argChecks.Add(new AttributeArgCheck(
                            ordinal,
                            e.Optional("constant") is { } cNode ? doc.Constant(cNode) : null,
                            e.Optional("matches") is { } mNode ? doc.Regex(mNode) : null));
                    }
                    if (argChecks.Count == 0) throw doc.Error(argsNode, "args must not be empty");
                }
                var named = new Dictionary<string, object>(StringComparer.Ordinal);
                if (a.Optional("named") is { } namedNode)
                {
                    if (namedNode is not YamlMappingNode map) throw doc.Error(namedNode, "named must be a mapping");
                    if (map.Children.Count == 0) throw doc.Error(namedNode, "named must not be empty");
                    foreach (var (k, v) in map.Children)
                    {
                        var name = doc.Name(k);
                        if (!named.TryAdd(name, doc.Constant(v))) throw doc.Error(k, $"duplicate named argument {name}");
                    }
                }
                var message = a.Optional("message") is { } msgNode ? doc.String(msgNode) : null;
                attributes.Add(new AttributeCheck(type) { Args = argChecks, Named = named, Message = message });
            }
        }

        return new MisuseModel(testCode)
        {
            Calls = calls,
            EnumValues = enums,
            Values = values,
            Attributes = attributes,
            AcceptsAllMethods = f.Optional("accepts-all-methods") is { } am ? doc.Type(am) : null,
        };
    }

    /// A non-empty list of `outside-if:` guards: plain method names (`Type.Method`), method calls with an argument
    /// constraint (`{ method: T.M, arg: N, matches|is: ... }`), property comparisons (`{ property: T.P, matches|is: ... }`),
    /// or preprocessor symbols (`{ preprocessor: DEBUG }`).
    private static IReadOnlyList<OutsideIfGuard> ReadOutsideIfGuards(Doc doc, YamlNode node)
    {
        var list = new List<OutsideIfGuard>();
        foreach (var item in doc.Sequence(node))
        {
            if (item is YamlScalarNode)
            {
                var pattern = doc.Pattern(item, MemberKind.Method);
                if (pattern.Kind != MemberKind.Method) throw doc.Error(item, "outside-if names methods");
                list.Add(new OutsideIfGuard(pattern));
                continue;
            }
            var g = doc.Fields(item, "method", "property", "preprocessor", "arg", "matches", "is");
            var kinds = new[] { "method", "property", "preprocessor" }.Where(k => g.Optional(k) != null).ToList();
            if (kinds.Count != 1) throw doc.Error(item, "outside-if entry names exactly one of method, property, preprocessor");
            switch (kinds[0])
            {
                case "preprocessor":
                {
                    foreach (var extra in new[] { "arg", "matches", "is" })
                        if (g.Optional(extra) is { } ex) throw doc.Error(ex, $"{extra} does not belong to a preprocessor guard");
                    list.Add(new OutsideIfGuard(null) { Preprocessor = doc.Name(g.Required("preprocessor")) });
                    break;
                }
                case "method":
                {
                    var mNode = g.Required("method");
                    var pattern = doc.Pattern(mNode, MemberKind.Method);
                    if (pattern.Kind != MemberKind.Method) throw doc.Error(mNode, "outside-if names methods");
                    var argNode = g.Optional("arg");
                    var matchesNode = g.Optional("matches");
                    var isNode = g.Optional("is");
                    if (argNode == null && matchesNode == null && isNode == null)
                    {
                        list.Add(new OutsideIfGuard(pattern));
                        break;
                    }
                    if (argNode == null) throw doc.Error(item, "outside-if method matches/is requires arg");
                    if ((matchesNode == null) == (isNode == null))
                        throw doc.Error(item, "outside-if method arg requires matches or is (one of them)");
                    list.Add(new OutsideIfGuard(pattern)
                    {
                        Arg = doc.Ordinal(argNode, "arg"),
                        Matches = matchesNode != null ? doc.Regex(matchesNode) : null,
                        Is = isNode != null ? ValuePattern(doc, isNode) : null,
                    });
                    break;
                }
                case "property":
                {
                    if (g.Optional("arg") is { } ex) throw doc.Error(ex, "arg does not belong to a property guard");
                    var pNode = g.Required("property");
                    var pattern = doc.Pattern(pNode, MemberKind.PropertyGet);
                    if (pattern.Prefix) throw doc.Error(pNode, $"{pattern}: property guard names one property (no '*')");
                    var matchesNode = g.Optional("matches");
                    var isNode = g.Optional("is");
                    if ((matchesNode == null) == (isNode == null))
                        throw doc.Error(item, "outside-if property requires matches or is (one of them)");
                    list.Add(new OutsideIfGuard(pattern)
                    {
                        Matches = matchesNode != null ? doc.Regex(matchesNode) : null,
                        Is = isNode != null ? ValuePattern(doc, isNode) : null,
                    });
                    break;
                }
            }
        }
        if (list.Count == 0) throw doc.Error(node, "outside-if must not be empty");
        return list;
    }

    /// A non-empty list of method patterns (`with-call:`, `without-call:`, `unless-passed-to:`, `safe-arg-calls:`).
    private static IReadOnlyList<MemberPattern> ReadMethodPatterns(Doc doc, YamlNode node, string key)
    {
        var list = new List<MemberPattern>();
        foreach (var item in doc.Sequence(node))
        {
            var pattern = doc.Pattern(item, MemberKind.Method);
            if (pattern.Kind != MemberKind.Method) throw doc.Error(item, $"{key} names methods");
            list.Add(pattern);
        }
        if (list.Count == 0) throw doc.Error(node, $"{key} must not be empty");
        return list;
    }

    /// A non-empty list of method or constructor patterns (`returns-only:`).
    private static IReadOnlyList<MemberPattern> ReadCallablePatterns(Doc doc, YamlNode node, string key)
    {
        var list = new List<MemberPattern>();
        foreach (var item in doc.Sequence(node))
        {
            var pattern = doc.Pattern(item, MemberKind.Method);
            if (pattern.Kind is not (MemberKind.Method or MemberKind.Constructor)) throw doc.Error(item, $"{key} names methods or constructors");
            list.Add(pattern);
        }
        if (list.Count == 0) throw doc.Error(node, $"{key} must not be empty");
        return list;
    }

    /// `{ property: P, values: [V, ...] }` (enum member names) or `{ property: P, matches: R }` (string constant regex).
    private static PropertyValues ReadPropertyValues(Doc doc, YamlNode node)
    {
        var f = doc.Fields(node, "property", "values", "matches");
        var hasValues = f.Optional("values") != null;
        var hasMatches = f.Optional("matches") != null;
        if (hasValues == hasMatches) throw doc.Error(node, "with/without names values or matches (one of them)");
        if (hasMatches) return new PropertyValues(doc.Name(f.Required("property")), Array.Empty<string>(), doc.Regex(f.Required("matches")));
        var values = doc.Names(f.Required("values"));
        if (values.Count == 0) throw doc.Error(f.Required("values"), "values must not be empty");
        return new PropertyValues(doc.Name(f.Required("property")), values);
    }

    /// The conditions of a guard (`when:`, a non-empty list): `assigned-from: T.M`, or `arg: N` with `text: R`.
    private static IReadOnlyList<GuardCondition> ReadGuardConditions(Doc doc, YamlNode node)
    {
        var list = new List<GuardCondition>();
        foreach (var item in doc.Sequence(node))
        {
            var f = doc.Fields(item, "assigned-from", "arg", "text");
            if (f.Optional("assigned-from") is { } from)
            {
                if ((f.Optional("arg") ?? f.Optional("text")) is { } extra) throw doc.Error(extra, "an assigned-from condition is a method alone");
                var pattern = doc.Pattern(from, MemberKind.Method);
                if (pattern.Kind != MemberKind.Method) throw doc.Error(from, "assigned-from names a method");
                list.Add(new GuardCondition(GuardConditionKind.AssignedFrom) { Member = pattern });
            }
            else if (f.Optional("arg") is { } arg)
            {
                list.Add(new GuardCondition(GuardConditionKind.ArgumentText) { Arg = doc.Ordinal(arg, "arg"), Pattern = doc.Regex(f.Required("text")) });
            }
            else
            {
                throw doc.Error(item, "a guard condition names assigned-from or arg");
            }
        }
        if (list.Count == 0) throw doc.Error(node, "when must not be empty");
        return list;
    }

    /// The conditions of a conditional sink (`when:`, a non-empty list): each names one kind (arg, property,
    /// literal-text, after, receiver, outside) with its settings. `arg` and `after` need a method sink; `receiver` a
    /// method that is no constructor; `outside` names two methods (`outside` and `until`).
    private static IReadOnlyList<SinkCondition> ReadConditions(Doc doc, YamlNode node, MemberPattern sink)
    {
        var list = new List<SinkCondition>();
        var kinds = new[] { "arg", "property", "literal-text", "after", "receiver", "outside" };
        foreach (var item in doc.Sequence(node))
        {
            var f = doc.Fields(item, "arg", "property", "of", "matches", "unless", "is", "typeof", "literal-text", "after", "next", "receiver", "outside", "until");
            var present = kinds.Where(k => f.Optional(k) != null).ToList();
            if (present.Count != 1) throw doc.Error(item, $"a condition names exactly one of {string.Join(", ", kinds)}");
            var kind = present[0];
            string[] allowed = kind switch
            {
                "arg" => new[] { "arg", "matches", "is", "typeof" },
                "property" => new[] { "property", "of", "matches", "unless" },
                "after" => new[] { "after", "next" },
                "outside" => new[] { "outside", "until" },
                _ => new[] { kind },
            };
            foreach (var key in new[] { "of", "matches", "unless", "is", "typeof", "next", "until" })
                if (f.Optional(key) is { } extra && Array.IndexOf(allowed, key) < 0) throw doc.Error(extra, $"{key} does not belong to a {kind} condition");
            if (kind == "after" && sink.Kind == MemberKind.PropertySet) throw doc.Error(item, "an after condition needs a method sink");
            if (kind == "receiver" && sink.Kind == MemberKind.Constructor) throw doc.Error(item, "a receiver condition needs a method sink that is no constructor, or a property-set sink");
            if (kind == "arg" && new[] { f.Optional("matches"), f.Optional("is"), f.Optional("typeof") }.Count(x => x != null) != 1)
                throw doc.Error(item, "an arg condition has matches, is or typeof (one of them)");
            if (kind == "property" && (f.Optional("matches") == null) == (f.Optional("unless") == null)) throw doc.Error(item, "a property condition has matches or unless (one of them)");
            list.Add(kind switch
            {
                "arg" when f.Optional("is") is { } isNode => new SinkCondition(SinkConditionKind.Argument) { Arg = doc.Ordinal(f.Required("arg"), "arg"), Member = ValuePattern(doc, isNode) },
                "arg" when f.Optional("typeof") is { } toNode => new SinkCondition(SinkConditionKind.Argument) { Arg = doc.Ordinal(f.Required("arg"), "arg"), TypeOf = doc.Type(toNode) },
                "arg" => new SinkCondition(SinkConditionKind.Argument) { Arg = doc.Ordinal(f.Required("arg"), "arg"), Pattern = doc.Regex(f.Required("matches")) },
                "property" => new SinkCondition(SinkConditionKind.Property)
                {
                    Property = PropertyPath(doc, f.Required("property")),
                    Arg = f.Optional("of") is { } of ? doc.Ordinal(of, "of") : -1,
                    Pattern = doc.Regex(f.Optional("matches") ?? f.Required("unless")),
                    Negated = f.Optional("unless") != null,
                },
                "literal-text" => new SinkCondition(SinkConditionKind.LiteralText) { Pattern = doc.Regex(f.Required("literal-text")) },
                "after" => new SinkCondition(SinkConditionKind.After)
                {
                    Pattern = doc.Regex(f.Required("after")),
                    Next = f.Optional("next") is { } next && doc.Bool(next),
                },
                "outside" => new SinkCondition(SinkConditionKind.Outside)
                {
                    Member = MethodPattern(doc, f.Required("outside"), "outside"),
                    Until = MethodPattern(doc, f.Required("until"), "until"),
                },
                _ => new SinkCondition(SinkConditionKind.Receiver) { Member = ReceiverPattern(doc, f.Required("receiver")) },
            });
        }
        if (list.Count == 0) throw doc.Error(node, "when must not be empty");
        return list;
    }

    /// A property name or a path of them (`FileName`, `StartInfo.FileName`).
    private static string PropertyPath(Doc doc, YamlNode node)
    {
        var text = doc.String(node);
        foreach (var part in text.Split('.'))
            if (!SimpleName.IsMatch(part)) throw doc.Error(node, $"{text}: not a name");
        return text;
    }

    /// A field or property read (`is:`): one member, written Type.Member.
    private static MemberPattern ValuePattern(Doc doc, YamlNode node)
    {
        var pattern = doc.Pattern(node, MemberKind.PropertyGet);
        if (pattern.Prefix) throw doc.Error(node, $"{pattern}: is names one field or property (no '*')");
        return pattern;
    }

    /// A method of an `outside` condition: one method, written Type.Method.
    private static MemberPattern MethodPattern(Doc doc, YamlNode node, string key)
    {
        var pattern = doc.Pattern(node, MemberKind.Method);
        if (pattern.Prefix) throw doc.Error(node, $"{pattern}: {key} names one method (no '*')");
        return pattern;
    }

    private static MemberPattern ReceiverPattern(Doc doc, YamlNode node)
    {
        var pattern = doc.Pattern(node, MemberKind.PropertyGet);
        if (pattern.Prefix) throw doc.Error(node, $"{pattern}: a receiver is one property (no '*')");
        return pattern;
    }

    /// One YAML file: its root mapping and the checks, each throwing ModelException at the node's line.
    private sealed class Doc
    {
        private static readonly Regex Identifier = new(@"^[A-Za-z_][A-Za-z0-9_]*$", RegexOptions.CultureInvariant);
        private static readonly Regex TypeName = new(@"^[A-Za-z_][A-Za-z0-9_]*(`[0-9]+)?([.+][A-Za-z_][A-Za-z0-9_]*(`[0-9]+)?)*$", RegexOptions.CultureInvariant);

        private Doc(string file, YamlNode root)
        {
            File = file;
            Root = root;
        }

        public string File { get; }

        public YamlNode Root { get; }

        public static Doc Open(string file)
        {
            string text;
            try
            {
                text = System.IO.File.ReadAllText(file);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                throw new ModelException(file, 1, "cannot read: " + e.Message, e);
            }
            var stream = new YamlStream();
            try
            {
                stream.Load(new StringReader(text));
            }
            catch (YamlException e)
            {
                throw new ModelException(file, Line(e.Start), Unmarked(e.Message), e);
            }
            if (stream.Documents.Count != 1) throw new ModelException(file, 1, "a model file holds one YAML document");
            var root = stream.Documents[0].RootNode;
            if (root is not YamlMappingNode) throw new ModelException(file, Line(root.Start), "the file must be a mapping");
            return new Doc(file, root);
        }

        public ModelException Error(YamlNode node, string message) => new(File, Line(node.Start), message);

        public Fields Fields(YamlNode node, params string[] allowed)
        {
            if (node is not YamlMappingNode map) throw Error(node, "expected a mapping with " + string.Join(", ", allowed));
            var fields = new Dictionary<string, YamlNode>(StringComparer.Ordinal);
            foreach (var (k, v) in map.Children)
            {
                var key = String(k);
                if (Array.IndexOf(allowed, key) < 0) throw Error(k, $"unknown key {key} (expected {string.Join(", ", allowed)})");
                if (!fields.TryAdd(key, v)) throw Error(k, $"duplicate key {key}");
            }
            return new Fields(this, map, fields);
        }

        /// A mapping that names exactly one member under one of `memberKeys`, plus `otherKeys`.
        public (MemberPattern Pattern, Fields Fields) Member(YamlNode node, string[] memberKeys, params string[] otherKeys)
        {
            var f = Fields(node, memberKeys.Concat(otherKeys).ToArray());
            var present = memberKeys.Where(k => f.Optional(k) != null).ToList();
            if (present.Count != 1) throw Error(node, $"exactly one of {string.Join(", ", memberKeys)}");
            var kind = present[0] switch
            {
                "property-get" => MemberKind.PropertyGet,
                "property-set" => MemberKind.PropertySet,
                _ => MemberKind.Method,
            };
            return (Pattern(f.Required(present[0]), kind), f);
        }

        /// `Type.Member`, `Type.Prefix*`, `Type.*` or (for a method) `Type..ctor`.
        public MemberPattern Pattern(YamlNode node, MemberKind kind)
        {
            var text = String(node);
            if (text.EndsWith("..ctor", StringComparison.Ordinal))
            {
                if (kind != MemberKind.Method) throw Error(node, $"{text}: a .ctor is a method, not a property");
                return new MemberPattern(CheckType(node, text[..^6], arrays: false), ".ctor", false, MemberKind.Constructor);
            }
            var dot = text.LastIndexOf('.');
            if (dot <= 0 || dot == text.Length - 1) throw Error(node, $"{text}: a member is written Type.Member");
            var name = text[(dot + 1)..];
            var prefix = name.EndsWith('*');
            var stem = prefix ? name[..^1] : name;
            if (stem.Contains('*') || text[..dot].Contains('*')) throw Error(node, $"{text}: '*' only at the end of a member name");
            if (!(prefix && stem.Length == 0) && !Identifier.IsMatch(stem)) throw Error(node, $"{text}: not a member name");
            return new MemberPattern(CheckType(node, text[..dot], arrays: false), stem, prefix, kind);
        }

        public string Type(YamlNode node) => CheckType(node, String(node), arrays: false);

        public IReadOnlyList<string> Types(YamlNode node, bool arrays = false) =>
            Sequence(node).Select(n => CheckType(n, String(n), arrays)).ToList();

        public IReadOnlyList<string> Names(YamlNode node) =>
            Sequence(node).Select(n => Identifier.IsMatch(String(n)) ? String(n) : throw Error(n, $"{String(n)}: not a name")).ToList();

        /// A list of `from`/`to` positions: the words allowed or parameter ordinals.
        public IReadOnlyList<string> Positions(YamlNode node, string key, params string[] words)
        {
            var list = Sequence(node).Select(n =>
            {
                var s = String(n);
                if (Array.IndexOf(words, s) >= 0) return s;
                return n is YamlScalarNode { Style: ScalarStyle.Plain } && int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out var ordinal)
                    ? ordinal.ToString(CultureInfo.InvariantCulture)
                    : throw Error(n, $"{key}: {s}: expected {string.Join(", ", words)} or a parameter ordinal");
            }).ToList();
            if (list.Count == 0) throw Error(node, $"{key} must not be empty");
            return list;
        }

        public IReadOnlyList<YamlNode> Sequence(YamlNode node) =>
            node is YamlSequenceNode seq ? seq.Children.ToList() : throw Error(node, "expected a list");

        public string String(YamlNode node) =>
            node is YamlScalarNode { Value: { Length: > 0 } v } ? v : throw Error(node, "expected a non-empty value");

        public string Name(YamlNode node) => Identifier.IsMatch(String(node)) ? String(node) : throw Error(node, $"{String(node)}: not a name");

        /// A .NET regular expression (culture-invariant, matched with a timeout); a pattern that does not parse is an
        /// error at its line.
        public Regex Regex(YamlNode node)
        {
            var text = String(node);
            try
            {
                return new Regex(text, RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));
            }
            catch (ArgumentException e)
            {
                throw new ModelException(File, Line(node.Start), $"{text}: not a regular expression: {e.Message}", e);
            }
        }

        public bool Bool(YamlNode node) => String(node) switch
        {
            "true" => true,
            "false" => false,
            var s => throw Error(node, $"{KeyHint(node)}{s}: expected true or false"),
        };

        /// A compile-time constant (`constant:` / `named:`): plain `true`/`false` as bool, plain integer as int,
        /// or a string (quoted, including empty, or non-null plain).
        public object Constant(YamlNode node)
        {
            if (node is not YamlScalarNode scalar) throw Error(node, "constant must be a boolean or string");
            if (scalar.Style == ScalarStyle.Plain)
            {
                if (string.IsNullOrEmpty(scalar.Value) || scalar.Value is "null" or "~")
                    throw Error(node, "constant must be a boolean or string");
                if (scalar.Value == "true") return true;
                if (scalar.Value == "false") return false;
                if (int.TryParse(scalar.Value, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var i)) return i;
                return scalar.Value;
            }
            return scalar.Value ?? throw Error(node, "constant must be a boolean or string");
        }

        public int Ordinal(YamlNode node, string key) =>
            node is YamlScalarNode { Style: ScalarStyle.Plain, Value: { } v }
            && int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
                ? n
                : throw Error(node, $"{key}: {(node as YamlScalarNode)?.Value} is not a parameter ordinal (0, 1, ...)");

        private string CheckType(YamlNode node, string text, bool arrays)
        {
            var element = arrays && text.EndsWith("[]", StringComparison.Ordinal) ? text[..^2] : text;
            return TypeName.IsMatch(element) ? text : throw Error(node, $"{text}: not a type's metadata name");
        }

        private string KeyHint(YamlNode node) =>
            Root.AllNodes.OfType<YamlMappingNode>().SelectMany(m => m.Children).FirstOrDefault(c => ReferenceEquals(c.Value, node)).Key is YamlScalarNode k
                ? k.Value + ": " : "";

        private static int Line(Mark mark) => (int)Math.Clamp(mark.Line, 1, int.MaxValue);

        /// YamlDotNet's message without its "(Line: .., Col: .., Idx: ..) - (...): " prefix; the line is ours.
        private static string Unmarked(string message)
        {
            var i = message.IndexOf("): ", StringComparison.Ordinal);
            return message.StartsWith("(Line", StringComparison.Ordinal) && i >= 0 ? message[(i + 3)..] : message;
        }
    }

    private sealed class Fields
    {
        private readonly Doc _doc;
        private readonly YamlMappingNode _map;
        private readonly Dictionary<string, YamlNode> _fields;

        public Fields(Doc doc, YamlMappingNode map, Dictionary<string, YamlNode> fields)
        {
            _doc = doc;
            _map = map;
            _fields = fields;
        }

        public YamlNode? Optional(string key) => _fields.TryGetValue(key, out var v) ? v : null;

        public YamlNode Required(string key) => Optional(key) ?? throw _doc.Error(_map, $"missing key {key}");
    }
}

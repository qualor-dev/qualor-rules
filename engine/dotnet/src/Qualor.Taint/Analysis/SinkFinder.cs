using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace Qualor.Taint;

/// How a member is used at an operation (review note M1 of Task 5: SymbolMatch matches a property symbol against both
/// get and set patterns, so the engine picks the patterns by the access): a call (methods and constructors), a property
/// read or a property write. A compound assignment (`x.P += v`) is both a read and a write.
internal enum Access { Call, Get, Set }

/// The model entries (of type T) whose member patterns match a symbol, for one access; cached by the symbol's
/// definition (a reduced extension method by its static form), so SymbolMatch runs once per member and access.
internal sealed class MemberTable<T>
{
    private readonly List<(MemberPattern Pattern, T Item)> _entries = new();
    private readonly Dictionary<(ISymbol, Access), T[]> _cache = new(new KeyComparer());

    public void Add(MemberPattern pattern, T item) => _entries.Add((pattern, item));

    public bool IsEmpty => _entries.Count == 0;

    /// Every entry (Task 35: the containment guards, MethodAnalyzer.RootItself).
    public IEnumerable<T> Items => _entries.Select(e => e.Item);

    public T[] Match(ISymbol symbol, Access access)
    {
        if (_entries.Count == 0) return Array.Empty<T>();
        var key = Definition(symbol);
        if (_cache.TryGetValue((key, access), out var hit)) return hit;
        var result = _entries.Where(e => KindFits(e.Pattern.Kind, access) && SymbolMatch.Matches(e.Pattern, key)).Select(e => e.Item).ToArray();
        _cache[(key, access)] = result;
        return result;
    }

    public static ISymbol Definition(ISymbol symbol) => symbol is IMethodSymbol m ? (m.ReducedFrom ?? m).OriginalDefinition : symbol.OriginalDefinition;

    private static bool KindFits(MemberKind kind, Access access) => access switch
    {
        Access.Call => kind is MemberKind.Method or MemberKind.Constructor,
        Access.Get => kind == MemberKind.PropertyGet,
        Access.Set => kind == MemberKind.PropertySet,
        _ => false,
    };

    private sealed class KeyComparer : IEqualityComparer<(ISymbol Symbol, Access Access)>
    {
        public bool Equals((ISymbol Symbol, Access Access) x, (ISymbol Symbol, Access Access) y) =>
            x.Access == y.Access && SymbolEqualityComparer.Default.Equals(x.Symbol, y.Symbol);

        public int GetHashCode((ISymbol Symbol, Access Access) obj) =>
            HashCode.Combine(SymbolEqualityComparer.Default.GetHashCode(obj.Symbol), obj.Access);
    }
}

/// A sink of one rule a member is.
internal sealed record SinkHit(string RuleId, SinkModel Sink);

/// The rules' sinks and sanitizers (models/csharp/<name>.yml of every taint rule), by member.
internal sealed class SinkFinder
{
    public const string DotDotPrefix = "\u0001dotdot:";
    public const string VolumePrefix = "\u0001volume:";
    public const string EncodingPrefix = "\u0001enc:";

    private readonly MemberTable<SinkHit> _sinks = new();
    private readonly MemberTable<string> _sanitizers = new();
    private readonly MemberTable<string> _segmentSanitizers = new();
    private readonly HashSet<string> _directoryRules = new(StringComparer.Ordinal);
    private readonly HashSet<string> _volumeRules = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string[]> _ruleEncodings = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string[]> _stripSets = new(StringComparer.Ordinal);
    private readonly MemberTable<(string Rule, string? ReceiverType, string[] CleanIds)> _encodingSanitizers = new();
    private readonly MemberTable<(string Rule, string[] UndoneEncIds)> _decoders = new();
    private readonly List<(string Rule, StringSanitizer Sanitizer)> _stringSanitizers = new();
    private readonly List<(string Rule, System.Text.RegularExpressions.Regex Name)> _lookups = new();
    private readonly Dictionary<string, string[]> _lookupCache = new(StringComparer.Ordinal);
    private readonly List<(string Rule, System.Text.RegularExpressions.Regex Name)> _awaitedLookups = new();
    private readonly Dictionary<string, string[]> _awaitedLookupCache = new(StringComparer.Ordinal);
    private readonly MemberTable<(string Rule, string ReceiverType)> _receiverSanitizers = new();
    private readonly MemberTable<(string Rule, IReadOnlyList<string> ParamTypes)> _typedSanitizers = new();
    private readonly MemberTable<IReadOnlyList<string>> _keepingSanitizers = new();
    private readonly List<(string Rule, string Type, string Method)> _named = new();
    private readonly Dictionary<ISymbol, string[]> _namedCache = new(SymbolEqualityComparer.Default);
    private readonly MemberTable<(string Rule, KeySanitizer Sanitizer)> _keySanitizers = new();
    private readonly List<(string Rule, string Chars)> _stripCharSanitizers = new();

    public SinkFinder(IEnumerable<RuleModel> rules)
    {
        var allowLists = new List<string>();
        // Taint rules, and the taint form of a misuse rule (its `sinks:`, Task 29).
        foreach (var rule in rules.Where(r => r.Kind == RuleKind.Taint || r.Sinks.Count > 0))
        {
            foreach (var k in rule.KeySanitizers)
            {
                _keySanitizers.Add(k.Member, (rule.RuleId, k));
                HasKeyCalls |= k.Member.Kind == MemberKind.Method;
            }
            foreach (var sink in rule.Sinks)
            {
                _sinks.Add(sink.Member, new SinkHit(rule.RuleId, sink));
                if (sink.Directory) _directoryRules.Add(rule.RuleId);
            }
            foreach (var sanitizer in rule.Sanitizers) _sanitizers.Add(sanitizer, rule.RuleId);
            if (rule.SegmentSanitizers.Count > 0)
            {
                _volumeRules.Add(rule.RuleId);
                foreach (var sanitizer in rule.SegmentSanitizers) _segmentSanitizers.Add(sanitizer, rule.RuleId);
            }
            foreach (var s in rule.StringSanitizers) _stringSanitizers.Add((rule.RuleId, s));
            foreach (var l in rule.LookupSanitizers) _lookups.Add((rule.RuleId, l));
            foreach (var l in rule.AwaitedLookupSanitizers) _awaitedLookups.Add((rule.RuleId, l));
            foreach (var (member, receiverType) in rule.ReceiverSanitizers) _receiverSanitizers.Add(member, (rule.RuleId, receiverType));
            foreach (var (member, paramTypes) in rule.TypedSanitizers) _typedSanitizers.Add(member, (rule.RuleId, paramTypes));
            foreach (var (member, kept) in rule.KeepingSanitizers) _keepingSanitizers.Add(member, kept);
            foreach (var (type, method) in rule.NamedSanitizers) _named.Add((rule.RuleId, type, method));
            foreach (var chars in rule.StripCharSanitizers) _stripCharSanitizers.Add((rule.RuleId, chars));
            foreach (var g in rule.Guards) Guards.Add(g.Member, (rule.RuleId, g));
            if (rule.AllowLists) allowLists.Add(rule.RuleId);

            if (rule.EncodingSanitizers.Count > 0 || rule.Decoders.Count > 0)
            {
                var kinds = new HashSet<string>(StringComparer.Ordinal);
                foreach (var es in rule.EncodingSanitizers)
                {
                    kinds.Add(es.Encoding);
                    kinds.UnionWith(es.Clears);
                }
                foreach (var d in rule.Decoders) kinds.UnionWith(d.Undoes);
                var encRules = kinds.OrderBy(k => k, StringComparer.Ordinal).Select(k => EncodingRule(rule.RuleId, k)).ToArray();
                _ruleEncodings[rule.RuleId] = encRules;
            }
        }
        foreach (var rule in rules.Where(r => r.Kind == RuleKind.Taint || r.Sinks.Count > 0))
        {
            foreach (var es in rule.EncodingSanitizers)
            {
                var cleanIds = BaseExpand(rule.RuleId).Concat(es.Clears.Select(c => EncodingRule(rule.RuleId, c))).ToArray();
                _encodingSanitizers.Add(es.Member, (rule.RuleId, es.ReceiverType, cleanIds));
            }
            foreach (var d in rule.Decoders)
                _decoders.Add(d.Member, (rule.RuleId, d.Undoes.Select(k => EncodingRule(rule.RuleId, k)).ToArray()));
            if (_ruleEncodings.ContainsKey(rule.RuleId))
                _stripSets[rule.RuleId] = ExpandArray(new[] { rule.RuleId });
        }
        DotDotRules = _directoryRules.OrderBy(r => r, StringComparer.Ordinal).Select(DotDotRule).ToArray();
        VolumeRules = _volumeRules.OrderBy(r => r, StringComparer.Ordinal).Select(VolumeRule).ToArray();
        EncodingRules = _ruleEncodings.Values.SelectMany(x => x).OrderBy(r => r, StringComparer.Ordinal).ToArray();
        AllowListRules = ExpandArray(allowLists.ToArray());
    }

    private IEnumerable<string> BaseExpand(string rule)
    {
        yield return rule;
        if (_directoryRules.Contains(rule)) yield return DotDotRule(rule);
        if (_volumeRules.Contains(rule)) yield return VolumeRule(rule);
    }

    public static string DotDotRule(string rule) => DotDotPrefix + rule;

    public static string VolumeRule(string rule) => VolumePrefix + rule;

    public static string EncodingRule(string rule, string kind) => EncodingPrefix + kind + ":" + rule;

    public static string ReportedRule(string rule)
    {
        if (rule.StartsWith(DotDotPrefix, StringComparison.Ordinal)) return rule[DotDotPrefix.Length..];
        if (rule.StartsWith(VolumePrefix, StringComparison.Ordinal)) return rule[VolumePrefix.Length..];
        if (rule.StartsWith(EncodingPrefix, StringComparison.Ordinal))
        {
            var colon = rule.IndexOf(':', EncodingPrefix.Length);
            return colon >= 0 ? rule[(colon + 1)..] : rule;
        }
        return rule;
    }

    public bool HasDirectorySink(string rule) => _directoryRules.Contains(rule);

    public bool HasVolumeRule(string rule) => _volumeRules.Contains(rule);

    public string[] DotDotRules { get; }

    public string[] VolumeRules { get; }

    public string[] EncodingRules { get; }

    public string[] BaseSanitizes(ISymbol member, Access access) => _sanitizers.Match(member, access);

    public string[] ExpandFull(IReadOnlyCollection<string> rules) => ExpandArray(rules);

    private string[] ExpandArray(IReadOnlyCollection<string> rules, string[]? skipDotDot = null)
    {
        if (rules.Count == 0 || (_directoryRules.Count == 0 && _volumeRules.Count == 0 && _ruleEncodings.Count == 0))
            return rules as string[] ?? rules.ToArray();
        List<string>? expanded = null;
        foreach (var r in rules)
        {
            var addDot = _directoryRules.Contains(r) && (skipDotDot == null || Array.IndexOf(skipDotDot, r) < 0);
            var addVol = _volumeRules.Contains(r);
            var addEnc = _ruleEncodings.TryGetValue(r, out var encs) && encs.Length > 0;
            if (!addDot && !addVol && !addEnc)
            {
                expanded?.Add(r);
                continue;
            }
            expanded ??= new List<string>(rules.Count * 4);
            if (expanded.Count == 0)
            {
                foreach (var prev in rules)
                {
                    if (prev == r) break;
                    expanded.Add(prev);
                }
            }
            expanded.Add(r);
            if (addDot) expanded.Add(DotDotRule(r));
            if (addVol) expanded.Add(VolumeRule(r));
            if (addEnc) expanded.AddRange(encs!);
        }
        return expanded == null ? (rules as string[] ?? rules.ToArray()) : expanded.ToArray();
    }

    /// The taint ids cleaned by an `encoding:` sanitizer for `method` and static `receiverType`, if any.
    public string[] SanitizesEncoding(IMethodSymbol method, ITypeSymbol? receiverType)
    {
        if (_encodingSanitizers.IsEmpty) return Array.Empty<string>();
        List<string>? ids = null;
        foreach (var (_, rt, cleanIds) in _encodingSanitizers.Match(method, Access.Call))
        {
            if (rt != null)
            {
                var fits = false;
                for (var t = receiverType; t != null && !fits; t = t.BaseType)
                    fits = SymbolMatch.MetadataName(t) == rt;
                if (!fits) continue;
            }
            (ids ??= new List<string>(cleanIds.Length)).AddRange(cleanIds);
        }
        return ids == null ? Array.Empty<string>() : ids.ToArray();
    }

    /// Applies an `encoding:` sanitizer's `cleanIds` to `value`: cleans `Request` and labels for `cleanIds` while
    /// moving any matching pending `Undoes` on labels into `Reset` (so subsequent downstream decoders still inspect the
    /// sanitizer's own encoding rather than an earlier cleared one).
    public static TaintValue ApplyEncodingSanitizer(TaintValue value, string[] cleanIds)
    {
        if (!value.Any || cleanIds.Length == 0) return value;
        var next = value.RequestCleanedFor(cleanIds);
        if (next.Labels.Length == 0) return next;
        var baseRules = new HashSet<string>(cleanIds.Select(ReportedRule), StringComparer.Ordinal);
        if (!next.Labels.Any(l => !cleanIds.All(l.CleanFor.Contains) || l.Undoes.Any(u => baseRules.Contains(ReportedRule(u)))))
            return next;
        return next with
        {
            Labels = next.Labels.Select(l =>
            {
                if (cleanIds.All(l.CleanFor.Contains) && !l.Undoes.Any(u => baseRules.Contains(ReportedRule(u)))) return l;
                return l.TransformPaths(w =>
                {
                    var moved = w.UndoesSet.Where(u => baseRules.Contains(ReportedRule(u))).ToList();
                    var cf = w.CleanFor.Union(cleanIds);
                    if (moved.Count == 0) return w with { CleanFor = cf };
                    var u = w.UndoesSet.Except(moved);
                    var r = w.ResetSet;
                    foreach (var m in moved) r = r.Add(ReportedRule(m));
                    return w with { CleanFor = cf, Undoes = u, Reset = r };
                });
            }).ToImmutableArray(),
        };
    }

    /// Applies a `decoders:` entry matching `method` to `value`, if any.
    public TaintValue ApplyDecoder(IMethodSymbol method, TaintValue value)
    {
        if (!value.Any || _decoders.IsEmpty) return value;
        var hits = _decoders.Match(method, Access.Call);
        if (hits.Length == 0) return value;
        var undoes = ImmutableHashSet.CreateRange(StringComparer.Ordinal, hits.SelectMany(h => h.UndoneEncIds));
        return ApplyEncodedEffects(value, undoes, ImmutableHashSet<string>.Empty);
    }

    /// Applies recorded `undoes` and `reset` encoding effects to `value`: removes base-rule and encoding cleanliness where
    /// the decoder's undone encoding was not cleared, and records pending `undoes` / `reset` on any labels.
    public TaintValue ApplyEncodedEffects(TaintValue value, ImmutableHashSet<string> undoes, ImmutableHashSet<string> reset)
    {
        if (!value.Any || (undoes.IsEmpty && reset.IsEmpty)) return value;
        var undoGroups = undoes.IsEmpty
            ? null
            : undoes.GroupBy(ReportedRule, StringComparer.Ordinal).Select(g => (Rule: g.Key, EncIds: g.ToArray())).ToArray();

        bool IsPermanentClean(ImmutableHashSet<string> cf, string rule) =>
            cf.Contains(rule) && (!_ruleEncodings.TryGetValue(rule, out var encs) || encs.All(cf.Contains));

        string[] StripSetOf(string rule) =>
            _stripSets.TryGetValue(rule, out var s) ? s : new[] { rule };

        ImmutableHashSet<string> TransformClean(ImmutableHashSet<string> cf)
        {
            if (cf.IsEmpty) return cf;
            foreach (var r in reset)
                if (!IsPermanentClean(cf, r)) cf = cf.Except(StripSetOf(r));
            if (undoGroups != null)
            {
                foreach (var (r, encIds) in undoGroups)
                    if (cf.Contains(r) && encIds.Any(e => !cf.Contains(e))) cf = cf.Except(StripSetOf(r));
            }
            return cf;
        }

        var next = value;
        if (next.Request)
        {
            if (next.Witnesses.IsDefaultOrEmpty)
            {
                var cf = TransformClean(next.CleanFor);
                if (!ReferenceEquals(cf, next.CleanFor)) next = next with { CleanFor = cf };
            }
            else
            {
                var updated = next.Witnesses.Select(w =>
                {
                    var cf = TransformClean(w.CleanFor);
                    return ReferenceEquals(cf, w.CleanFor) ? w : w with { CleanFor = cf };
                }).ToImmutableArray();
                var inter = updated[0].CleanFor;
                for (var i = 1; i < updated.Length; i++)
                    inter = inter.IsEmpty || updated[i].CleanFor.IsEmpty ? ImmutableHashSet<string>.Empty : inter.Intersect(updated[i].CleanFor);
                var top = next.Truncated ? TransformClean(next.CleanFor).Intersect(inter) : inter;
                next = next with { CleanFor = top, Witnesses = updated };
            }
        }
        if (next.Labels.Length > 0)
        {
            var labels = next.Labels.Select(l => l.TransformPaths(w =>
            {
                var cf = w.CleanFor;
                var u = w.UndoesSet;
                var res = w.ResetSet;
                foreach (var r in reset)
                {
                    if (!IsPermanentClean(cf, r))
                    {
                        cf = cf.Except(StripSetOf(r));
                        res = res.Add(r);
                    }
                }
                if (undoGroups != null)
                {
                    foreach (var (r, encIds) in undoGroups)
                    {
                        if (encIds.Any(e => !cf.Contains(e)))
                        {
                            cf = cf.Except(StripSetOf(r));
                            u = u.Union(encIds);
                        }
                    }
                }
                return w with { CleanFor = cf, Undoes = u, Reset = res };
            })).ToImmutableArray();
            next = next with { Labels = labels };
        }
        return next;
    }

    /// Whether any rule has a `strip-chars:` sanitizer.
    public bool HasStripCharSanitizers => _stripCharSanitizers.Count > 0;

    /// The rules with `strip-chars:` sanitizers and the characters each requires removed.
    public IReadOnlyList<(string Rule, string Chars)> StripCharSanitizers => _stripCharSanitizers;

    /// The guards of every rule (models/README.md, `guards:`), by the member that checks.
    public MemberTable<(string Rule, GuardModel Guard)> Guards { get; } = new();

    /// The rules the shared allow-lists apply to (`allow-list: literal-tables`).
    public string[] AllowListRules { get; }

    /// Whether any rule has an awaited `lookup:` sanitizer.
    public bool HasAwaitedLookups => _awaitedLookups.Count > 0;

    /// The rules whose awaited `lookup:` sanitizers name a method of this name.
    public string[] AwaitedLookups(string methodName)
    {
        if (_awaitedLookups.Count == 0) return Array.Empty<string>();
        if (_awaitedLookupCache.TryGetValue(methodName, out var hit)) return hit;
        hit = ExpandArray(_awaitedLookups.Where(l => l.Name.IsMatch(methodName)).Select(l => l.Rule).Distinct().ToArray());
        _awaitedLookupCache[methodName] = hit;
        return hit;
    }

    /// The rules whose `by-name:` sanitizers name this method (by its simple name and its type's simple name).
    public string[] SanitizesByName(IMethodSymbol method)
    {
        if (_named.Count == 0) return Array.Empty<string>();
        if (_namedCache.TryGetValue(method.OriginalDefinition, out var hit)) return hit;
        hit = ExpandArray(_named.Where(n => n.Method == method.Name && n.Type == method.ContainingType?.Name).Select(n => n.Rule).Distinct().ToArray());
        _namedCache[method.OriginalDefinition] = hit;
        return hit;
    }

    /// The properties of the call's result that keep what the call was given (`keep-members:`, R-E37 refined).
    public IReadOnlyCollection<string> KeptMembers(IMethodSymbol method)
    {
        if (_keepingSanitizers.IsEmpty) return Array.Empty<string>();
        var hits = _keepingSanitizers.Match(method, Access.Call);
        return hits.Length == 0 ? Array.Empty<string>() : hits.SelectMany(k => k).Distinct(StringComparer.Ordinal).ToList();
    }

    /// The rules whose `receiver-type:` sanitizers this call is: the member matches and the receiver's static type is
    /// the sanitizer's type or derives from it.
    public IReadOnlyCollection<string> SanitizesOnReceiver(IMethodSymbol method, ITypeSymbol? receiverType)
    {
        if (_receiverSanitizers.IsEmpty || receiverType == null) return Array.Empty<string>();
        List<string>? rules = null;
        foreach (var (rule, type) in _receiverSanitizers.Match(method, Access.Call))
        {
            for (var t = receiverType; t != null; t = t.BaseType)
            {
                if (SymbolMatch.MetadataName(t) != type) continue;
                (rules ??= new List<string>()).Add(rule);
                break;
            }
        }
        return rules == null ? Array.Empty<string>() : ExpandArray(rules);
    }

    /// Whether any rule has a `string-prefix:` sanitizer (the analysis then tracks the text before each value it
    /// builds into a string).
    public bool HasStringSanitizers => _stringSanitizers.Count > 0;

    /// The rules for which a value of type `type` placed into a string after the text `prefix` is clean.
    public IReadOnlyCollection<string> CleanInString(string prefix, ITypeSymbol? type)
    {
        List<string>? rules = null;
        string? typeName = null;
        foreach (var (rule, s) in _stringSanitizers)
        {
            if (s.Type != null && (type == null || s.Type != (typeName ??= SymbolMatch.MetadataName(type)))) continue;
            if (s.Prefix.IsMatch(prefix)) (rules ??= new List<string>()).Add(rule);
        }
        return rules == null ? Array.Empty<string>() : ExpandArray(rules);
    }

    /// The rules whose `lookup:` sanitizers name a method of this name.
    public string[] Lookups(string methodName)
    {
        if (_lookups.Count == 0) return Array.Empty<string>();
        if (_lookupCache.TryGetValue(methodName, out var hit)) return hit;
        hit = ExpandArray(_lookups.Where(l => l.Name.IsMatch(methodName)).Select(l => l.Rule).Distinct().ToArray());
        _lookupCache[methodName] = hit;
        return hit;
    }

    /// The sinks a method or constructor is (its arguments at the sinks' ordinals) or a property write is (the
    /// assigned value).
    public SinkHit[] Sinks(ISymbol member, Access access) => _sinks.Match(member, access);

    /// The rules whose sanitizers this call or property read is (its result is clean for them). Sanitizers marked
    /// `segment-only: true` keep `"."` and `".."` and leave directory sinks' `DotDotRule` uncleaned.
    public string[] Sanitizes(ISymbol member, Access access)
    {
        var untyped = _sanitizers.Match(member, access);
        var skipDotDot = access == Access.Call && !_segmentSanitizers.IsEmpty ? _segmentSanitizers.Match(member, access) : null;
        if (_typedSanitizers.IsEmpty || access != Access.Call || member is not IMethodSymbol method)
            return ExpandArray(untyped, skipDotDot);
        var def = method.ReducedFrom ?? method;
        if (def.Parameters.Length == 0) return ExpandArray(untyped, skipDotDot);
        var paramType = SymbolMatch.MetadataName(def.Parameters[0].Type);
        List<string>? rules = null;
        foreach (var (rule, paramTypes) in _typedSanitizers.Match(method, Access.Call))
            if (paramTypes.Contains(paramType)) (rules ??= new List<string>(untyped)).Add(rule);
        return ExpandArray((IReadOnlyCollection<string>?)rules ?? untyped, skipDotDot);
    }

    /// The rules whose sanitizers a user-defined conversion operator is: untyped sanitizers clean conversions to
    /// `string` (PathString.op_Implicit); `param-types:` sanitizers clean conversions from any matching operand type
    /// (FilterDefinition<T>.op_Implicit(BsonDocument)).
    public IReadOnlyCollection<string> SanitizesConversion(IMethodSymbol op, ITypeSymbol? targetType)
    {
        var untyped = targetType?.SpecialType == SpecialType.System_String ? _sanitizers.Match(op, Access.Call) : Array.Empty<string>();
        if (_typedSanitizers.IsEmpty || op.Parameters.Length == 0) return ExpandArray(untyped);
        var paramType = SymbolMatch.MetadataName(op.Parameters[0].Type);
        List<string>? rules = null;
        foreach (var (rule, paramTypes) in _typedSanitizers.Match(op, Access.Call))
            if (paramTypes.Contains(paramType)) (rules ??= new List<string>(untyped)).Add(rule);
        return ExpandArray((IReadOnlyCollection<string>?)rules ?? untyped);
    }

    /// The rules whose keyed sanitizers (`key:`, `key-is:`) this indexer read is: its key is a constant matching the
    /// expression, or a read of the named field or property.
    public IReadOnlyCollection<string> SanitizesKey(IPropertySymbol indexer, IOperation key) =>
        _keySanitizers.IsEmpty ? Array.Empty<string>() : ExpandArray(KeyRules(_keySanitizers.Match(indexer, Access.Get), key, null));

    /// Whether any rule has a keyed sanitizer on a method (`method: T.TryGetValue` with `key:`/`key-is:`).
    public bool HasKeyCalls { get; private set; }

    /// The rules whose keyed method sanitizers this call is (M1 of the Task 29 review: `Headers.TryGetValue("Host", out
    /// v)`): its key (argument 0) matches and its receiver's static type is the sanitizer's `receiver-type` (or derives
    /// from it or implements it); the call's `out` values are clean for them.
    public IReadOnlyCollection<string> SanitizesKeyCall(IMethodSymbol method, ITypeSymbol? receiverType, IOperation key) =>
        !HasKeyCalls ? Array.Empty<string>() : ExpandArray(KeyRules(_keySanitizers.Match(method, Access.Call), key, receiverType));

    private static IReadOnlyCollection<string> KeyRules((string Rule, KeySanitizer Sanitizer)[] hits, IOperation key, ITypeSymbol? receiverType)
    {
        if (hits.Length == 0) return Array.Empty<string>();
        while (key is IConversionOperation c) key = c.Operand;
        List<string>? rules = null;
        foreach (var (rule, s) in hits)
        {
            if (s.ReceiverType != null && !IsOfType(receiverType, s.ReceiverType)) continue;
            var match = s.Matches != null
                ? key.ConstantValue is { HasValue: true, Value: string text } && s.Matches.IsMatch(text)
                : key switch
                {
                    IFieldReferenceOperation f => f.Field.Name == s.Is!.MemberName && SymbolMatch.MetadataName(f.Field.ContainingType) == s.Is.TypeName,
                    IPropertyReferenceOperation p => SymbolMatch.Matches(s.Is!, p.Property),
                    _ => false,
                };
            if (match) (rules ??= new List<string>()).Add(rule);
        }
        return (IReadOnlyCollection<string>?)rules ?? Array.Empty<string>();
    }

    /// A type that is `name`, derives from it or implements it.
    private static bool IsOfType(ITypeSymbol? type, string name)
    {
        if (type == null) return false;
        for (var t = type; t != null; t = t.BaseType)
            if (SymbolMatch.MetadataName(t) == name) return true;
        return type.AllInterfaces.Any(i => SymbolMatch.MetadataName(i) == name);
    }

    private readonly Dictionary<(string, ISymbol), string?> _messages = new();

    /// The message of the sink of `rule` this member is (`message:`, Task 29), or null.
    public string? MessageFor(string rule, ISymbol member)
    {
        var key = (rule, MemberTable<SinkHit>.Definition(member));
        if (_messages.TryGetValue(key, out var cached)) return cached;
        string? message = null;
        foreach (var access in new[] { Access.Call, Access.Set })
            foreach (var hit in _sinks.Match(member, access))
                if (hit.RuleId == rule && hit.Sink.Message != null) message ??= hit.Sink.Message;
        _messages[key] = message;
        return message;
    }

    /// Whether an argument is a sink's argument: the ordinal of its parameter in the member's definition (an extension
    /// method's `this` is 0) is one of the sink's, that parameter's type one of `param-types` and its name one of
    /// `param-names` when those are given.
    public static bool IsSinkArgument(SinkModel sink, IParameterSymbol definitionParameter) =>
        sink.Args.Contains(definitionParameter.Ordinal)
        && (sink.ParamTypes.Count == 0 || sink.ParamTypes.Contains(SymbolMatch.MetadataName(definitionParameter.Type)))
        && (sink.ParamNames.Count == 0 || sink.ParamNames.Contains(definitionParameter.Name));

    /// Whether a generic method call satisfies every `type-args:` constraint of `sink`.
    public static bool TypeArgsFit(SinkModel sink, IMethodSymbol method)
    {
        if (sink.TypeArgs.Count == 0) return true;
        foreach (var ta in sink.TypeArgs)
            if (ta.Arg >= method.TypeArguments.Length || !IsOfType(method.TypeArguments[ta.Arg], ta.Type)) return false;
        return true;
    }
}

using System.Collections.Immutable;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.FlowAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace Qualor.Taint;

/// A value checked for directory separators (Task 35, lever c; models/README.md, "Guards in project code"): where a
/// search of a string or a span of char for separators found none, the value is one path segment, as Path.GetFileName
/// leaves it, and clean for the rules that sanitizer is a sanitizer of (`..` is such a segment too, the same reach).
///
/// The searches: `IndexOf` and `IndexOfAny` (System.String's, and MemoryExtensions' on a span, `AsSpan()` of the value
/// too) compared with a constant so that the branch admits no index of a match (`>= 0` false, `< 0` true, `== -1`),
/// and `Contains` (`ContainsAny`) false. The separators searched for: the constants '/' and '\', a string constant's
/// characters, Path.DirectorySeparatorChar and AltDirectorySeparatorChar, and Path.GetInvalidFileNameChars() (which holds
/// the platform's separators; GetInvalidPathChars does not), given in place (a char argument, an array or collection
/// expression of them, a string constant). IndexOf and Contains look for one character (a char, or a string constant of
/// one character: a longer one is a substring, which says nothing of each character); a search from a start index or of
/// a count is no check of the whole value.
///
/// Both separators of a platform that has two must be absent (Windows: '\' and '/'; elsewhere '/'): one search may find
/// both, or two searches each one, before a branch where the value is unchanged. Each search records a must-hold fact on
/// the value's local or parameter (a path with no member: an assignment of the variable ends it, a join keeps it only
/// where every predecessor has it), one per separator class, and the value is cleaned where both hold:
/// - Backslash: '\' or Path.DirectorySeparatorChar (Windows' own; elsewhere the slash);
/// - Slash: '/' or Path.AltDirectorySeparatorChar (Windows' other separator, the only one elsewhere).
/// A value with no separator may still be `..`, or on Windows a drive-relative `C:name` (the check names no volume
/// separator; BACKLOG.md `csharp.path-traversal#dotdot-segment`).
internal sealed partial class MethodAnalyzer
{
    /// The separator classes a search looked for (`Volume` searches for `:` / `VolumeSeparatorChar`; `Dot` for `.`).
    [Flags]
    private enum Separators
    {
        None = 0,
        Backslash = 1,
        Slash = 2,
        Dot = 4,
        Volume = 8,
        Both = Backslash | Slash,
    }

    internal static readonly AccessPath PlatformPath =
        new(AccessPath.Platform, ImmutableArray<ISymbol>.Empty, ImmutableArray<ITypeSymbol>.Empty);

    private string[]? _segmentRules;

    /// `IndexOf(...)`/`IndexOfAny(...)` compared with a constant, on the branch with this outcome.
    private void IndexComparison(IBinaryOperation relation, bool outcome, TaintState state, ref TaintState? refined)
    {
        var left = Unwrapped(relation.LeftOperand);
        var right = Unwrapped(relation.RightOperand);
        var kind = relation.OperatorKind;
        IInvocationOperation? call;
        int bound;
        if (left is IInvocationOperation l && right.ConstantValue is { HasValue: true, Value: int r })
        {
            call = l;
            bound = r;
        }
        else if (right is IInvocationOperation rc && left.ConstantValue is { HasValue: true, Value: int lc })
        {
            call = rc;
            bound = lc;
            kind = FlipRelation(kind);
        }
        else
        {
            return;
        }
        if (!NoMatch(kind, bound, outcome) || SeparatorSearch(call, "IndexOf", "IndexOfAny") is not { } search) return;
        SeparatorsAbsent(search.Value, search.Found, state, ref refined);
    }

    private static BinaryOperatorKind FlipRelation(BinaryOperatorKind k) => k switch
    {
        BinaryOperatorKind.LessThan => BinaryOperatorKind.GreaterThan,
        BinaryOperatorKind.LessThanOrEqual => BinaryOperatorKind.GreaterThanOrEqual,
        BinaryOperatorKind.GreaterThan => BinaryOperatorKind.LessThan,
        BinaryOperatorKind.GreaterThanOrEqual => BinaryOperatorKind.LessThanOrEqual,
        _ => k,
    };

    private static bool? EvalRelation(BinaryOperatorKind kind, long value, int bound) => kind switch
    {
        BinaryOperatorKind.LessThan => value < bound,
        BinaryOperatorKind.LessThanOrEqual => value <= bound,
        BinaryOperatorKind.GreaterThan => value > bound,
        BinaryOperatorKind.GreaterThanOrEqual => value >= bound,
        BinaryOperatorKind.Equals => value == bound,
        BinaryOperatorKind.NotEquals => value != bound,
        _ => null,
    };

    /// Whether `index kind bound` having `outcome` admits no index of a match (every index >= 0 gives the other outcome):
    /// the search found nothing (-1).
    private static bool NoMatch(BinaryOperatorKind kind, int bound, bool outcome)
    {
        // The comparisons are intervals or (in)equalities: these points decide them for every index >= 0.
        foreach (var i in new long[] { 0, Math.Max(bound - 1L, 0), Math.Max(bound, 0), Math.Max(bound + 1L, 0), int.MaxValue })
        {
            if (EvalRelation(kind, i, bound) is not { } holds || holds == outcome) return false;
        }
        return true;
    }

    /// Whether `length kind bound` having `outcome` holds only for `length == 0` (every `length >= 1` gives `!outcome`).
    private static bool OnlyZeroLength(BinaryOperatorKind kind, int bound, bool outcome)
    {
        if (EvalRelation(kind, 0, bound) != outcome) return false;
        foreach (var i in new long[] { 1, Math.Max(bound - 1L, 1), Math.Max(bound, 1), Math.Max(bound + 1L, 1), int.MaxValue })
        {
            if (EvalRelation(kind, i, bound) is not { } holds || holds == outcome) return false;
        }
        return true;
    }

    /// `x.Contains(c)` (ContainsAny) false: x holds none of what it looked for.
    private void ContainsCheck(IInvocationOperation call, bool outcome, TaintState state, ref TaintState? refined)
    {
        if (outcome || SeparatorSearch(call, "Contains", "ContainsAny") is not { } search) return;
        SeparatorsAbsent(search.Value, search.Found, state, ref refined);
    }

    /// A search of System.String or MemoryExtensions named one of `names`: the value searched and the separators looked
    /// for; null when it is none or looks for no separator.
    private static (IOperation Value, Separators Found)? SeparatorSearch(IInvocationOperation call, string name, string anyName)
    {
        var method = call.TargetMethod;
        if (method.Name != name && method.Name != anyName) return null;
        var type = method.ContainingType;
        IOperation? value;
        IEnumerable<IOperation> sought;
        if (type?.SpecialType == SpecialType.System_String && !method.IsStatic && call.Instance != null)
        {
            value = call.Instance;
            sought = call.Arguments.Select(a => a.Value);
        }
        else if (type != null && SymbolMatch.MetadataName(type) == "System.MemoryExtensions" && method.IsStatic && call.Arguments.Length >= 2)
        {
            value = SpanOf(call.Arguments[0].Value);
            sought = call.Arguments.Skip(1).Select(a => a.Value);
        }
        else
        {
            return null;
        }
        if (value == null) return null;
        // IndexOf and Contains look for one character or a substring; IndexOfAny and ContainsAny for any of a set.
        var any = method.Name == anyName;
        // A comparison given must be ordinal (review I1): a culture's comparison treats a separator followed by a
        // combining mark as one text element and does not find it. string.IndexOf(string) without one compares by the
        // current culture; Contains(string), the char overloads, IndexOfAny and the span searches without one are
        // ordinal.
        var comparison = call.Arguments.Select(a => Unwrapped(a.Value)).FirstOrDefault(IsStringComparison);
        if (comparison != null && comparison.ConstantValue is not { HasValue: true, Value: (int)StringComparison.Ordinal or (int)StringComparison.OrdinalIgnoreCase })
            return null;
        if (comparison == null && method.Name == "IndexOf" && type?.SpecialType == SpecialType.System_String
            && method.Parameters.Length > 0 && method.Parameters[0].Type.SpecialType == SpecialType.System_String)
            return null;
        var found = Separators.None;
        foreach (var s in sought)
        {
            var soughtType = Unwrapped(s).Type;
            if (IsStringComparison(Unwrapped(s))) continue;
            if (soughtType is { TypeKind: TypeKind.Enum }) return null;
            // A start index or a count searches part of the value only.
            if (soughtType is { SpecialType: >= SpecialType.System_SByte and <= SpecialType.System_UInt64 }) return null;
            // A substring of more than one character says nothing of each of them.
            if (!any && Unwrapped(s).ConstantValue is { HasValue: true, Value: string { Length: not 1 } }) return null;
            if (!any && soughtType?.SpecialType != SpecialType.System_Char && Unwrapped(s).ConstantValue is not { HasValue: true, Value: string }) return null;
            found |= SoughtSeparators(s);
        }
        return found == Separators.None ? null : (value, found);
    }

    private static bool IsStringComparison(IOperation op) =>
        op.Type is INamedTypeSymbol { TypeKind: TypeKind.Enum } e && SymbolMatch.MetadataName(e) == "System.StringComparison";

    /// The string a span searched was made of (`x.AsSpan()`, an implicit conversion of x), or null.
    private static IOperation? SpanOf(IOperation op)
    {
        op = Unwrapped(op);
        if (op is IInvocationOperation { TargetMethod: { Name: "AsSpan", IsStatic: true } asSpan, Arguments.Length: 1 } call
            && SymbolMatch.MetadataName(asSpan.ContainingType) == "System.MemoryExtensions")
            op = Unwrapped(call.Arguments[0].Value);
        return op.Type?.SpecialType == SpecialType.System_String ? op : null;
    }

    /// The separator classes a sought value names: a char or string constant, a separator field of Path,
    /// Path.GetInvalidFileNameChars(), an array or collection expression of such chars.
    private static Separators SoughtSeparators(IOperation op)
    {
        op = Unwrapped(op);
        if (op.ConstantValue is { HasValue: true, Value: char c }) return Of(c);
        if (op.ConstantValue is { HasValue: true, Value: string s })
        {
            var found = Separators.None;
            foreach (var ch in s) found |= Of(ch);
            return found;
        }
        switch (op)
        {
            case IFieldReferenceOperation { Field: { Name: "DirectorySeparatorChar" or "AltDirectorySeparatorChar" } field } when IsPath(field.ContainingType):
                return field.Name == "DirectorySeparatorChar" ? Separators.Backslash : Separators.Slash;
            case IFieldReferenceOperation { Field: { Name: "VolumeSeparatorChar" } field } when IsPath(field.ContainingType):
                return Separators.Volume;
            case IInvocationOperation { TargetMethod: { Name: "GetInvalidFileNameChars", IsStatic: true } m, Arguments.Length: 0 } when IsPath(m.ContainingType):
                return Separators.Both | Separators.Volume;
            case IArrayCreationOperation { Initializer: { } initializer }:
                return Elements(initializer.ElementValues);
            case ICollectionExpressionOperation collection:
                return Elements(collection.Elements);
            default:
                return Separators.None;
        }

        static Separators Of(char ch) => ch switch
        {
            '\\' => Separators.Backslash,
            '/' => Separators.Slash,
            '.' => Separators.Dot,
            ':' => Separators.Volume,
            _ => Separators.None,
        };

        static Separators Elements(ImmutableArray<IOperation> elements)
        {
            var found = Separators.None;
            foreach (var e in elements) found |= SoughtSeparators(e);
            return found;
        }

        static bool IsPath(INamedTypeSymbol? type) => type != null && SymbolMatch.MetadataName(type) == "System.IO.Path";
    }

    /// On this branch `value` (a local or parameter) holds none of `found`: record it; where both separator classes are
    /// known absent, the value is a single segment; where volume separator (`:`) is excluded (or running POSIX-only),
    /// clean `VolumeRules`; where dots (or `"."` and `".."`) are excluded, clean directory sinks.
    private void SeparatorsAbsent(IOperation value, Separators found, TaintState state, ref TaintState? refined)
    {
        var checks = PathChecks.None;
        if ((found & Separators.Backslash) != 0) checks |= PathChecks.NoBackslash;
        if ((found & Separators.Slash) != 0) checks |= PathChecks.NoSlash;
        if ((found & Separators.Dot) != 0) checks |= PathChecks.NoDot | PathChecks.NoDotDot;
        if ((found & Separators.Volume) != 0) checks |= PathChecks.NoVolume;
        RecordPathChecks(value, checks, state, ref refined);
    }

    /// Records `checks` on `value` (a local, parameter, or guardable member path) and applies any segment, volume, or
    /// dot-dot cleaning whose required checks now all hold on this branch.
    private void RecordPathChecks(IOperation value, PathChecks checks, TaintState state, ref TaintState? refined)
    {
        if (checks == PathChecks.None || TargetPath(value) is not { } path) return;
        var currentState = refined ?? state;
        var current = currentState.Fact(path)?.Checks ?? PathChecks.None;
        var combined = current | checks;
        if (combined != current)
        {
            refined ??= state.Clone();
            refined.AddFact(new MemberFact(path, false, ImmutableHashSet<string>.Empty, ImmutableHashSet<IOperation>.Empty) { Checks = combined });
        }
        var posix = IsPosix(refined ?? state);
        var hasSeparators = (combined & (PathChecks.NoBackslash | PathChecks.NoSlash)) == (PathChecks.NoBackslash | PathChecks.NoSlash)
            || (posix && (combined & PathChecks.NoSlash) != 0);
        if (hasSeparators && SegmentRules() is { Length: > 0 } rules)
            CleanPath(path, rules, state, ref refined);
        if (((combined & PathChecks.NoVolume) != 0 || (hasSeparators && posix))
            && _ctx.Sinks.VolumeRules is { Length: > 0 } volumeRules)
            CleanPath(path, volumeRules, state, ref refined);
        if ((combined & (PathChecks.NoDot | PathChecks.NoDotDot)) == (PathChecks.NoDot | PathChecks.NoDotDot)
            && _ctx.Sinks.DotDotRules is { Length: > 0 } dotDot)
            CleanPath(path, dotDot, state, ref refined);
        if ((combined & PathChecks.UriWholeSafe) == PathChecks.UriWholeSafe
            && _ctx.Sinks.AllowListRules is { Length: > 0 } allowListRules)
            CleanPath(path, allowListRules, state, ref refined);
    }

    private void CleanPath(AccessPath path, IReadOnlyCollection<string> rules, TaintState state, ref TaintState? refined)
    {
        if (rules.Count == 0) return;
        if (path.Members.IsEmpty)
        {
            var current = (refined ?? state).Get(path.Root);
            if (!current.Any) return;
            refined ??= state.Clone();
            refined.Set(path.Root, current.CleanedFor(rules));
            return;
        }
        refined ??= state.Clone();
        refined.AddFact(new MemberFact(path, false, rules.ToImmutableHashSet(), ImmutableHashSet<IOperation>.Empty));
    }

    private static bool IsPosix(TaintState? state) =>
        state != null && state.HasFacts && ((state.Fact(PlatformPath)?.Checks ?? PathChecks.None) & PathChecks.PosixOs) != 0;

    private static bool IsWindows(TaintState? state) =>
        state != null && state.HasFacts && ((state.Fact(PlatformPath)?.Checks ?? PathChecks.None) & PathChecks.WindowsOs) != 0;

    private void SetPlatformChecks(PathChecks checks, TaintState state, ref TaintState? refined)
    {
        if (checks == PathChecks.None) return;
        var current = (refined ?? state).Fact(PlatformPath)?.Checks ?? PathChecks.None;
        if ((current & checks) != checks)
        {
            refined ??= state.Clone();
            refined.AddFact(new MemberFact(PlatformPath, false, ImmutableHashSet<string>.Empty, ImmutableHashSet<IOperation>.Empty) { Checks = current | checks });
        }
        if ((checks & PathChecks.PosixOs) == 0) return;
        var currentState = refined ?? state;
        if (!currentState.HasFacts) return;
        var segmentRules = SegmentRules();
        var volumeRules = _ctx.Sinks.VolumeRules;
        foreach (var fact in currentState.Facts)
        {
            if (ReferenceEquals(fact.Path.Root, PlatformPath.Root) || (fact.Checks & PathChecks.NoSlash) == 0) continue;
            if (segmentRules.Length > 0) CleanPath(fact.Path, segmentRules, state, ref refined);
            if (volumeRules.Length > 0) CleanPath(fact.Path, volumeRules, state, ref refined);
        }
    }

    /// Records `WindowsOs` or `PosixOs` on `PlatformPath` when `OperatingSystem.IsWindows()`,
    /// `RuntimeInformation.IsOSPlatform(OSPlatform.Windows)`, or a POSIX check holds on this branch.
    private void PlatformCheckCall(IInvocationOperation call, bool outcome, TaintState state, ref TaintState? refined) =>
        SetPlatformChecks(CallPlatformChecks(call, outcome), state, ref refined);

    private static PathChecks CallPlatformChecks(IInvocationOperation call, bool outcome)
    {
        var method = call.TargetMethod;
        if (!method.IsStatic || method.ContainingType == null) return PathChecks.None;
        var type = SymbolMatch.MetadataName(method.ContainingType);
        switch (type)
        {
            case "System.OperatingSystem":
                if (method.Name == "IsWindows")
                    return outcome ? PathChecks.WindowsOs : PathChecks.PosixOs;
                if (outcome && method.Name is "IsLinux" or "IsMacOS" or "IsFreeBSD" or "IsAndroid" or "IsIOS" or "IsTvOS" or "IsWatchOS" or "IsBrowser" or "IsWasi")
                    return PathChecks.PosixOs;
                if (method.Name == "IsOSPlatform" && call.Arguments.Length >= 1
                    && Unwrapped(call.Arguments[0].Value).ConstantValue is { HasValue: true, Value: string platform })
                {
                    if (string.Equals(platform, "WINDOWS", StringComparison.OrdinalIgnoreCase))
                        return outcome ? PathChecks.WindowsOs : PathChecks.PosixOs;
                    if (outcome && platform.ToUpperInvariant() is "LINUX" or "OSX" or "MACOS" or "FREEBSD" or "ANDROID" or "IOS" or "BROWSER" or "WASI")
                        return PathChecks.PosixOs;
                }
                return PathChecks.None;
            case "System.Runtime.InteropServices.RuntimeInformation" when method.Name == "IsOSPlatform" && call.Arguments.Length >= 1:
                if (Unwrapped(call.Arguments[0].Value) is IPropertyReferenceOperation { Property: { ContainingType: { } pt, Name: { } pName } }
                    && SymbolMatch.MetadataName(pt) == "System.Runtime.InteropServices.OSPlatform")
                {
                    if (pName == "Windows") return outcome ? PathChecks.WindowsOs : PathChecks.PosixOs;
                    if (outcome && pName is "Linux" or "OSX" or "FreeBSD") return PathChecks.PosixOs;
                }
                return PathChecks.None;
            default:
                return PathChecks.None;
        }
    }

    private void PlatformCheckEquality(IOperation left, IOperation right, bool equal, TaintState state, ref TaintState? refined) =>
        SetPlatformChecks(EqualityPlatformChecks(left, right, equal), state, ref refined);

    private static PathChecks EqualityPlatformChecks(IOperation left, IOperation right, bool equal)
    {
        var checks = CheckPair(left, right, equal);
        if (checks == PathChecks.None) checks = CheckPair(right, left, equal);
        return checks;

        static PathChecks CheckPair(IOperation member, IOperation constant, bool eq)
        {
            var m = Unwrapped(member);
            var c = Unwrapped(constant);
            if (!c.ConstantValue.HasValue) return PathChecks.None;
            if (m is IFieldReferenceOperation { Field: { Name: var fieldName, ContainingType: { } ft } }
                && SymbolMatch.MetadataName(ft) == "System.IO.Path" && c.ConstantValue.Value is char ch)
            {
                if (fieldName == "DirectorySeparatorChar")
                {
                    if ((eq && ch == '\\') || (!eq && ch == '/')) return PathChecks.WindowsOs;
                    if ((eq && ch == '/') || (!eq && ch == '\\')) return PathChecks.PosixOs;
                }
                else if (fieldName == "VolumeSeparatorChar")
                {
                    if ((eq && ch == ':') || (!eq && ch == '/')) return PathChecks.WindowsOs;
                    if ((eq && ch == '/') || (!eq && ch == ':')) return PathChecks.PosixOs;
                }
            }
            if (eq && m is IPropertyReferenceOperation { Property: { Name: "Platform", ContainingType: { } et } }
                && SymbolMatch.MetadataName(et) == "System.OperatingSystem" && c.ConstantValue.Value is int pid)
            {
                // System.PlatformID: Win32S=0, Win32Windows=1, Win32NT=2, WinCE=3, Unix=4, MacOSX=6
                if (pid is 0 or 1 or 2 or 3) return PathChecks.WindowsOs;
                if (pid is 4 or 6) return PathChecks.PosixOs;
            }
            return PathChecks.None;
        }
    }

    /// Evaluates what OS platform checks hold when `condition` evaluates to `outcome`.
    private static PathChecks ConditionPlatformChecks(IOperation? condition, bool outcome, int depth = 0)
    {
        if (condition == null || depth > 8) return PathChecks.None;
        condition = Unwrapped(condition);
        return condition switch
        {
            IUnaryOperation { OperatorKind: UnaryOperatorKind.Not } not =>
                ConditionPlatformChecks(not.Operand, !outcome, depth + 1),
            IBinaryOperation { OperatorKind: BinaryOperatorKind.ConditionalAnd } both when outcome =>
                ConditionPlatformChecks(both.LeftOperand, true, depth + 1) | ConditionPlatformChecks(both.RightOperand, true, depth + 1),
            IBinaryOperation { OperatorKind: BinaryOperatorKind.ConditionalOr } either when !outcome =>
                ConditionPlatformChecks(either.LeftOperand, false, depth + 1) | ConditionPlatformChecks(either.RightOperand, false, depth + 1),
            IBinaryOperation { OperatorKind: BinaryOperatorKind.Equals or BinaryOperatorKind.NotEquals } eq
                when BooleanEqualityOutcome(eq, outcome, out var operand) is { } eqOutcome =>
                ConditionPlatformChecks(operand, eqOutcome, depth + 1),
            IBinaryOperation { OperatorKind: BinaryOperatorKind.Equals or BinaryOperatorKind.NotEquals } eq =>
                EqualityPlatformChecks(eq.LeftOperand, eq.RightOperand, (eq.OperatorKind == BinaryOperatorKind.Equals) == outcome),
            IIsPatternOperation pat when BooleanPatternOutcome(pat.Value, pat.Pattern, outcome) is { } patOutcome =>
                ConditionPlatformChecks(pat.Value, patOutcome, depth + 1),
            IInvocationOperation call => CallPlatformChecks(call, outcome),
            _ => PathChecks.None,
        };
    }

    /// `Path.IsPathRooted(x)` being false rejects `"C:name"` drive-relative paths (`NoVolume`).
    private void PathRootedCheck(IInvocationOperation call, bool outcome, TaintState state, ref TaintState? refined)
    {
        if (outcome || call.Arguments.Length != 1) return;
        var m = call.TargetMethod;
        if (!m.IsStatic || m.Name != "IsPathRooted" || m.ContainingType == null || SymbolMatch.MetadataName(m.ContainingType) != "System.IO.Path")
            return;
        var arg = Unwrapped(call.Arguments[0].Value);
        if (SpanOf(arg) is { } spanSource) arg = spanSource;
        RecordPathChecks(arg, PathChecks.NoVolume, state, ref refined);
    }

    private AccessPath? TargetPath(IOperation value)
    {
        var unwrapped = Unwrapped(value);
        if (unwrapped is IFlowCaptureReferenceOperation capture && _captured.TryGetValue(capture.Id, out var list) && list.Count == 1)
            return TargetPath(list[0]);
        var symbol = unwrapped switch
        {
            ILocalReferenceOperation { Local.RefKind: RefKind.None } l => (ISymbol)l.Local,
            IParameterReferenceOperation { Parameter.RefKind: RefKind.None } p => p.Parameter,
            _ => null,
        };
        if (symbol != null)
            return NestedWrites().Contains(symbol) ? null : new AccessPath(symbol, ImmutableArray<ISymbol>.Empty, ImmutableArray<ITypeSymbol>.Empty);
        return PathOf(value) is { } path && CanHold(path) ? path : null;
    }

    /// Records `NoDot` / `NoDotDot` when `x != "."` / `x != ".."` holds.
    private void DotSegmentCheck(IOperation left, IOperation right, TaintState state, ref TaintState? refined)
    {
        if (DotCheckKind(right) is var lc and not PathChecks.None) RecordPathChecks(left, lc, state, ref refined);
        if (DotCheckKind(left) is var rc and not PathChecks.None) RecordPathChecks(right, rc, state, ref refined);

        static PathChecks DotCheckKind(IOperation literal) => Unwrapped(literal).ConstantValue is { HasValue: true, Value: string text }
            ? text switch { "." => PathChecks.NoDot, ".." => PathChecks.NoDotDot, _ => PathChecks.None }
            : PathChecks.None;
    }

    /// The base rules Path.GetFileName is a sanitizer of (a single segment, without synthetic sub-rules).
    private string[] SegmentRules()
    {
        if (_segmentRules != null) return _segmentRules;
        var getFileName = Model()?.Compilation.GetTypeByMetadataName("System.IO.Path")?.GetMembers("GetFileName").OfType<IMethodSymbol>()
            .FirstOrDefault(m => m.Parameters.Length == 1 && m.Parameters[0].Type.SpecialType == SpecialType.System_String);
        return _segmentRules = getFileName == null ? Array.Empty<string>() : _ctx.Sinks.BaseSanitizes(getFileName, Access.Call);
    }

    private static bool IsSystemUri(ITypeSymbol? type) =>
        type != null && SymbolMatch.MetadataName(type) == "System.Uri";

    private bool IsSystemUri(IOperation? value) =>
        value != null && (IsSystemUri(Unwrapped(value).Type) || IsSystemUri(UnwrapCapture(value)?.Type));

    private static bool IsEmptyString(IOperation op)
    {
        op = Unwrapped(op);
        if (op.ConstantValue is { HasValue: true, Value: string s }) return s.Length == 0;
        return op is IFieldReferenceOperation { Field: { IsStatic: true, Name: "Empty", ContainingType.SpecialType: SpecialType.System_String } };
    }

    /// `Uri.Equals` ignores `UserInfo` and `Fragment` (learn.microsoft.com, `System.Uri.Equals`): on a `Uri` checked
    /// against an allow-list or server-built set (`UriEqual`), only components compared by `Uri.Equals` are clean;
    /// `UserInfo` and `Fragment` require empty checks, and `AbsoluteUri` / `OriginalString` require both.
    private static bool IsUriSafeProperty(string name, PathChecks checks)
    {
        if ((checks & PathChecks.UriEqual) == 0) return false;
        return name switch
        {
            "Scheme" or "Host" or "DnsSafeHost" or "IdnHost" or "Authority"
                or "AbsolutePath" or "LocalPath" or "PathAndQuery" or "Query" or "Segments" => true,
            "UserInfo" => (checks & PathChecks.NoUriUserInfo) != 0,
            "Fragment" => (checks & PathChecks.NoUriFragment) != 0,
            "AbsoluteUri" or "OriginalString" => (checks & PathChecks.UriWholeSafe) == PathChecks.UriWholeSafe,
            _ => false,
        };
    }

    /// Whether a `System.Uri` call (`ToString`, `GetLeftPart`, `GetComponents`) reads only URI components established
    /// as safe by `UriEqual` (plus `NoUriUserInfo` / `NoUriFragment` where included).
    private bool IsUriSafeMethodCall(IMethodSymbol method, IOperation instance, Input[] inputs, TaintState state)
    {
        if (!IsSystemUri(method.ContainingType) || method.IsStatic || TargetPath(instance) is not { } uriPath
            || state.Fact(uriPath) is not { Checks: var checks } || (checks & PathChecks.UriEqual) == 0)
            return false;
        switch (method.Name)
        {
            case "ToString" when inputs.Length == 0:
                return (checks & PathChecks.UriWholeSafe) == PathChecks.UriWholeSafe;
            case "GetLeftPart" when inputs.Length == 1 && ConstantInt(inputs[0].Operation) is { } partial:
                return partial switch
                {
                    0 => true, // UriPartial.Scheme (Scheme only; Authority/Path/Query all include UserInfo)
                    1 or 2 or 3 => (checks & PathChecks.NoUriUserInfo) != 0,
                    _ => false,
                };
            case "GetComponents" when inputs.Length == 2 && ConstantInt(inputs[0].Operation) is { } mask:
            {
                const int userInfo = 1 << 1; // UriComponents.UserInfo
                const int fragment = 1 << 6; // UriComponents.Fragment
                const int serializationInfoString = int.MinValue; // UriComponents.SerializationInfoString
                if ((mask & serializationInfoString) != 0)
                    return (checks & PathChecks.UriWholeSafe) == PathChecks.UriWholeSafe;
                return ((mask & userInfo) == 0 || (checks & PathChecks.NoUriUserInfo) != 0)
                    && ((mask & fragment) == 0 || (checks & PathChecks.NoUriFragment) != 0);
            }
            default:
                return false;
        }

        int? ConstantInt(IOperation op) =>
            UnwrapCapture(op)?.ConstantValue is { HasValue: true, Value: int v } ? v : null;
    }

    private PathChecks UriPartFlag(IOperation member, out IOperation? uriInstance)
    {
        uriInstance = null;
        var op = UnwrapCapture(member);
        if (op is IPropertyReferenceOperation { Property: { IsStatic: false, Name: var name, ContainingType: { } type }, Instance: { } inst }
            && IsSystemUri(type))
        {
            if (name == "UserInfo") { uriInstance = inst; return PathChecks.NoUriUserInfo; }
            if (name == "Fragment") { uriInstance = inst; return PathChecks.NoUriFragment; }
        }
        return PathChecks.None;
    }

    private void UriEmptyPartCheck(IOperation expr, TaintState state, ref TaintState? refined)
    {
        if (UriPartFlag(expr, out var uri) is var flag and not PathChecks.None && uri != null)
            RecordPathChecks(uri, flag, state, ref refined);
    }

    private void UriLengthComparison(IBinaryOperation relation, bool outcome, TaintState state, ref TaintState? refined)
    {
        var left = Unwrapped(relation.LeftOperand);
        var right = Unwrapped(relation.RightOperand);
        var kind = relation.OperatorKind;
        IOperation? lenOp;
        int bound;
        if (left is IPropertyReferenceOperation l && right.ConstantValue is { HasValue: true, Value: int r })
        {
            lenOp = l;
            bound = r;
        }
        else if (right is IPropertyReferenceOperation rc && left.ConstantValue is { HasValue: true, Value: int lc })
        {
            lenOp = rc;
            bound = lc;
            kind = FlipRelation(kind);
        }
        else
        {
            return;
        }
        if (lenOp is not IPropertyReferenceOperation { Property: { Name: "Length", ContainingType.SpecialType: SpecialType.System_String }, Instance: { } str })
            return;
        if (!OnlyZeroLength(kind, bound, outcome)) return;
        UriEmptyPartCheck(str, state, ref refined);
    }
}

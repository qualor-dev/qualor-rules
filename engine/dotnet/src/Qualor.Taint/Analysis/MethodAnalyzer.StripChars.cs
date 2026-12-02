using System.Collections.Concurrent;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;

namespace Qualor.Taint;

/// Character-stripping sanitizers (`strip-chars:` in models/csharp/<name>.yml, e.g. `strip-chars: "\r\n"` for
/// `csharp.log-injection`): cleans a call's result for every rule whose required characters are all removed or
/// neutralized with a safe constant replacement.
///
/// Recognises three .NET APIs (learn.microsoft.com: system.string.replace, system.string.replacelineendings,
/// system.text.regularexpressions.regex.replace, substitutions-in-regular-expressions,
/// character-classes-in-regular-expressions):
/// - `string.ReplaceLineEndings(replacementText)` (1-argument overload only; 0-argument inserts Environment.NewLine):
///   removes all seven Unicode line-break sequences (\r, \n, \f, U+0085, U+2028, U+2029) when `replacementText` is a
///   constant (or `string.Empty`) free of the required characters. Deferred when chained into an outer `string.Replace`.
/// - Chained `string.Replace(...)` calls (char or single-character string targets, ordinal or omitted comparison,
///   constant or `string.Empty`/`null` replacements, optionally starting from a 1-arg `ReplaceLineEndings`): deferred to
///   the outermost `string.Replace` call of the chain and replayed in execution order, adding each replaced single
///   character and removing any character introduced by a later replacement.
/// - `Regex.Replace` (static overloads and 2-argument instance `.Replace(input, replacement)` on inline `new Regex`,
///   `static readonly` fields in types without a static constructor, single-assignment locals, and `[GeneratedRegex]`
///   methods): requires a constant replacement free of the required characters and of `$` substitution sequences (except
///   literal `$$`), and an anchor-free, lookaround-free, backreference-free pattern that unconditionally matches and
///   removes every required character.
internal sealed partial class MethodAnalyzer
{
    private const string LineEndingChars = "\r\n\f\u0085\u2028\u2029";

    private static readonly ConcurrentDictionary<(string Pattern, RegexOptions Options, string Chars), bool> RegexStripsCache = new();

    private IReadOnlyCollection<string> SanitizesByStripping(IOperation call, IMethodSymbol method, IOperation? instance)
    {
        var type = method.ContainingType;
        if (type == null) return Array.Empty<string>();

        if (type.SpecialType == SpecialType.System_String)
        {
            if (method.Name == "ReplaceLineEndings" && !method.IsStatic && method.Parameters.Length == 1 && call is IInvocationOperation lineInv)
                return IsReceiverOfStringReplace(lineInv) ? Array.Empty<string>() : SanitizeReplaceLineEndings(lineInv);
            if (method.Name == "Replace" && !method.IsStatic && call is IInvocationOperation replaceInv)
                return IsReceiverOfStringReplace(replaceInv) ? Array.Empty<string>() : SanitizeStringReplaceChain(replaceInv);
            return Array.Empty<string>();
        }

        if (method.Name == "Replace" && SymbolMatch.MetadataName(type) == "System.Text.RegularExpressions.Regex" && call is IInvocationOperation regexInv)
            return SanitizeRegexReplace(regexInv, method, instance);

        return Array.Empty<string>();
    }

    /// Defers cleaning intermediate links of a `string.Replace` / `string.ReplaceLineEndings` chain to the outermost
    /// call so any later step re-introducing stripped characters (including 0-arg or unsafe `ReplaceLineEndings`) is
    /// evaluated on the full chain.
    private static bool IsReceiverOfStringReplace(IOperation op)
    {
        var cur = op;
        var parent = cur.Parent;
        while (parent is IParenthesizedOperation or IConversionOperation { IsImplicit: true })
        {
            cur = parent;
            parent = cur.Parent;
        }
        return parent is IInvocationOperation outer
            && !outer.TargetMethod.IsStatic
            && outer.TargetMethod.Name is "Replace" or "ReplaceLineEndings"
            && outer.TargetMethod.ContainingType?.SpecialType == SpecialType.System_String
            && ReferenceEquals(outer.Instance, cur);
    }

    private static IOperation? UnwrapChainReceiver(IOperation? op)
    {
        while (op != null)
        {
            if (op is IConversionOperation { IsImplicit: true, Operand: { } convInner }) op = convInner;
            else if (op is IParenthesizedOperation { Operand: { } parenInner }) op = parenInner;
            else break;
        }
        return op;
    }

    private IReadOnlyCollection<string> SanitizeReplaceLineEndings(IInvocationOperation invocation)
    {
        if (invocation.Arguments.Length != 1 || TryConstantString(invocation.Arguments[0].Value, allowNullAsEmpty: false) is not { } repl)
            return Array.Empty<string>();
        List<string>? rules = null;
        foreach (var (rule, chars) in _ctx.Sinks.StripCharSanitizers)
        {
            if (chars.All(c => LineEndingChars.IndexOf(c) >= 0 && repl.IndexOf(c) < 0))
                (rules ??= new List<string>()).Add(rule);
        }
        return (IReadOnlyCollection<string>?)rules ?? Array.Empty<string>();
    }

    private IReadOnlyCollection<string> SanitizeStringReplaceChain(IInvocationOperation outermost)
    {
        var chain = new List<IInvocationOperation>();
        IOperation? cur = outermost;
        while (cur is IInvocationOperation inv
            && !inv.TargetMethod.IsStatic
            && inv.TargetMethod.Name == "Replace"
            && inv.TargetMethod.ContainingType?.SpecialType == SpecialType.System_String)
        {
            chain.Add(inv);
            cur = UnwrapChainReceiver(inv.Instance);
        }
        if (chain.Count == 0) return Array.Empty<string>();

        var absent = new HashSet<char>();
        // Seed `absent` when the chain starts with 1-arg `string.ReplaceLineEndings(repl)`.
        if (cur is IInvocationOperation lineInv
            && !lineInv.TargetMethod.IsStatic
            && lineInv.TargetMethod.Name == "ReplaceLineEndings"
            && lineInv.TargetMethod.ContainingType?.SpecialType == SpecialType.System_String
            && lineInv.TargetMethod.Parameters.Length == 1
            && lineInv.Arguments.Length == 1
            && TryConstantString(lineInv.Arguments[0].Value, allowNullAsEmpty: false) is { } lineRepl)
        {
            foreach (var c in LineEndingChars)
                if (lineRepl.IndexOf(c) < 0) absent.Add(c);
        }

        for (var i = chain.Count - 1; i >= 0; i--)
        {
            var step = chain[i];
            if (!IsOrdinalStringReplace(step))
            {
                absent.Clear();
                continue;
            }
            IOperation? oldOp = null;
            IOperation? newOp = null;
            foreach (var arg in step.Arguments)
            {
                if (arg.Parameter?.Ordinal == 0) oldOp = arg.Value;
                else if (arg.Parameter?.Ordinal == 1) newOp = arg.Value;
            }
            if (oldOp == null || newOp == null)
            {
                absent.Clear();
                continue;
            }
            var repl = TryConstantStringOrChar(newOp, allowNullAsEmpty: true);
            if (repl == null)
            {
                absent.Clear();
                continue;
            }
            if (TrySingleChar(oldOp) is { } removed) absent.Add(removed);
            foreach (var ch in repl) absent.Remove(ch);
        }

        if (absent.Count == 0) return Array.Empty<string>();
        List<string>? rules = null;
        foreach (var (rule, chars) in _ctx.Sinks.StripCharSanitizers)
        {
            if (chars.All(absent.Contains))
                (rules ??= new List<string>()).Add(rule);
        }
        return (IReadOnlyCollection<string>?)rules ?? Array.Empty<string>();
    }

    private static bool IsOrdinalStringReplace(IInvocationOperation step)
    {
        foreach (var arg in step.Arguments)
        {
            var paramType = arg.Parameter?.Type;
            if (paramType == null) continue;
            var meta = SymbolMatch.MetadataName(paramType);
            if (meta == "System.StringComparison")
            {
                var v = Unwrapped(arg.Value).ConstantValue;
                if (v is not { HasValue: true, Value: (int)StringComparison.Ordinal or (int)StringComparison.OrdinalIgnoreCase })
                    return false;
            }
            else if (meta == "System.Globalization.CultureInfo")
            {
                return false;
            }
        }
        return true;
    }

    private IReadOnlyCollection<string> SanitizeRegexReplace(IInvocationOperation invocation, IMethodSymbol method, IOperation? instance)
    {
        IOperation? replOp = null;
        IOperation? patOp = null;
        IOperation? optOp = null;
        foreach (var arg in invocation.Arguments)
        {
            switch (arg.Parameter?.Name)
            {
                case "replacement":
                    if (arg.Parameter.Type.SpecialType != SpecialType.System_String) return Array.Empty<string>();
                    replOp = arg.Value;
                    break;
                case "pattern":
                    patOp = arg.Value;
                    break;
                case "options":
                    optOp = arg.Value;
                    break;
            }
        }
        if (replOp == null) return Array.Empty<string>();
        var replacement = TryConstantString(replOp, allowNullAsEmpty: false);
        if (replacement == null || HasRegexSubstitution(replacement)) return Array.Empty<string>();

        string? pattern;
        var options = RegexOptions.None;
        if (method.IsStatic)
        {
            if (patOp == null) return Array.Empty<string>();
            pattern = TryConstantString(patOp, allowNullAsEmpty: false);
            if (optOp != null && !TryRegexOptions(optOp, out options)) return Array.Empty<string>();
        }
        else
        {
            // Instance overloads with count or startat only replace a subset of matches.
            if (method.Parameters.Length != 2 || instance == null) return Array.Empty<string>();
            if (!TryResolveRegexInstance(instance, out pattern, out options)) return Array.Empty<string>();
        }

        if (string.IsNullOrEmpty(pattern)) return Array.Empty<string>();

        List<string>? rules = null;
        foreach (var (rule, chars) in _ctx.Sinks.StripCharSanitizers)
        {
            if (chars.Any(c => replacement.IndexOf(c) >= 0)) continue;
            if (RegexStripsAll(pattern, options, chars))
                (rules ??= new List<string>()).Add(rule);
        }
        return (IReadOnlyCollection<string>?)rules ?? Array.Empty<string>();
    }

    private bool TryResolveRegexInstance(IOperation instance, out string? pattern, out RegexOptions options)
    {
        pattern = null;
        options = RegexOptions.None;
        var op = Unwrapped(instance);
        switch (op)
        {
            case IObjectCreationOperation created:
                return TryExtractRegexCreation(created, out pattern, out options);
            case ILocalReferenceOperation local:
            {
                var assigned = Assignments(local.Local);
                if (assigned is not { Count: 1 } || NestedWrites().Contains(local.Local)) return false;
                return Unwrapped(assigned[0]) is IObjectCreationOperation created
                    && TryExtractRegexCreation(created, out pattern, out options);
            }
            // Only `static readonly` fields in types without a static constructor (matches KeyedStores.NamedConstant):
            // an instance readonly field can be overwritten by any constructor, and a static readonly field by a static constructor.
            case IFieldReferenceOperation { Field: { IsStatic: true, IsReadOnly: true } field }:
                return TryExtractRegexField(field, out pattern, out options);
            case IInvocationOperation inv:
                return TryExtractGeneratedRegex(inv.TargetMethod, out pattern, out options);
            default:
                return false;
        }
    }

    private static bool TryExtractRegexCreation(IObjectCreationOperation creation, out string? pattern, out RegexOptions options)
    {
        pattern = null;
        options = RegexOptions.None;
        if (creation.Type == null || SymbolMatch.MetadataName(creation.Type) != "System.Text.RegularExpressions.Regex")
            return false;
        IOperation? patOp = null;
        IOperation? optOp = null;
        foreach (var arg in creation.Arguments)
        {
            if (arg.Parameter?.Name == "pattern") patOp = arg.Value;
            else if (arg.Parameter?.Name == "options") optOp = arg.Value;
        }
        if (patOp == null) return false;
        pattern = TryConstantString(patOp, allowNullAsEmpty: false);
        if (pattern == null) return false;
        if (optOp != null && !TryRegexOptions(optOp, out options)) return false;
        return true;
    }

    private bool TryExtractRegexField(IFieldSymbol field, out string? pattern, out RegexOptions options)
    {
        pattern = null;
        options = RegexOptions.None;
        if (!field.IsStatic || !field.IsReadOnly || field.DeclaringSyntaxReferences.Length != 1) return false;
        if (field.ContainingType is { } containing && containing.StaticConstructors.Any(c => !c.IsImplicitlyDeclared)) return false;
        var compilation = Model()?.Compilation;
        if (compilation == null) return false;
        if (field.DeclaringSyntaxReferences[0].GetSyntax() is not VariableDeclaratorSyntax { Initializer.Value: { } init }) return false;
        if (!compilation.ContainsSyntaxTree(init.SyntaxTree)) return false;
        if (compilation.GetSemanticModel(init.SyntaxTree).GetOperation(init) is not { } rawOp) return false;
        return Unwrapped(rawOp) is IObjectCreationOperation created
            && TryExtractRegexCreation(created, out pattern, out options);
    }

    private static bool TryExtractGeneratedRegex(IMethodSymbol method, out string? pattern, out RegexOptions options)
    {
        pattern = null;
        options = RegexOptions.None;
        foreach (var attr in method.GetAttributes())
        {
            if (attr.AttributeClass == null
                || SymbolMatch.MetadataName(attr.AttributeClass) != "System.Text.RegularExpressions.GeneratedRegexAttribute")
                continue;
            if (attr.ConstructorArguments.Length == 0 || attr.ConstructorArguments[0].Value is not string p)
                return false;
            pattern = p;
            if (attr.ConstructorArguments.Length >= 2
                && attr.ConstructorArguments[1].Type is { } optType
                && SymbolMatch.MetadataName(optType) == "System.Text.RegularExpressions.RegexOptions"
                && attr.ConstructorArguments[1].Value is int bits)
            {
                options = (RegexOptions)bits;
            }
            return true;
        }
        return false;
    }

    private static bool TryRegexOptions(IOperation op, out RegexOptions options)
    {
        options = RegexOptions.None;
        var val = Unwrapped(op).ConstantValue;
        if (val is not { HasValue: true, Value: int bits }) return false;
        options = (RegexOptions)bits;
        return true;
    }

    /// Per Microsoft docs (substitutions-in-regular-expressions): in Regex.Replace, every `$` sequence except `$$`
    /// (literal `$`) substitutes matched text or input context ($0, $&, $1, ${name}, $`, $', $+, $_).
    private static bool HasRegexSubstitution(string replacement)
    {
        for (var i = 0; i < replacement.Length; i++)
        {
            if (replacement[i] != '$') continue;
            if (i + 1 < replacement.Length && replacement[i + 1] == '$')
            {
                i++;
                continue;
            }
            return true;
        }
        return false;
    }

    private static bool RegexStripsAll(string pattern, RegexOptions options, string chars) =>
        RegexStripsCache.GetOrAdd((pattern, options, chars), static key => ComputeRegexStripsAll(key.Pattern, key.Options, key.Chars));

    private static bool ComputeRegexStripsAll(string pattern, RegexOptions options, string chars)
    {
        if ((options & RegexOptions.IgnorePatternWhitespace) != 0) return false;
        if (HasContextDependentConstruct(pattern)) return false;
        Regex rx;
        try
        {
            // Strip Compiled so untrusted patterns never emit dynamic IL, and RightToLeft for single-char probing.
            rx = new Regex(pattern, options & ~(RegexOptions.RightToLeft | RegexOptions.Compiled), TimeSpan.FromSeconds(1));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or RegexMatchTimeoutException)
        {
            return false;
        }
        try
        {
            foreach (var c in chars)
            {
                var single = c.ToString();
                var m = rx.Match(single);
                if (!m.Success || m.Index != 0 || m.Length != 1) return false;
                if (rx.Replace("a" + single + "b", "").IndexOf(c) >= 0) return false;
                if (rx.Replace("0" + single + "0", "").IndexOf(c) >= 0) return false;
                if (rx.Replace("\t" + single + " ", "").IndexOf(c) >= 0) return false;
                if (rx.Replace(single + single, "").IndexOf(c) >= 0) return false;
            }
        }
        catch (Exception ex) when (ex is NotSupportedException or RegexMatchTimeoutException)
        {
            return false;
        }
        return true;
    }

    /// Rejects anchors, lookarounds, backreferences, conditionals, and inline free-spacing mode (`(?x)`), so a
    /// pattern that matches a single character unconditionally removes it in every surrounding context.
    private static bool HasContextDependentConstruct(string p)
    {
        var i = 0;
        while (i < p.Length)
        {
            var c = p[i];
            switch (c)
            {
                case '\\':
                {
                    if (i + 1 >= p.Length) return true;
                    var d = p[i + 1];
                    if ("AZzbBGk<'123456789".IndexOf(d) >= 0) return true;
                    if (d is 'p' or 'P')
                    {
                        var end = p.IndexOf('}', i + 2);
                        if (end < 0) return true;
                        i = end + 1;
                    }
                    else if (d == 'x') i += 4;
                    else if (d == 'u') i += 6;
                    else if (d == 'c') i += 3;
                    else i += 2;
                    break;
                }
                case '[':
                {
                    var end = SkipCharClass(p, i);
                    if (end < 0) return true;
                    i = end + 1;
                    break;
                }
                case '^' or '$':
                    return true;
                case '(':
                {
                    if (i + 1 < p.Length && p[i + 1] == '?')
                    {
                        if (i + 2 >= p.Length) return true;
                        var e = p[i + 2];
                        if (e is '=' or '!' or '(') return true;
                        if (e == '<' && i + 3 < p.Length && p[i + 3] is '=' or '!') return true;
                        if (e == '#')
                        {
                            var end = p.IndexOf(')', i + 3);
                            if (end < 0) return true;
                            i = end + 1;
                            break;
                        }
                        if (e is ':' or '>')
                        {
                            i += 3;
                            break;
                        }
                        if (e is '<' or '\'')
                        {
                            var close = e == '<' ? '>' : '\'';
                            var end = p.IndexOf(close, i + 3);
                            if (end < 0) return true;
                            i = end + 1;
                            break;
                        }
                        var j = i + 2;
                        var on = true;
                        while (j < p.Length && "imnsx-".IndexOf(p[j]) >= 0)
                        {
                            if (p[j] == '-') on = false;
                            else if (p[j] == 'x' && on) return true;
                            j++;
                        }
                        if (j >= p.Length || p[j] is not (':' or ')')) return true;
                        i = j + 1;
                        break;
                    }
                    i++;
                    break;
                }
                default:
                    i++;
                    break;
            }
        }
        return false;
    }

    private enum CharClassState { Start, AfterAtom, PendingMinus, AfterRange, SubtractionOnly }

    /// Advances past a .NET character class starting at `start` (`[`), returning the index of its closing `]` or -1 if
    /// malformed. Tracks literal `-` at the start of the class (`[-[a]`) and `-` ending a range (`[!--[a]`) separately
    /// from character-class subtraction (`-[...]`), which in .NET must be immediately followed by the enclosing `]`.
    private static int SkipCharClass(string p, int start)
    {
        var j = start + 1;
        if (j < p.Length && p[j] == '^') j++;
        var state = CharClassState.Start;
        while (j < p.Length)
        {
            var ch = p[j];
            if (ch == ']' && state != CharClassState.Start) return j;

            if (ch == '[' && state is CharClassState.PendingMinus or CharClassState.SubtractionOnly)
            {
                var inner = SkipCharClass(p, j);
                return inner >= 0 && inner + 1 < p.Length && p[inner + 1] == ']' ? inner + 1 : -1;
            }

            if (ch == '-' && state == CharClassState.AfterAtom)
            {
                state = CharClassState.PendingMinus;
                j++;
                continue;
            }
            if (ch == '-' && state == CharClassState.AfterRange)
            {
                state = CharClassState.SubtractionOnly;
                j++;
                continue;
            }

            bool isShorthand = false;
            if (ch == '\\')
            {
                if (j + 1 >= p.Length) return -1;
                var d = p[j + 1];
                if (d is 'p' or 'P')
                {
                    var end = p.IndexOf('}', j + 2);
                    if (end < 0) return -1;
                    j = end + 1;
                    isShorthand = true;
                }
                else if (d == 'c')
                {
                    if (j + 2 >= p.Length) return -1;
                    j += 3;
                }
                else if (d is 'd' or 'D' or 'w' or 'W' or 's' or 'S')
                {
                    j += 2;
                    isShorthand = true;
                }
                else
                {
                    j += 2;
                }
            }
            else
            {
                j++;
            }

            state = state == CharClassState.PendingMinus || isShorthand
                ? CharClassState.AfterRange
                : CharClassState.AfterAtom;
        }
        return -1;
    }

    private static string? TryConstantString(IOperation op, bool allowNullAsEmpty)
    {
        op = Unwrapped(op);
        if (op.ConstantValue is { HasValue: true, Value: string s }) return s;
        if (allowNullAsEmpty && op.ConstantValue is { HasValue: true, Value: null }) return "";
        if (op is IFieldReferenceOperation { Field: { Name: "Empty", ContainingType.SpecialType: SpecialType.System_String } })
            return "";
        return null;
    }

    private static string? TryConstantStringOrChar(IOperation op, bool allowNullAsEmpty)
    {
        op = Unwrapped(op);
        if (op.ConstantValue is { HasValue: true, Value: char c }) return c.ToString();
        return TryConstantString(op, allowNullAsEmpty);
    }

    private static char? TrySingleChar(IOperation op)
    {
        op = Unwrapped(op);
        if (op.ConstantValue is { HasValue: true, Value: char c }) return c;
        if (op.ConstantValue is { HasValue: true, Value: string { Length: 1 } s }) return s[0];
        return null;
    }
}

using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.Operations;

namespace Qualor.Taint;

/// What a conditional sink's conditions say at one site: not a sink, the whole sink argument, or some of its elements
/// (operations of the original operation tree, which the analysis evaluates in its state).
internal readonly record struct SinkDecision(bool Holds, IReadOnlyList<IOperation>? Elements)
{
    public static readonly SinkDecision No = new(false, null);
    public static readonly SinkDecision Whole = new(true, null);
}

/// The conditions of conditional sinks (models/README.md, `when:`). They are read on the original operation tree of
/// the body that holds the site (the CFG rewrites initializers into flow captures), flow-insensitively: a property
/// set anywhere in the body, before or after the sink, counts, and a local's constant values are all the constants
/// assigned to it in the body. The facts of a body are computed once, when a tainted value first reaches one of its
/// conditional sinks.
internal sealed class SinkConditions
{
    private readonly Dictionary<SyntaxNode, BodyFacts> _facts = new();

    /// Checks `sink`'s conditions at `site` (a CFG invocation or object creation with the sink argument at
    /// `ordinal`, or a property assignment, ordinal −1).
    /// `model` is the semantic model of the body's original tree (the CFG's own operations carry none).
    public SinkDecision Check(SinkModel sink, IOperation site, int ordinal, SemanticModel? model)
    {
        model ??= site.SemanticModel;
        if (model == null) return SinkDecision.No;
        var original = sink.Member.Kind == MemberKind.PropertySet
            ? Original<IAssignmentOperation>(site, model)
            : (IOperation?)Original<IInvocationOperation>(site, model) ?? Original<IObjectCreationOperation>(site, model);
        if (original == null) return SinkDecision.No;
        var facts = Facts(original);

        IOperation? argument;
        string? self;
        IOperation? receiver = null;
        switch (original)
        {
            case IAssignmentOperation assignment:
                argument = assignment.Value;
                receiver = (Unwrap(assignment.Target) as IPropertyReferenceOperation)?.Instance;
                self = receiver != null ? facts.Key(receiver) : null;
                break;
            case IInvocationOperation invocation:
                argument = ArgumentValue(invocation, ordinal);
                receiver = invocation.Instance ?? (invocation.TargetMethod.IsExtensionMethod ? ArgumentValue(invocation, 0) : null);
                self = facts.Key(receiver);
                break;
            default:
                argument = ArgumentValue(original, ordinal);
                self = facts.Key(original);
                break;
        }
        if (argument == null) return SinkDecision.No;

        // A receiver condition first: it moves the object of the property conditions to the receiver's owner.
        foreach (var c in sink.When.Where(c => c.Kind == SinkConditionKind.Receiver))
        {
            // A receiver held in a local assigned once in the body (`var input = p.StandardInput;`, `using (var input =
            // p.StandardInput)`) is the property it was assigned (fix round 1 of Task 29, M3).
            var held = Unwrap(receiver);
            if (held is ILocalReferenceOperation local && facts.LocalValues(local.Local) is [var only]) held = Unwrap(only);
            if (BodyFacts.Initialized(held) is not IPropertyReferenceOperation property || !SymbolMatch.Matches(c.Member!, property.Property))
                return SinkDecision.No;
            self = facts.Key(property.Instance);
        }

        IReadOnlyList<IOperation>? elements = null;
        foreach (var c in sink.When)
        {
            switch (c.Kind)
            {
                case SinkConditionKind.Argument:
                    if (ArgumentValue(original, c.Arg) is not { } other) return SinkDecision.No;
                    if (c.Member != null ? !Reads(other, c.Member)
                        : c.TypeOf != null ? !IsTypeOf(other, c.TypeOf, facts)
                        : !AnyMatch(c.Pattern!, facts.Constants(other))) return SinkDecision.No;
                    break;
                case SinkConditionKind.Property:
                {
                    var key = c.Arg >= 0 ? facts.Key(ArgumentValue(original, c.Arg)) : self;
                    if (key == null)
                    {
                        if (!c.Negated) return SinkDecision.No;
                        break;
                    }
                    // A path (`StartInfo.FileName`): the last name is the property of the object the rest leads to.
                    var dot = c.Property!.LastIndexOf('.');
                    if (dot > 0) key += "." + c.Property[..dot];
                    var propName = c.Property[(dot + 1)..];
                    var values = original is IInvocationOperation
                        ? facts.PropertyConstantsBefore(key, propName, original.Syntax, model) ?? facts.PropertyConstants(key, propName)
                        : facts.PropertyConstants(key, propName);
                    var matches = AnyMatch(c.Pattern!, values);
                    if (matches == c.Negated) return SinkDecision.No;
                    break;
                }
                case SinkConditionKind.LiteralText:
                {
                    if (InPlaceElements(argument) != null) return SinkDecision.No;
                    var fragments = new List<string>();
                    Fragments(argument, fragments, 0);
                    if (fragments.Count > 0 && !fragments.Any(c.Pattern!.IsMatch)) return SinkDecision.No;
                    break;
                }
                case SinkConditionKind.After:
                {
                    if (InPlaceElements(argument) is { } list)
                    {
                        var chosen = new List<IOperation>();
                        for (var k = 0; k < list.Count; k++)
                            if (Follows(c, facts, list, k)) chosen.Add(list[k]);
                        if (chosen.Count == 0) return SinkDecision.No;
                        elements = elements == null ? chosen : elements.Intersect(chosen).ToList();
                        if (elements.Count == 0) return SinkDecision.No;
                    }
                    else if (original is IInvocationOperation { Instance: { } collection } && facts.Key(collection) is { } key)
                    {
                        var added = facts.Adds(key);
                        var k = added.FindIndex(a => a.Syntax == argument.Syntax);
                        if (k < 0 || !Follows(c, facts, added, k)) return SinkDecision.No;
                    }
                    else
                    {
                        return SinkDecision.No;
                    }
                    break;
                }
                case SinkConditionKind.Outside:
                    if (Inside(original.Syntax, c.Member!, c.Until!, model)) return SinkDecision.No;
                    break;
            }
        }
        return elements != null ? new SinkDecision(true, elements) : SinkDecision.Whole;
    }

    /// Whether `site` is in a region opened by a call of `open` and not yet closed by a call of `close` (`outside:`): the
    /// statements before the site's statement in its block, then before each enclosing statement in its block, up to the
    /// body (a lambda or local function is a body of its own). The nearest call of either decides; the calls are
    /// statements of their own (`Open();`, `x = Close();`).
    private static bool Inside(SyntaxNode site, MemberPattern open, MemberPattern close, SemanticModel model)
    {
        for (var node = site; node != null; node = node.Parent)
        {
            if (node is Microsoft.CodeAnalysis.CSharp.Syntax.AnonymousFunctionExpressionSyntax
                or Microsoft.CodeAnalysis.CSharp.Syntax.LocalFunctionStatementSyntax
                or Microsoft.CodeAnalysis.CSharp.Syntax.BaseMethodDeclarationSyntax
                or Microsoft.CodeAnalysis.CSharp.Syntax.AccessorDeclarationSyntax) return false;
            if (node is not Microsoft.CodeAnalysis.CSharp.Syntax.StatementSyntax statement
                || statement.Parent is not Microsoft.CodeAnalysis.CSharp.Syntax.BlockSyntax block) continue;
            for (var k = block.Statements.IndexOf(statement) - 1; k >= 0; k--)
            {
                if (block.Statements[k] is not Microsoft.CodeAnalysis.CSharp.Syntax.ExpressionStatementSyntax expression) continue;
                var call = expression.Expression is Microsoft.CodeAnalysis.CSharp.Syntax.AssignmentExpressionSyntax assignment ? assignment.Right : expression.Expression;
                while (call is Microsoft.CodeAnalysis.CSharp.Syntax.AwaitExpressionSyntax awaited) call = awaited.Expression;
                if (call is not Microsoft.CodeAnalysis.CSharp.Syntax.InvocationExpressionSyntax invocation
                    || model.GetSymbolInfo(invocation).Symbol is not IMethodSymbol method) continue;
                if (SymbolMatch.Matches(close, method)) return false;
                if (SymbolMatch.Matches(open, method)) return true;
            }
        }
        return false;
    }

    /// Whether a value is a read of the field or property `member` (`is:`).
    internal static bool Reads(IOperation value, MemberPattern member) => Unwrap(value) switch
    {
        IFieldReferenceOperation f => f.Field.Name == member.MemberName && SymbolMatch.MetadataName(f.Field.ContainingType) == member.TypeName,
        IPropertyReferenceOperation p => SymbolMatch.Matches(member, p.Property),
        _ => false,
    };

    /// Whether a value is `typeof(U)` (directly or through a local assigned once in the body) where U equals or
    /// derives from `typeName` (`typeof:`).
    private static bool IsTypeOf(IOperation value, string typeName, BodyFacts facts)
    {
        var op = Unwrap(value);
        if (op is ILocalReferenceOperation local && facts.LocalValues(local.Local) is [var only]) op = Unwrap(only);
        if (op is not ITypeOfOperation typeOf) return false;
        for (var t = typeOf.TypeOperand; t != null; t = t.BaseType)
            if (SymbolMatch.MetadataName(t) == typeName) return true;
        return typeOf.TypeOperand.AllInterfaces.Any(i => SymbolMatch.MetadataName(i) == typeName);
    }

    private static bool Follows(SinkCondition c, BodyFacts facts, IReadOnlyList<IOperation> list, int k)
    {
        if (c.Next) return k > 0 && AnyMatch(c.Pattern!, facts.Constants(list[k - 1]));
        for (var j = 0; j < k; j++)
            if (AnyMatch(c.Pattern!, facts.Constants(list[j]))) return true;
        return false;
    }

    private static bool AnyMatch(System.Text.RegularExpressions.Regex pattern, IEnumerable<string> values) => values.Any(pattern.IsMatch);

    private BodyFacts Facts(IOperation original)
    {
        var root = original;
        while (root.Parent != null) root = root.Parent;
        if (!_facts.TryGetValue(root.Syntax, out var facts)) _facts[root.Syntax] = facts = new BodyFacts(root);
        return facts;
    }

    /// The operation of the original (not CFG-rewritten) tree of the same syntax and kind as `cfg`. An implicit
    /// operation (a collection initializer's Add) shares its syntax with the operations it holds; for a complex
    /// element initializer (`{ "$where", expr }`), `model.GetOperation(cfg.Syntax)` is null and the synthetic Add
    /// lives under the enclosing initializer operation.
    private static T? Original<T>(IOperation cfg, SemanticModel model) where T : class, IOperation
    {
        if (model.SyntaxTree != cfg.Syntax.SyntaxTree) return null;
        var op = model.GetOperation(cfg.Syntax);
        if (op == null)
        {
            for (var p = cfg.Syntax.Parent; p != null && op == null; p = p.Parent)
                op = model.GetOperation(p);
            return op?.DescendantsAndSelf().OfType<T>().FirstOrDefault(o => o.Syntax == cfg.Syntax);
        }
        for (var o = op; o != null && o.Syntax == cfg.Syntax; o = o.Parent)
            if (o is T t) return t;
        var stack = new Stack<IOperation>();
        stack.Push(op);
        while (stack.Count > 0)
        {
            var o = stack.Pop();
            if (o is T t) return t;
            foreach (var child in o.ChildOperations)
                if (child.Syntax == cfg.Syntax) stack.Push(child);
        }
        return null;
    }

    /// The value of the argument at parameter `ordinal` of the member's definition (an extension method's `this` is 0); for
    /// an assignment to an indexer, the indexer's argument.
    internal static IOperation? ArgumentValue(IOperation call, int ordinal)
    {
        if (call is IAssignmentOperation assignment)
        {
            if (Unwrap(assignment.Target) is not IPropertyReferenceOperation indexer) return null;
            foreach (var a in indexer.Arguments)
                if (a.Parameter?.Ordinal == ordinal) return a.ArgumentKind == ArgumentKind.DefaultValue ? null : a.Value;
            return null;
        }
        var (method, instance, arguments) = call switch
        {
            IInvocationOperation i => (i.TargetMethod, i.Instance, i.Arguments),
            IObjectCreationOperation c => (c.Constructor, null, c.Arguments),
            _ => (null, null, default),
        };
        if (method == null) return null;
        var reduced = method.ReducedFrom != null;
        if (reduced && ordinal == 0) return instance;
        foreach (var a in arguments)
            if (a.Parameter != null && a.Parameter.Ordinal + (reduced ? 1 : 0) == ordinal)
                return a.ArgumentKind == ArgumentKind.DefaultValue ? null : a.Value;
        return null;
    }

    internal static IOperation? Unwrap(IOperation? op)
    {
        while (op is IConversionOperation c) op = c.Operand;
        return op;
    }

    /// The elements of a collection written in place: an array creation with an initializer, an object creation
    /// whose initializer is a collection initializer (its Adds' arguments), a collection expression without spreads.
    internal static IReadOnlyList<IOperation>? InPlaceElements(IOperation? op)
    {
        switch (Unwrap(op))
        {
            case IArrayCreationOperation { Initializer: { } init }:
                return init.ElementValues;
            case IObjectCreationOperation { Initializer: { Initializers.Length: > 0 } init }
                when init.Initializers.All(i => i is IInvocationOperation { Arguments.Length: 1 }):
                return init.Initializers.Select(i => ((IInvocationOperation)i).Arguments[0].Value).ToList();
            case ICollectionExpressionOperation collection when collection.Elements.All(e => e is not ISpreadOperation):
                return collection.Elements;
            default:
                return null;
        }
    }

    /// The literal text a string argument is built from in place: constants, the operands of a string `+`, the text
    /// and holes of an interpolated string, both branches of `?:` and `??`, and the arguments of string.Format, Concat
    /// and Join. A variable or another call adds nothing.
    internal static void Fragments(IOperation? op, List<string> into, int depth)
    {
        op = Unwrap(op);
        if (op == null || depth > 32) return;
        if (op.ConstantValue is { HasValue: true, Value: string s })
        {
            into.Add(s);
            return;
        }
        switch (op)
        {
            case IBinaryOperation { OperatorKind: BinaryOperatorKind.Add } b:
                Fragments(b.LeftOperand, into, depth + 1);
                Fragments(b.RightOperand, into, depth + 1);
                break;
            case IInterpolatedStringOperation interpolated:
                foreach (var part in interpolated.Parts)
                {
                    if (part is IInterpolatedStringTextOperation text) Fragments(text.Text, into, depth + 1);
                    else if (part is IInterpolationOperation hole) Fragments(hole.Expression, into, depth + 1);
                }
                break;
            case IConditionalOperation conditional:
                Fragments(conditional.WhenTrue, into, depth + 1);
                Fragments(conditional.WhenFalse, into, depth + 1);
                break;
            case ICoalesceOperation coalesce:
                Fragments(coalesce.Value, into, depth + 1);
                Fragments(coalesce.WhenNull, into, depth + 1);
                break;
            case IInvocationOperation { TargetMethod: { ContainingType.SpecialType: SpecialType.System_String, Name: "Format" or "Concat" or "Join" } } call:
                foreach (var a in call.Arguments) Fragments(a.Value, into, depth + 1);
                break;
            case IArrayCreationOperation { Initializer: { } init } when depth > 0:
                foreach (var e in init.ElementValues) Fragments(e, into, depth + 1);
                break;
        }
    }
}

/// The flow-insensitive facts of one body (its original operation tree) the conditions read: which constants each
/// object's properties are set to, which constants each local is assigned, and the Adds to each collection in source
/// order. Objects are keyed by access path (a local, parameter, `this` or static type, then field and property names;
/// an object creation by its position); a variable assigned exactly one object creation is the same object as it.
internal sealed class BodyFacts
{
    private readonly Dictionary<ISymbol, int> _ids = new(SymbolEqualityComparer.Default);
    private readonly Dictionary<string, string> _union = new(StringComparer.Ordinal);
    private readonly List<(string Key, string Property, IOperation Value)> _properties = new();
    private readonly List<(string Key, IOperation Value)> _adds = new();
    private readonly List<IInvocationOperation> _invocations = new();
    private readonly Dictionary<ILocalSymbol, List<IOperation>> _locals = new(SymbolEqualityComparer.Default);
    private readonly Dictionary<string, List<string>> _aliases = new(StringComparer.Ordinal);
    private readonly HashSet<ILocalSymbol> _otherWrites = new(SymbolEqualityComparer.Default);
    private readonly List<(ILocalSymbol Local, IInvocationOperation Start)> _started = new();

    public BodyFacts(IOperation root) : this(new[] { root }) { }

    public BodyFacts(IEnumerable<IOperation> roots)
    {
        foreach (var root in roots)
        foreach (var op in root.DescendantsAndSelf())
        {
            switch (op)
            {
                case ISimpleAssignmentOperation assignment:
                {
                    var target = SinkConditions.Unwrap(assignment.Target);
                    if (target is IPropertyReferenceOperation { Arguments.Length: 0 } p && Key(p) is { } owner)
                        _properties.Add((owner[..owner.LastIndexOf('.')], p.Property.Name, assignment.Value));
                    if (target is ILocalReferenceOperation l)
                    {
                        Local(l.Local, assignment.Value);
                        Started(l.Local, assignment.Value);
                    }
                    if (target != null) Alias(target, assignment.Value);
                    break;
                }
                case IVariableDeclaratorOperation { Initializer: { } init } declarator:
                    Local(declarator.Symbol, init.Value);
                    Started(declarator.Symbol, init.Value);
                    if (SinkConditions.Unwrap(init.Value) is IObjectCreationOperation created && Key(created) is { } c) AddAlias("L" + Id(declarator.Symbol), c);
                    break;
                case IObjectCreationOperation creation when Key(creation) is { } key:
                    foreach (var a in creation.Arguments)
                        if (a.Parameter != null && a.ArgumentKind != ArgumentKind.DefaultValue) _properties.Add((key, a.Parameter.Name, a.Value));
                    break;
                case IInvocationOperation invocation:
                    _invocations.Add(invocation);
                    if (invocation is { TargetMethod: { Name: "Add", IsStatic: false }, Instance: { } instance, Arguments.Length: 1 } add
                        && Key(instance) is { } collection)
                        _adds.Add((collection, add.Arguments[0].Value));
                    break;
                case ILocalReferenceOperation local when WrittenOtherwise(local):
                    _otherWrites.Add(local.Local);
                    break;
            }
        }
        // A variable is the object it was created as only when it is assigned one object creation in the body (a
        // variable reused for a second object keeps the two apart: neither creation's properties are its).
        foreach (var (variable, creations) in _aliases)
            if (creations.Count == 1 && Resolved(creations[0]) is { } creation) Union(variable, creation);
        // A process a local holds from `Process.Start(info)` or `Process.Start(fileName, ...)` (Task 29, shell stdin): its
        // StartInfo is that info object, or has that FileName, when the local is assigned nothing else in the body.
        foreach (var (local, start) in _started)
        {
            if (_otherWrites.Contains(local) || !_locals.TryGetValue(local, out var values) || values.Count != 1) continue;
            var owner = "L" + Id(local) + ".StartInfo";
            foreach (var a in start.Arguments)
            {
                if (a.Parameter == null || a.ArgumentKind == ArgumentKind.DefaultValue) continue;
                if (a.Parameter.Name == "fileName") _properties.Add((owner, "FileName", a.Value));
                else if (a.Parameter.Name == "startInfo" && Key(a.Value) is { } info) Union(owner, info);
                else if (a.Parameter.Name == "arguments") _properties.Add((owner, "Arguments", a.Value));
            }
        }
    }

    /// An alias's object: a creation's key, or for a local the one creation the local holds (assigned once in the body,
    /// written no other way); null otherwise.
    private string? Resolved(string alias)
    {
        if (!_marked.TryGetValue(alias, out var local)) return alias;
        var key = "L" + alias[LocalMark.Length..];
        if (_otherWrites.Contains(local) || !_locals.TryGetValue(local, out var values) || values.Count != 1) return null;
        return _aliases.TryGetValue(key, out var creations) && creations.Count == 1 && !creations[0].StartsWith(LocalMark, StringComparison.Ordinal)
            ? creations[0] : null;
    }

    private const string ProcessType = "System.Diagnostics.Process";

    private void Started(ILocalSymbol local, IOperation value)
    {
        if (SinkConditions.Unwrap(value) is IInvocationOperation { TargetMethod: { Name: "Start", IsStatic: true } start } call
            && start.ContainingType is { } t && SymbolMatch.MetadataName(t) == ProcessType)
            _started.Add((local, call));
    }

    private void Local(ILocalSymbol local, IOperation value)
    {
        if (!_locals.TryGetValue(local, out var list)) _locals[local] = list = new List<IOperation>();
        list.Add(value);
    }

    private void Alias(IOperation target, IOperation value)
    {
        if (Key(target) is not { } t) return;
        switch (SinkConditions.Unwrap(value))
        {
            case IObjectCreationOperation creation when Key(creation) is { } c:
                AddAlias(t, c);
                break;
            // A local (`p.StartInfo = psi`, `new Process { StartInfo = psi }`; fix round 1 of Task 29, I2): resolved to the
            // one creation that local holds, after the body is read.
            case ILocalReferenceOperation local:
                var mark = LocalMark + Id(local.Local);
                _marked[mark] = local.Local;
                AddAlias(t, mark);
                break;
        }
    }

    /// The prefix of an alias to a local's key (resolved to the creation it holds, or dropped), and the marked locals.
    private const string LocalMark = "@";
    private readonly Dictionary<string, ILocalSymbol> _marked = new(StringComparer.Ordinal);

    private void AddAlias(string variable, string creation)
    {
        if (!_aliases.TryGetValue(variable, out var list)) _aliases[variable] = list = new List<string>();
        list.Add(creation);
    }

    /// A local written other than by an assignment or its initializer: a `ref` or `out` argument (`out var` too), a
    /// compound or `??=` assignment, `++`/`--`, a deconstruction.
    private static bool WrittenOtherwise(ILocalReferenceOperation local)
    {
        IOperation op = local;
        if (op.Parent is IDeclarationExpressionOperation declaration) op = declaration;
        switch (op.Parent)
        {
            case IArgumentOperation { Parameter.RefKind: RefKind.Ref or RefKind.Out }:
            case ICompoundAssignmentOperation compound when compound.Target == op:
            case ICoalesceAssignmentOperation coalesce when coalesce.Target == op:
            case IIncrementOrDecrementOperation:
                return true;
        }
        for (var o = op.Parent; o is ITupleOperation or IDeclarationExpressionOperation; o = o.Parent)
            if (o.Parent is IDeconstructionAssignmentOperation d && d.Target == o) return true;
        return false;
    }

    /// The values a local is assigned in the body (its initializer and its simple assignments), or null when it is
    /// written another way too (WrittenOtherwise) or never assigned.
    public IReadOnlyList<IOperation>? LocalValues(ILocalSymbol local) =>
        !_otherWrites.Contains(local) && _locals.TryGetValue(local, out var values) ? values : null;

    /// The values property `property` (or a constructor parameter of that name, ignoring case) of the object `key` is
    /// set to anywhere in the body.
    public IEnumerable<IOperation> PropertyValues(string key, string property)
    {
        var canonical = Canonical(key);
        return _properties.Where(p => string.Equals(p.Property, property, StringComparison.OrdinalIgnoreCase) && Canonical(p.Key) == canonical)
            .Select(p => p.Value);
    }

    /// The constants a value may be: a constant, both branches of `?:` and `??`, a local's assigned values (unknown
    /// values add nothing).
    public IEnumerable<string> Constants(IOperation? op) => Constants(op, 0).Distinct(StringComparer.Ordinal);

    private IEnumerable<string> Constants(IOperation? op, int depth)
    {
        op = SinkConditions.Unwrap(op);
        if (op == null || depth > 8) yield break;
        if (op.ConstantValue.HasValue)
        {
            if (op.ConstantValue.Value is string s) yield return s;
            yield break;
        }
        switch (op)
        {
            case IConditionalOperation c:
                foreach (var v in Constants(c.WhenTrue, depth + 1)) yield return v;
                foreach (var v in Constants(c.WhenFalse, depth + 1)) yield return v;
                break;
            case ICoalesceOperation c:
                foreach (var v in Constants(c.Value, depth + 1)) yield return v;
                foreach (var v in Constants(c.WhenNull, depth + 1)) yield return v;
                break;
            case ILocalReferenceOperation l when _locals.TryGetValue(l.Local, out var values):
                if (LocalConstantsBefore(l, values, depth) is { } narrowed)
                {
                    foreach (var v in narrowed) yield return v;
                }
                else
                {
                    foreach (var value in values)
                        foreach (var v in Constants(value, depth + 1)) yield return v;
                }
                break;
        }
    }

    private static bool IsCallableBoundary(SyntaxNode node) =>
        node is Microsoft.CodeAnalysis.CSharp.Syntax.AnonymousFunctionExpressionSyntax
            or Microsoft.CodeAnalysis.CSharp.Syntax.LocalFunctionStatementSyntax
            or Microsoft.CodeAnalysis.CSharp.Syntax.BaseMethodDeclarationSyntax
            or Microsoft.CodeAnalysis.CSharp.Syntax.AccessorDeclarationSyntax
            or Microsoft.CodeAnalysis.CSharp.Syntax.CompilationUnitSyntax;

    private static SyntaxNode? EnclosingCallable(SyntaxNode node)
    {
        for (var n = node; n != null; n = n.Parent)
            if (IsCallableBoundary(n)) return n;
        return null;
    }

    private static bool HasGotoOrLabel(SyntaxNode callable)
    {
        foreach (var n in callable.DescendantNodes(child => child == callable || !IsCallableBoundary(child)))
            if (n is Microsoft.CodeAnalysis.CSharp.Syntax.GotoStatementSyntax
                or Microsoft.CodeAnalysis.CSharp.Syntax.LabeledStatementSyntax) return true;
        return false;
    }

    private static bool IsLoop(SyntaxNode node) =>
        node is Microsoft.CodeAnalysis.CSharp.Syntax.ForStatementSyntax
            or Microsoft.CodeAnalysis.CSharp.Syntax.ForEachStatementSyntax
            or Microsoft.CodeAnalysis.CSharp.Syntax.ForEachVariableStatementSyntax
            or Microsoft.CodeAnalysis.CSharp.Syntax.WhileStatementSyntax
            or Microsoft.CodeAnalysis.CSharp.Syntax.DoStatementSyntax;

    private static bool ContainsWrite(SyntaxNode scope, IReadOnlyList<IOperation> writes) =>
        writes.Any(w => w.Syntax.SyntaxTree == scope.SyntaxTree && scope.Span.Contains(w.Syntax.Span));

    private static int CountWrites(SyntaxNode scope, IReadOnlyList<IOperation> writes) =>
        writes.Count(w => w.Syntax.SyntaxTree == scope.SyntaxTree && scope.Span.Contains(w.Syntax.Span));

    private static bool HasWriteBeforeInSameStatement(SyntaxNode statement, SyntaxNode site, IReadOnlyList<IOperation> writes) =>
        writes.Any(w => w.Syntax.SyntaxTree == site.SyntaxTree
            && statement.Span.Contains(w.Syntax.Span)
            && w.Syntax.SpanStart < site.SpanStart
            && !w.Syntax.Span.Contains(site.Span));

    /// Whether narrowing across `site` is unsafe because any write lives in another callable (a lambda, local function
    /// or enclosing method), a goto or label exists in `site`'s callable, or an enclosing loop contains a write.
    private static bool CannotNarrow(SyntaxNode site, IReadOnlyList<IOperation> writes, out SyntaxNode callable)
    {
        var scope = EnclosingCallable(site);
        callable = scope!;
        if (scope == null) return true;
        if (HasGotoOrLabel(scope)) return true;
        if (writes.Any(w => EnclosingCallable(w.Syntax) != scope)) return true;
        for (var n = site; n != null && n != scope; n = n.Parent)
            if (IsLoop(n) && ContainsWrite(n, writes)) return true;
        return false;
    }

    private static IEnumerable<Microsoft.CodeAnalysis.CSharp.Syntax.StatementSyntax> PriorStatements(SyntaxNode node)
    {
        if (node is Microsoft.CodeAnalysis.CSharp.Syntax.StatementSyntax statement)
        {
            if (statement.Parent is Microsoft.CodeAnalysis.CSharp.Syntax.BlockSyntax block)
            {
                for (var k = block.Statements.IndexOf(statement) - 1; k >= 0; k--) yield return block.Statements[k];
            }
            else if (statement.Parent is Microsoft.CodeAnalysis.CSharp.Syntax.SwitchSectionSyntax section)
            {
                for (var k = section.Statements.IndexOf(statement) - 1; k >= 0; k--) yield return section.Statements[k];
            }
        }
        if (node is Microsoft.CodeAnalysis.CSharp.Syntax.GlobalStatementSyntax global
            && global.Parent is Microsoft.CodeAnalysis.CSharp.Syntax.CompilationUnitSyntax unit)
        {
            for (var k = unit.Members.IndexOf(global) - 1; k >= 0; k--)
                if (unit.Members[k] is Microsoft.CodeAnalysis.CSharp.Syntax.GlobalStatementSyntax priorGlobal)
                    yield return priorGlobal.Statement;
        }
    }

    /// Whether `parent` has any write in a part that executes before `child` (an `if`/`switch`/`using`/`lock`/`fixed`
    /// header, a `catch` filter or `switch` pattern guard, or `try`/`catch` blocks before `catch`/`finally`).
    private static bool HasPriorSiblingWriteInContainer(SyntaxNode parent, SyntaxNode child, IReadOnlyList<IOperation> writes)
    {
        switch (parent)
        {
            case Microsoft.CodeAnalysis.CSharp.Syntax.TryStatementSyntax tryStmt:
                if (child == tryStmt.Block) return false;
                if (ContainsWrite(tryStmt.Block, writes)) return true;
                if (child == tryStmt.Finally)
                    return tryStmt.Catches.Any(c => ContainsWrite(c, writes));
                return false;
            case Microsoft.CodeAnalysis.CSharp.Syntax.CatchClauseSyntax catchClause:
                return catchClause.Filter != null && child != catchClause.Filter && ContainsWrite(catchClause.Filter, writes);
            case Microsoft.CodeAnalysis.CSharp.Syntax.IfStatementSyntax ifStmt:
                return child != ifStmt.Condition && ContainsWrite(ifStmt.Condition, writes);
            case Microsoft.CodeAnalysis.CSharp.Syntax.UsingStatementSyntax usingStmt:
                return (usingStmt.Declaration != null && child != usingStmt.Declaration && ContainsWrite(usingStmt.Declaration, writes))
                    || (usingStmt.Expression != null && child != usingStmt.Expression && ContainsWrite(usingStmt.Expression, writes));
            case Microsoft.CodeAnalysis.CSharp.Syntax.LockStatementSyntax lockStmt:
                return child != lockStmt.Expression && ContainsWrite(lockStmt.Expression, writes);
            case Microsoft.CodeAnalysis.CSharp.Syntax.FixedStatementSyntax fixedStmt:
                return child != fixedStmt.Declaration && ContainsWrite(fixedStmt.Declaration, writes);
            case Microsoft.CodeAnalysis.CSharp.Syntax.SwitchStatementSyntax switchStmt:
                return child != switchStmt.Expression && ContainsWrite(switchStmt.Expression, writes);
            case Microsoft.CodeAnalysis.CSharp.Syntax.SwitchSectionSyntax switchSection:
                return switchSection.Labels.Any(lbl => child != lbl && ContainsWrite(lbl, writes));
            default:
                return false;
        }
    }

    private IEnumerable<string> WritesBefore(IReadOnlyList<IOperation> values, SyntaxNode site, int depth) =>
        values
            .Where(v => v.Syntax.SyntaxTree != site.SyntaxTree || v.Syntax.SpanStart < site.SpanStart)
            .SelectMany(v => Constants(v, depth + 1));

    /// When an unconditional declaration or simple assignment to `l.Local` in an enclosing statement list directly
    /// precedes `l.Syntax` (with no intervening nested write, branch, header write, try/catch/finally write, goto,
    /// closure write, or enclosing loop write), returns the constants of that nearest write; when a non-direct write
    /// precedes `l.Syntax` without closures/loops/gotos, returns constants only from writes that precede `l.Syntax`.
    /// Otherwise null so the caller falls back to all writes in the body.
    private IEnumerable<string>? LocalConstantsBefore(ILocalReferenceOperation l, List<IOperation> values, int depth)
    {
        if (_otherWrites.Contains(l.Local)) return null;
        var site = l.Syntax;
        if (CannotNarrow(site, values, out var callable)) return null;
        var checkedInnerStmt = false;
        for (SyntaxNode? child = site, parent = site.Parent; parent != null; child = parent, parent = parent.Parent)
        {
            if (!checkedInnerStmt && child is Microsoft.CodeAnalysis.CSharp.Syntax.StatementSyntax innerStmt)
            {
                checkedInnerStmt = true;
                if (HasWriteBeforeInSameStatement(innerStmt, site, values))
                    return WritesBefore(values, site, depth);
            }
            foreach (var prior in PriorStatements(child))
            {
                if (prior is Microsoft.CodeAnalysis.CSharp.Syntax.ExpressionStatementSyntax exprStmt
                    && CountWrites(prior, values) == 1)
                {
                    var direct = values.FirstOrDefault(v =>
                        v.Parent is ISimpleAssignmentOperation a && a.Syntax == exprStmt.Expression);
                    if (direct != null) return Constants(direct, depth + 1);
                }
                else if (prior is Microsoft.CodeAnalysis.CSharp.Syntax.LocalDeclarationStatementSyntax
                    && CountWrites(prior, values) == 1)
                {
                    var direct = values.FirstOrDefault(v =>
                        v.Parent is IVariableInitializerOperation { Parent: IVariableDeclaratorOperation d }
                        && d.Syntax.Parent?.Parent == prior);
                    if (direct != null) return Constants(direct, depth + 1);
                }
                if (ContainsWrite(prior, values))
                    return WritesBefore(values, site, depth);
            }
            if (HasPriorSiblingWriteInContainer(parent, child, values))
                return WritesBefore(values, site, depth);
            if (parent == callable) break;
        }
        return null;
    }

    /// The constants property `property` (or a constructor parameter of that name, ignoring case) of the object `key`
    /// is set to anywhere in the body.
    public IEnumerable<string> PropertyConstants(string key, string property)
    {
        var canonical = Canonical(key);
        return _properties.Where(p => string.Equals(p.Property, property, StringComparison.OrdinalIgnoreCase) && Canonical(p.Key) == canonical)
            .SelectMany(p => Constants(p.Value));
    }

    /// When an unconditional assignment to `key.property` in an enclosing statement list directly precedes `site`
    /// (with no intervening nested write, branch, header write, try/catch/finally write, goto, closure write, or
    /// enclosing loop write), returns the constants of that nearest assignment; otherwise null so the caller falls
    /// back to the body-wide property constants.
    public IEnumerable<string>? PropertyConstantsBefore(string key, string property, SyntaxNode site, SemanticModel model)
    {
        var canonical = Canonical(key);
        var writes = _properties
            .Where(prop => string.Equals(prop.Property, property, StringComparison.OrdinalIgnoreCase) && Canonical(prop.Key) == canonical)
            .Select(prop => prop.Value)
            .ToList();
        if (writes.Count == 0 || CannotNarrow(site, writes, out var callable)) return null;
        var checkedInnerStmt = false;
        for (SyntaxNode? child = site, parent = site.Parent; parent != null; child = parent, parent = parent.Parent)
        {
            if (!checkedInnerStmt && child is Microsoft.CodeAnalysis.CSharp.Syntax.StatementSyntax innerStmt)
            {
                checkedInnerStmt = true;
                if (HasWriteBeforeInSameStatement(innerStmt, site, writes)) return null;
            }
            foreach (var prior in PriorStatements(child))
            {
                if (prior is Microsoft.CodeAnalysis.CSharp.Syntax.ExpressionStatementSyntax expr
                    && CountWrites(prior, writes) == 1
                    && model.GetOperation(expr.Expression) is ISimpleAssignmentOperation assign
                    && SinkConditions.Unwrap(assign.Target) is IPropertyReferenceOperation { Arguments.Length: 0 } p
                    && string.Equals(p.Property.Name, property, StringComparison.OrdinalIgnoreCase)
                    && Key(p) is { } owner
                    && Canonical(owner[..owner.LastIndexOf('.')]) == canonical)
                {
                    return Constants(assign.Value);
                }
                if (ContainsWrite(prior, writes)) return null;
            }
            if (HasPriorSiblingWriteInContainer(parent, child, writes)) return null;
            if (parent == callable) break;
        }
        return null;
    }

    /// All invocations in the body (in tree order), used by misuse `with-call:` checks.
    public IReadOnlyList<IInvocationOperation> Invocations => _invocations;

    /// The canonical representative of an access path key after alias unioning.
    public string CanonicalKey(string key) => Canonical(key);

    /// The arguments of the Adds to the collection `key`, in source order.
    public List<IOperation> Adds(string key)
    {
        var canonical = Canonical(key);
        return _adds.Where(a => Canonical(a.Key) == canonical).Select(a => a.Value).OrderBy(v => v.Syntax.SpanStart).ToList();
    }

    /// An object's access path, or null when it has none (a call's result, an element).
    public string? Key(IOperation? op)
    {
        switch (SinkConditions.Unwrap(op))
        {
            case ILocalReferenceOperation l:
                return "L" + Id(l.Local);
            case IParameterReferenceOperation p:
                return "P" + Id(p.Parameter);
            case IInstanceReferenceOperation { ReferenceKind: InstanceReferenceKind.ContainingTypeInstance }:
                return "this";
            case IInstanceReferenceOperation { ReferenceKind: InstanceReferenceKind.ImplicitReceiver } implicitReceiver:
                return Initialized(implicitReceiver) is { } initialized && initialized != implicitReceiver ? Key(initialized) : null;
            case IConditionalAccessInstanceOperation conditional:
                for (IOperation? child = conditional, parent = conditional.Parent; parent != null; child = parent, parent = parent.Parent)
                    if (parent is IConditionalAccessOperation access && access.WhenNotNull == child)
                        return Key(access.Operation);
                return null;
            case IConditionalAccessOperation access:
                return Key(access.WhenNotNull);
            case IObjectCreationOperation creation:
                return "N" + creation.Syntax.SpanStart.ToString(System.Globalization.CultureInfo.InvariantCulture);
            case IFieldReferenceOperation f:
                return Member(f.Instance, f.Field);
            case IPropertyReferenceOperation { Arguments.Length: 0 } p:
                return Member(p.Instance, p.Property);
            default:
                return null;
        }
    }

    private string? Member(IOperation? instance, ISymbol member)
    {
        var owner = instance == null ? "S" + Id(member.ContainingType) : Key(instance);
        return owner == null ? null : owner + "." + member.Name;
    }

    /// What an implicit receiver stands for: the object an object or collection initializer initializes (the created
    /// object, or the member a nested initializer initializes). Any other operation is itself.
    public static IOperation? Initialized(IOperation? op)
    {
        if (op is not IInstanceReferenceOperation { ReferenceKind: InstanceReferenceKind.ImplicitReceiver }) return op;
        for (var o = op.Parent; o != null; o = o.Parent)
        {
            if (o is not IObjectOrCollectionInitializerOperation init) continue;
            return init.Parent switch
            {
                IObjectCreationOperation creation => creation,
                IMemberInitializerOperation member => member.InitializedMember,
                _ => null,
            };
        }
        return null;
    }

    private string Id(ISymbol symbol)
    {
        if (!_ids.TryGetValue(symbol, out var id)) _ids[symbol] = id = _ids.Count;
        return id.ToString(System.Globalization.CultureInfo.InvariantCulture);
    }

    private string Find(string key)
    {
        while (_union.TryGetValue(key, out var parent) && parent != key) key = parent;
        return key;
    }

    private void Union(string a, string b)
    {
        foreach (var k in new[] { a, b }) _union.TryAdd(k, k);
        var ra = Find(a);
        var rb = Find(b);
        if (ra != rb) _union[ra] = rb;
    }

    /// A key with its longest aliased prefix replaced by that alias's representative (`x.StartInfo` of a local x
    /// assigned `new Process()` is that creation's StartInfo).
    private string Canonical(string key) => Canonical(key, 0);

    private string Canonical(string key, int depth)
    {
        for (var end = key.Length; end > 0; end = key.LastIndexOf('.', end - 1))
        {
            var prefix = key[..end];
            if (_union.ContainsKey(prefix))
            {
                // The member of an aliased object may be aliased itself (`p` is a creation whose StartInfo is `psi`).
                var replaced = Find(prefix) + key[end..];
                return replaced == key || depth > 8 ? replaced : Canonical(replaced, depth + 1);
            }
            if (end == 0) break;
        }
        return key;
    }
}

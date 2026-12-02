using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using Microsoft.CodeAnalysis.Operations;

namespace Qualor.Taint;

/// The checks of the misuse rules (`kind: misuse`, models/README.md `misuse:`), run over every syntax tree of every
/// project that is not test code for the rule (`test-code:`): a dangerous call, setting or callback is a finding
/// wherever it is, whatever the data. The trees are walked by syntax; a node is bound only when a name the models
/// use appears in it (a prefilter: the decision is always the semantic model's).
///
/// - `calls`: an invocation (or a read of a property) whose member matches, by the receiver's type.
/// - `enum-values`: a constant of the enum (the value, not its text) other than a safe member, written to a field or
///   property of the enum type (or Nullable of it): an assignment, an object initializer, an attribute's named
///   argument, a field or property initializer.
/// - `values`: the value given to a member (the assigned value of a property, also `+=`; a constructor's or method's
///   argument; `new D(x)` of a delegate type D is D's constructor with x at 0) may be, directly or through `?:`, `??`
///   and a local assigned in the body (and written no other way), a creation of one of `created` (any constructor,
///   with or without an initializer) or a callback (lambda, anonymous method) that accepts all; `with` / `without`:
///   the object written to has (never has) the property set to one of the enum members anywhere in the body (the
///   access paths of BodyFacts).
/// - `accepts-all-methods`: a method or local function with a parameter of the type that returns bool and accepts all.
///
/// A callback accepts all when every return of its own body (nested lambdas and local functions apart) returns an
/// always-true value (a constant true; `a || b` with one side, `a && b` and `c ? a : b` with both sides always true)
/// and the body throws nowhere.
internal sealed class MisuseChecks
{
    private readonly IReadOnlyList<RuleModel> _rules;
    private readonly HashSet<string> _invokedNames = new(StringComparer.Ordinal);
    private readonly List<string> _invokedPrefixes = new();
    private readonly HashSet<string> _readNames = new(StringComparer.Ordinal);
    private readonly HashSet<string> _assignedNames = new(StringComparer.Ordinal);
    private readonly HashSet<string> _createdNames = new(StringComparer.Ordinal);
    private readonly List<string> _enumNames = new();
    private readonly bool _ctorCalls;
    private readonly bool _hasAttributes;
    private readonly bool _hasReturnsOnly;
    private readonly HashSet<string> _returnsOnlyAssignedNames = new(StringComparer.Ordinal);
    private readonly HashSet<string> _returnsOnlyCreatedNames = new(StringComparer.Ordinal);
    private readonly HashSet<string> _returnsOnlyInvokedNames = new(StringComparer.Ordinal);
    private readonly List<string> _returnsOnlyInvokedPrefixes = new();
    private readonly HashSet<string> _parameterTypeNames = new(StringComparer.Ordinal);
    private readonly Dictionary<string, string> _relative = new(StringComparer.Ordinal);
    private readonly List<string> _errors = new();

    public MisuseChecks(IEnumerable<RuleModel> rules)
    {
        _rules = rules.Where(r => r.Kind == RuleKind.Misuse && r.Misuse != null).ToList();
        foreach (var m in _rules.Select(r => r.Misuse!))
        {
            foreach (var p in m.Calls.Select(c => c.Member).Concat(m.Values.Select(v => v.Member)))
            {
                switch (p.Kind)
                {
                    case MemberKind.Constructor: _createdNames.Add(SimpleName(p.TypeName)); break;
                    case MemberKind.PropertyGet: _readNames.Add(p.MemberName); break;
                    case MemberKind.PropertySet: _assignedNames.Add(p.MemberName); break;
                    default:
                        if (p.Prefix) _invokedPrefixes.Add(p.MemberName);
                        else _invokedNames.Add(p.MemberName);
                        break;
                }
            }
            foreach (var v in m.Values.Where(v => v.ReturnsOnly.Count > 0))
            {
                _hasReturnsOnly = true;
                switch (v.Member.Kind)
                {
                    case MemberKind.Constructor: _returnsOnlyCreatedNames.Add(SimpleName(v.Member.TypeName)); break;
                    case MemberKind.PropertySet: _returnsOnlyAssignedNames.Add(v.Member.MemberName); break;
                    default:
                        if (v.Member.Prefix) _returnsOnlyInvokedPrefixes.Add(v.Member.MemberName);
                        else _returnsOnlyInvokedNames.Add(v.Member.MemberName);
                        break;
                }
            }
            _ctorCalls |= m.Calls.Any(c => c.Member.Kind == MemberKind.Constructor);
            _hasAttributes |= m.Attributes.Count > 0;
            foreach (var e in m.EnumValues) _enumNames.Add(SimpleName(e.Type));
            if (m.AcceptsAllMethods != null) _parameterTypeNames.Add(SimpleName(m.AcceptsAllMethods));
        }
    }

    /// Trees whose check threw (skipped, like a failed body under ruling R-E10), and the trees checked.
    public int Failed { get; private set; }

    public int Checked { get; private set; }

    public IReadOnlyList<string> Errors => _errors;

    /// Checks every tree of every project; stops (returns) when the budget says so. A tree whose check throws is
    /// skipped and counted.
    public void Run(LoadedSolution solution, Budget budget, AnalysisContext ctx, CancellationToken ct)
    {
        if (_rules.Count == 0) return;
        foreach (var project in solution.Projects)
        {
            var aliases = AliasNames(project.Compilation, ct);
            foreach (var tree in project.Compilation.SyntaxTrees)
            {
                if (!budget.Check()) return;
                var relative = Relative(tree.FilePath, ctx.Options.SourceRoot);
                var rules = _rules.Where(r => !TestCode.Matches(relative, r.Misuse!.TestCode)).ToList();
                if (rules.Count == 0) continue;
                try
                {
                    new TreeCheck(this, rules, project.Compilation, tree, aliases, ctx, ct).Run();
                    Checked++;
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    Failed++;
                    if (_errors.Count < AnalysisStats.MaxErrors) _errors.Add($"{tree.FilePath}: misuse checks: {e.GetType().Name}: {e.Message}");
                }
            }
        }
    }

    private string Relative(string path, string? root)
    {
        if (!_relative.TryGetValue(path, out var relative)) _relative[path] = relative = TestCode.Relative(path, root);
        return relative;
    }

    /// The names of the compilation's using aliases (`using X = ...;`, global ones too): a type may be written as one.
    private static HashSet<string> AliasNames(Compilation compilation, CancellationToken ct)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var tree in compilation.SyntaxTrees)
        {
            foreach (var u in tree.GetRoot(ct).DescendantNodes(n => n is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax).OfType<UsingDirectiveSyntax>())
                if (u.Alias != null) names.Add(u.Alias.Name.Identifier.ValueText);
        }
        return names;
    }

    /// `Newtonsoft.Json.TypeNameHandling` → `TypeNameHandling`; `A.B+C`1` → `C`.
    private static string SimpleName(string typeName)
    {
        var name = typeName[(typeName.LastIndexOfAny(new[] { '.', '+' }) + 1)..];
        var tick = name.IndexOf('`');
        return tick < 0 ? name : name[..tick];
    }

    private bool Invoked(string name) => _invokedNames.Contains(name) || _invokedPrefixes.Any(p => name.StartsWith(p, StringComparison.Ordinal));

    private bool ReturnsOnlyInvoked(string name) => _returnsOnlyInvokedNames.Contains(name) || _returnsOnlyInvokedPrefixes.Any(p => name.StartsWith(p, StringComparison.Ordinal));

    private bool MentionsEnum(SyntaxNode node) =>
        _enumNames.Count > 0 && node.DescendantTokens().Any(t => t.IsKind(SyntaxKind.IdentifierToken) && _enumNames.Any(e => t.ValueText.Contains(e, StringComparison.Ordinal)));

    /// The rightmost identifier of a (possibly qualified or generic) name or type.
    private static string? RightmostName(SyntaxNode? node) => node switch
    {
        SimpleNameSyntax s => s.Identifier.ValueText,
        QualifiedNameSyntax q => q.Right.Identifier.ValueText,
        AliasQualifiedNameSyntax a => a.Name.Identifier.ValueText,
        MemberAccessExpressionSyntax m => m.Name.Identifier.ValueText,
        MemberBindingExpressionSyntax b => b.Name.Identifier.ValueText,
        NullableTypeSyntax n => RightmostName(n.ElementType),
        _ => null,
    };

    /// The checks of one tree for the rules that apply to it.
    private sealed class TreeCheck
    {
        private readonly MisuseChecks _owner;
        private readonly IReadOnlyList<RuleModel> _rules;
        private readonly Compilation _compilation;
        private readonly SyntaxTree _tree;
        private readonly HashSet<string> _aliases;
        private readonly AnalysisContext _ctx;
        private readonly CancellationToken _ct;
        private readonly Dictionary<SyntaxNode, BodyFacts> _facts = new();
        private readonly HashSet<(string RuleId, SyntaxNode Callback)> _returnsOnlyCallbacks = new();
        private SemanticModel? _model;

        public TreeCheck(MisuseChecks owner, IReadOnlyList<RuleModel> rules, Compilation compilation, SyntaxTree tree, HashSet<string> aliases, AnalysisContext ctx, CancellationToken ct)
        {
            _owner = owner;
            _rules = rules;
            _compilation = compilation;
            _tree = tree;
            _aliases = aliases;
            _ctx = ctx;
            _ct = ct;
        }

        private SemanticModel Model => _model ??= _compilation.GetSemanticModel(_tree);

        public void Run()
        {
            var root = _tree.GetRoot(_ct);
            if (_owner._hasReturnsOnly && _rules.Any(r => r.Misuse!.Values.Any(v => v.ReturnsOnly.Count > 0)))
                CollectReturnsOnlyCallbacks(root);
            foreach (var node in root.DescendantNodes())
            {
                _ct.ThrowIfCancellationRequested();
                switch (node)
                {
                    case InvocationExpressionSyntax invocation when RightmostName(invocation.Expression) is { } name && _owner.Invoked(name):
                        var bound = Bound(invocation);
                        if (bound is IInvocationOperation call) Invocation(call, invocation);
                        else if (bound is IDynamicInvocationOperation dynamicCall) DynamicInvocation(dynamicCall, invocation);
                        break;
                    case BaseObjectCreationExpressionSyntax creation when Created(creation):
                        Creation(Bound(creation), creation);
                        break;
                    case AssignmentExpressionSyntax assignment:
                        if (RightmostName(assignment.Left) is { } assigned && _owner._assignedNames.Contains(assigned)
                            && Model.GetOperation(assignment, _ct) is IAssignmentOperation op)
                            Assignment(op);
                        if (_owner.MentionsEnum(assignment) || MentionsAlias(assignment)) EnumValue(assignment.Left, assignment.Right, assignment);
                        break;
                    case MemberAccessExpressionSyntax access when _owner._readNames.Contains(access.Name.Identifier.ValueText):
                        Read(access, access.Name);
                        break;
                    case IdentifierNameSyntax identifier when _owner._readNames.Contains(identifier.Identifier.ValueText)
                        && !(identifier.Parent is MemberAccessExpressionSyntax m && m.Name == identifier)
                        && identifier.Parent is not (MemberBindingExpressionSyntax or NameEqualsSyntax or QualifiedNameSyntax):
                        Read(identifier, identifier);
                        break;
                    case AttributeSyntax attribute when _owner._hasAttributes:
                        Attribute(attribute);
                        break;
                    case AttributeArgumentSyntax { NameEquals: { } nameEquals } argument when _owner.MentionsEnum(argument) || MentionsAlias(argument):
                        EnumValue(nameEquals.Name, argument.Expression, argument);
                        break;
                    case VariableDeclaratorSyntax { Initializer: { } init } declarator when declarator.Parent?.Parent is BaseFieldDeclarationSyntax && (_owner.MentionsEnum(declarator) || MentionsAlias(declarator)):
                        EnumValue(Model.GetDeclaredSymbol(declarator, _ct), init.Value, init.Value);
                        break;
                    case PropertyDeclarationSyntax { Initializer: { } init } property when _owner.MentionsEnum(property) || MentionsAlias(property):
                        EnumValue(Model.GetDeclaredSymbol(property, _ct), init.Value, init.Value);
                        break;
                    case MethodDeclarationSyntax method when TakesParameterType(method.ParameterList):
                        Method(method, method.Identifier);
                        break;
                    case LocalFunctionStatementSyntax local when TakesParameterType(local.ParameterList):
                        Method(local, local.Identifier);
                        break;
                }
            }
        }

        /// The node's operation without the implicit conversions the semantic model may wrap it in.
        private IOperation? Bound(SyntaxNode node)
        {
            var op = Model.GetOperation(node, _ct);
            while (op is IConversionOperation { IsImplicit: true } c && c.Operand.Syntax == node) op = c.Operand;
            return op;
        }

        private bool MentionsAlias(SyntaxNode node) =>
            _aliases.Count > 0 && node.DescendantTokens().Any(t => t.IsKind(SyntaxKind.IdentifierToken) && _aliases.Contains(t.ValueText));

        private bool Created(BaseObjectCreationExpressionSyntax creation) => creation switch
        {
            ObjectCreationExpressionSyntax explicitType => RightmostName(explicitType.Type) is { } name && (_owner._createdNames.Contains(name) || _aliases.Contains(name)),
            // `new(...)` names no type: bound when it has arguments (a value check's) or a constructor is a call to report.
            _ => _owner._createdNames.Count > 0 && (creation.ArgumentList is { Arguments.Count: > 0 } || _owner._ctorCalls),
        };

        private bool TakesParameterType(ParameterListSyntax parameters) =>
            _owner._parameterTypeNames.Count > 0
            && parameters.Parameters.Any(p => RightmostName(p.Type) is { } name && (_owner._parameterTypeNames.Contains(name) || _aliases.Contains(name)));

        // calls: and values: of methods.
        private void Invocation(IInvocationOperation call, InvocationExpressionSyntax syntax)
        {
            var at = (RightmostNameNode(syntax.Expression) ?? syntax).GetLocation();
            var receiver = CallReceiver(call);
            foreach (var rule in _rules)
            {
                var m = rule.Misuse!;
                if (!IsInsideReturnsOnlyCallback(rule, syntax))
                {
                    foreach (var c in m.Calls)
                    {
                        if (c.Member.Kind != MemberKind.Method || !SymbolMatch.Matches(c.Member, call.TargetMethod)) continue;
                        if (c.ParamCount is { } count && (call.TargetMethod.ReducedFrom ?? call.TargetMethod).Parameters.Length != count) continue;
                        if (c.TypeArgs.Count > 0 && !TypeArgsMatch(call.TargetMethod, c.TypeArgs)) continue;
                        if (!CallPredicatesHold(c, call, syntax, receiver)) continue;
                        var desc = $"calls {_ctx.Name(call.TargetMethod)}";
                        Report(rule, at, c.Message != null ? $"{desc}: {c.Message}" : desc, c.Message);
                    }
                }
                foreach (var v in m.Values)
                    if (v.Member.Kind == MemberKind.Method && SymbolMatch.Matches(v.Member, call.TargetMethod))
                        Arguments(rule, v, call, call.TargetMethod, receiver);
            }
        }

        // calls: of late-bound dynamic invocations (e.g. `Html.Raw(ViewBag.Bio)`).
        private void DynamicInvocation(IDynamicInvocationOperation call, InvocationExpressionSyntax syntax)
        {
            var candidates = Model.GetSymbolInfo(syntax, _ct).CandidateSymbols.OfType<IMethodSymbol>().ToList();
            if (candidates.Count == 0) return;
            var at = (RightmostNameNode(syntax.Expression) ?? syntax).GetLocation();
            var receiver = (call.Operation as IMemberReferenceOperation)?.Instance;
            foreach (var rule in _rules)
            {
                foreach (var c in rule.Misuse!.Calls)
                {
                    if (c.Member.Kind != MemberKind.Method) continue;
                    var match = candidates.FirstOrDefault(m => SymbolMatch.Matches(c.Member, m) && (c.ParamCount is not { } count || (m.ReducedFrom ?? m).Parameters.Length == count));
                    if (match == null) continue;
                    if (c.NonConstantArgs.Count > 0 && AllDynamicArgsSafe(call, call.Arguments, c.NonConstantArgs, c.SafeArgCalls)) continue;
                    if (c.OutsideIf.Count > 0 && IsGuardedByIf(syntax, call, c.OutsideIf)) continue;
                    if (c.WithCall.Count > 0 && !HasWithCall(call, receiver, c.WithCall)) continue;
                    if (c.WithoutCall.Count > 0 && HasAnyCall(call, c.WithoutCall)) continue;
                    var desc = $"calls {_ctx.Name(match)}";
                    Report(rule, at, c.Message != null ? $"{desc}: {c.Message}" : desc, c.Message);
                }
            }
        }

        private static SyntaxNode? RightmostNameNode(ExpressionSyntax expression) => expression switch
        {
            MemberAccessExpressionSyntax m => m.Name,
            MemberBindingExpressionSyntax b => b.Name,
            _ => null,
        };

        // calls: and values: of constructors; `new D(x)` of a delegate type.
        private void Creation(IOperation? op, BaseObjectCreationExpressionSyntax syntax)
        {
            foreach (var rule in _rules)
            {
                var m = rule.Misuse!;
                switch (op)
                {
                    case IObjectCreationOperation { Constructor: { } ctor } created:
                        foreach (var c in m.Calls)
                        {
                            if (c.Member.Kind != MemberKind.Constructor || !SymbolMatch.Matches(c.Member, ctor)) continue;
                            if (c.ParamCount is { } count && ctor.Parameters.Length != count) continue;
                            if (!CallPredicatesHold(c, created, syntax, created)) continue;
                            var desc = $"creates {_ctx.Name(ctor.ContainingType)}";
                            Report(rule, syntax.GetLocation(), c.Message != null ? $"{desc}: {c.Message}" : desc, c.Message);
                        }
                        foreach (var v in m.Values)
                            if (v.Member.Kind == MemberKind.Constructor && SymbolMatch.Matches(v.Member, ctor))
                                Arguments(rule, v, created, ctor, created);
                        break;
                    case IDynamicObjectCreationOperation dynCreated:
                    {
                        var candidates = Model.GetSymbolInfo(syntax, _ct).CandidateSymbols.OfType<IMethodSymbol>().ToList();
                        if (candidates.Count == 0 && dynCreated.Type is INamedTypeSymbol createdType)
                            candidates = createdType.InstanceConstructors.Where(k => k.Parameters.Length == dynCreated.Arguments.Length).ToList();
                        if (candidates.Count == 0) break;
                        foreach (var c in m.Calls)
                        {
                            if (c.Member.Kind != MemberKind.Constructor) continue;
                            var ctor = candidates.FirstOrDefault(k => SymbolMatch.Matches(c.Member, k) && (c.ParamCount is not { } count || k.Parameters.Length == count));
                            if (ctor == null) continue;
                            if (c.NonConstantArgs.Count > 0 && AllDynamicArgsSafe(dynCreated, dynCreated.Arguments, c.NonConstantArgs, c.SafeArgCalls)) continue;
                            if (c.OutsideIf.Count > 0 && IsGuardedByIf(syntax, dynCreated, c.OutsideIf)) continue;
                            if (c.WithCall.Count > 0 && !HasWithCall(dynCreated, dynCreated, c.WithCall)) continue;
                            if (c.WithoutCall.Count > 0 && HasAnyCall(dynCreated, c.WithoutCall)) continue;
                            var desc = $"creates {_ctx.Name(ctor.ContainingType)}";
                            Report(rule, syntax.GetLocation(), c.Message != null ? $"{desc}: {c.Message}" : desc, c.Message);
                        }
                        break;
                    }
                    case IDelegateCreationOperation { Type: { } type } d when syntax.ArgumentList is { Arguments.Count: 1 } list:
                        if (IsAssignedToReturnsOnlyProperty(rule, d)) break;
                        foreach (var v in m.Values)
                        {
                            if (v.Member.Kind == MemberKind.Constructor && SymbolMatch.MetadataName(type) == v.Member.TypeName && v.Args.Contains(0))
                                Value(rule, v, d.Target, d, null, list.Arguments[0].GetLocation(), $"given to new {_ctx.Name(type)}(...)");
                        }
                        break;
                }
            }
        }

        private void Arguments(RuleModel rule, ValueCheck check, IOperation call, IMethodSymbol member, IOperation? receiver)
        {
            foreach (var ordinal in check.Args)
            {
                if (SinkConditions.ArgumentValue(call, ordinal) is not { } value) continue;
                var argument = value.Parent is IArgumentOperation a ? a.Syntax : value.Syntax;
                Value(rule, check, value, call, receiver, argument.GetLocation(), $"given to {_ctx.Name(member)}");
            }
        }

        // values: of properties (an assignment, also `+=` and an object initializer's).
        private void Assignment(IAssignmentOperation assignment)
        {
            if (SinkConditions.Unwrap(assignment.Target) is not IPropertyReferenceOperation target) return;
            foreach (var rule in _rules)
            {
                foreach (var v in rule.Misuse!.Values)
                {
                    if (v.Member.Kind != MemberKind.PropertySet || !SymbolMatch.Matches(v.Member, target.Property)) continue;
                    var at = assignment.Syntax;
                    if (v.AtObject && target.Instance is IInstanceReferenceOperation { ReferenceKind: InstanceReferenceKind.ImplicitReceiver })
                    {
                        for (var o = assignment.Parent; o != null; o = o.Parent)
                        {
                            if (o is IObjectCreationOperation creation)
                            {
                                at = creation.Syntax;
                                break;
                            }
                        }
                    }
                    Value(rule, v, assignment.Value, assignment, target.Instance, at.GetLocation(), $"assigned to {_ctx.Name(target.Property)}");
                }
            }
        }

        /// A value check at one site: the value (and receiver object for `with` / `without` / `with-call`) and where to report.
        private void Value(RuleModel rule, ValueCheck check, IOperation value, IOperation site, IOperation? receiver, Location at, string where)
        {
            var facts = Facts(value);
            string? what = null;
            foreach (var candidate in Candidates(value, facts, 0))
            {
                if (check.AcceptsAll)
                {
                    if (candidate is IAnonymousFunctionOperation fn && AcceptsAll(fn.Body))
                    {
                        what = check.Message ?? "a certificate callback that accepts every certificate";
                        break;
                    }
                    if (candidate is IMethodReferenceOperation mr
                        && (rule.Misuse!.AcceptsAllMethods == null || !mr.Method.Parameters.Any(p => SymbolMatch.MetadataName(p.Type) == rule.Misuse.AcceptsAllMethods))
                        && MethodBodyOf(mr.Method) is { } mbody && AcceptsAll(mbody))
                    {
                        what = check.Message ?? "a certificate callback that accepts every certificate";
                        break;
                    }
                }
                if (check.ReturnsOnly.Count > 0)
                {
                    if (candidate is IAnonymousFunctionOperation af && ReturnsOnly(af.Body, check.ReturnsOnly))
                    {
                        what = check.Message ?? "a parse-only callback";
                        break;
                    }
                    if (candidate is IMethodReferenceOperation mr && MethodBodyOf(mr.Method) is { } mbody && ReturnsOnly(mbody, check.ReturnsOnly))
                    {
                        what = check.Message ?? "a parse-only callback";
                        break;
                    }
                }
                if (check.Created.Count > 0 && candidate is IObjectCreationOperation { Type: { } type } && check.Created.Contains(SymbolMatch.MetadataName(type)))
                {
                    what = check.Message ?? $"new {_ctx.Name(type)}";
                    break;
                }
                if (check.Constant != null && Equals(Constant(candidate), check.Constant))
                {
                    what = check.Message ?? FormatConstant(check.Constant);
                    break;
                }
                if (check.Matches != null && Constant(candidate) is string str && check.Matches.IsMatch(str))
                {
                    what = check.Message ?? $"\"{str}\"";
                    break;
                }
                if (check.Is != null && SinkConditions.Reads(candidate, check.Is))
                {
                    what = check.Message ?? check.Is.ToString();
                    break;
                }
                if (check.TypeOf.Count > 0 && candidate is ITypeOfOperation { TypeOperand: INamedTypeSymbol typeofType }
                    && check.TypeOf.Any(t => DerivesOrEquals(typeofType, t)))
                {
                    what = check.Message ?? $"typeof({_ctx.Name(typeofType)})";
                    break;
                }
            }
            if (what == null) return;
            if (check.With != null || check.Without != null)
            {
                var key = receiver == null ? null : facts.Key(receiver);
                if (check.With != null && (key == null || !SetTo(facts, key, check.With))) return;
                if (check.Without != null && key != null && SetTo(facts, key, check.Without)) return;
            }
            if (check.OutsideIf.Count > 0 && IsGuardedByIf(site.Syntax, site, check.OutsideIf)) return;
            if (check.WithCall.Count > 0 && !HasWithCall(site, receiver, check.WithCall)) return;
            if (check.UnlessDeletedCookie && IsDeletedCookie(site, receiver)) return;
            if (check.UnlessPassedTo.Count > 0 && IsPassedTo(site, receiver, check.UnlessPassedTo)) return;
            var withSuffix = check.With != null
                ? $" with {check.With.Property} {(check.With.Matches != null ? $"matching {check.With.Matches}" : string.Join(" or ", check.With.Values))}"
                : "";
            Report(rule, at, $"{what} {where}{withSuffix}", check.Message);
        }

        private static string FormatConstant(object constant) => constant switch
        {
            bool b => b ? "true" : "false",
            string s => $"\"{s}\"",
            _ => Convert.ToString(constant, System.Globalization.CultureInfo.InvariantCulture) ?? "",
        };

        // ---- Call predicates (`type-args`, `non-constant-args`, `outside-if`, `with-call`, `without-call`, `missing-properties`, `unless-deleted-cookie`, `unless-passed-to`) ----

        private void CollectReturnsOnlyCallbacks(SyntaxNode root)
        {
            foreach (var node in root.DescendantNodes())
            {
                _ct.ThrowIfCancellationRequested();
                switch (node)
                {
                    case AssignmentExpressionSyntax assignment when RightmostName(assignment.Left) is { } assigned
                        && _owner._returnsOnlyAssignedNames.Contains(assigned)
                        && Model.GetOperation(assignment, _ct) is IAssignmentOperation op
                        && SinkConditions.Unwrap(op.Target) is IPropertyReferenceOperation prop:
                        foreach (var rule in _rules)
                            foreach (var v in rule.Misuse!.Values)
                                if (v.ReturnsOnly.Count > 0 && v.Member.Kind == MemberKind.PropertySet && SymbolMatch.Matches(v.Member, prop.Property))
                                    RecordReturnsOnlyCallbacks(rule.RuleId, op.Value);
                        break;
                    case BaseObjectCreationExpressionSyntax creation when CreatedReturnsOnly(creation):
                        switch (Bound(creation))
                        {
                            case IDelegateCreationOperation { Type: { } type } d when creation.ArgumentList is { Arguments.Count: 1 }:
                                foreach (var rule in _rules)
                                    foreach (var v in rule.Misuse!.Values)
                                        if (v.ReturnsOnly.Count > 0 && v.Member.Kind == MemberKind.Constructor && SymbolMatch.MetadataName(type) == v.Member.TypeName && v.Args.Contains(0))
                                            RecordReturnsOnlyCallbacks(rule.RuleId, d.Target);
                                break;
                            case IObjectCreationOperation { Constructor: { } ctor } created:
                                foreach (var rule in _rules)
                                    foreach (var v in rule.Misuse!.Values)
                                        if (v.ReturnsOnly.Count > 0 && v.Member.Kind == MemberKind.Constructor && SymbolMatch.Matches(v.Member, ctor))
                                            foreach (var ord in v.Args)
                                                if (SinkConditions.ArgumentValue(created, ord) is { } argVal)
                                                    RecordReturnsOnlyCallbacks(rule.RuleId, argVal);
                                break;
                        }
                        break;
                    case InvocationExpressionSyntax invocation when RightmostName(invocation.Expression) is { } name
                        && _owner.ReturnsOnlyInvoked(name)
                        && Bound(invocation) is IInvocationOperation call:
                        foreach (var rule in _rules)
                            foreach (var v in rule.Misuse!.Values)
                                if (v.ReturnsOnly.Count > 0 && v.Member.Kind == MemberKind.Method && SymbolMatch.Matches(v.Member, call.TargetMethod))
                                    foreach (var ord in v.Args)
                                        if (SinkConditions.ArgumentValue(call, ord) is { } argVal)
                                            RecordReturnsOnlyCallbacks(rule.RuleId, argVal);
                        break;
                }
            }
        }

        private bool CreatedReturnsOnly(BaseObjectCreationExpressionSyntax creation) => creation switch
        {
            ObjectCreationExpressionSyntax explicitType => RightmostName(explicitType.Type) is { } name
                && (_owner._returnsOnlyCreatedNames.Contains(name) || _aliases.Contains(name)),
            _ => _owner._returnsOnlyCreatedNames.Count > 0 && creation.ArgumentList is { Arguments.Count: > 0 },
        };

        private void RecordReturnsOnlyCallbacks(string ruleId, IOperation value)
        {
            var facts = Facts(value);
            foreach (var candidate in Candidates(value, facts, 0))
            {
                if (candidate is IAnonymousFunctionOperation af)
                    _returnsOnlyCallbacks.Add((ruleId, af.Syntax));
                else if (candidate is IMethodReferenceOperation mr)
                    foreach (var sr in mr.Method.DeclaringSyntaxReferences)
                        if (sr.SyntaxTree == _tree) _returnsOnlyCallbacks.Add((ruleId, sr.GetSyntax(_ct)));
            }
        }

        private static bool IsAssignedToReturnsOnlyProperty(RuleModel rule, IDelegateCreationOperation d)
        {
            var parent = d.Parent;
            while (parent is IConversionOperation) parent = parent.Parent;
            if (parent is IAssignmentOperation assign && SinkConditions.Unwrap(assign.Target) is IPropertyReferenceOperation prop)
                return rule.Misuse!.Values.Any(v => v.ReturnsOnly.Count > 0 && v.Member.Kind == MemberKind.PropertySet && SymbolMatch.Matches(v.Member, prop.Property));
            return false;
        }

        private bool IsInsideReturnsOnlyCallback(RuleModel rule, SyntaxNode syntax)
        {
            var checks = rule.Misuse!.Values.Where(v => v.ReturnsOnly.Count > 0).ToList();
            if (checks.Count == 0) return false;
            for (var n = syntax.Parent; n != null; n = n.Parent)
            {
                if (_returnsOnlyCallbacks.Contains((rule.RuleId, n))) return true;
                if (n is AnonymousFunctionExpressionSyntax && Model.GetTypeInfo(n, _ct).ConvertedType is { } converted)
                {
                    var delegateName = SymbolMatch.MetadataName(converted);
                    foreach (var check in checks)
                    {
                        if (check.Member.Kind == MemberKind.Constructor && check.Member.TypeName == delegateName
                            && Model.GetOperation(n, _ct) is IAnonymousFunctionOperation af
                            && !ReturnsOnly(af.Body, check.ReturnsOnly))
                            return true;
                    }
                }
            }
            return false;
        }

        private static bool TypeArgsMatch(IMethodSymbol method, IReadOnlyList<TypeArgCheck> checks)
        {
            foreach (var check in checks)
            {
                if (check.Arg >= method.TypeArguments.Length) return false;
                if (method.TypeArguments[check.Arg] is not INamedTypeSymbol nt || !DerivesOrEquals(nt, check.Type)) return false;
            }
            return true;
        }

        private bool CallPredicatesHold(CallCheck check, IOperation op, SyntaxNode syntax, IOperation? receiver)
        {
            if (check.NonConstantArgs.Count > 0 && AllArgsSafe(op, check.NonConstantArgs, check.SafeArgCalls)) return false;
            if (check.OutsideIf.Count > 0 && IsGuardedByIf(syntax, op, check.OutsideIf)) return false;
            if (check.WithCall.Count > 0 && !HasWithCall(op, receiver, check.WithCall)) return false;
            if (check.WithoutCall.Count > 0 && HasAnyCall(op, check.WithoutCall)) return false;
            if (check.MissingProperties.Count > 0 && !MissingAnyProperty(op, receiver, check.MissingProperties)) return false;
            if (check.UnlessDeletedCookie && IsDeletedCookie(op, receiver)) return false;
            if (check.UnlessPassedTo.Count > 0 && IsPassedTo(op, receiver, check.UnlessPassedTo)) return false;
            return true;
        }

        /// Whether the enclosing body invokes any of `methods` (on any receiver).
        private bool HasAnyCall(IOperation site, IReadOnlyList<MemberPattern> methods) =>
            Facts(site).Invocations.Any(inv => !ReferenceEquals(inv, site) && methods.Any(p => SymbolMatch.Matches(p, inv.TargetMethod)));

        /// Whether at least one property in `required` is never assigned on `receiver` in the enclosing body.
        private bool MissingAnyProperty(IOperation site, IOperation? receiver, IReadOnlyList<string> required)
        {
            if (receiver == null) return true;
            var facts = Facts(site);
            var key = facts.Key(receiver);
            if (key == null) return true;
            return required.Any(prop => !facts.PropertyValues(key, prop).Any());
        }

        /// Whether `receiver` is passed as an argument to any call matching `methods` in the enclosing body.
        private bool IsPassedTo(IOperation site, IOperation? receiver, IReadOnlyList<MemberPattern> methods)
        {
            if (receiver == null) return false;
            var facts = Facts(site);
            var key = facts.Key(receiver);
            if (key == null) return false;
            var canonical = facts.CanonicalKey(key);
            foreach (var inv in facts.Invocations)
            {
                if (!methods.Any(p => SymbolMatch.Matches(p, inv.TargetMethod))) continue;
                foreach (var arg in inv.Arguments)
                {
                    if (facts.Key(arg.Value) is { } argKey && facts.CanonicalKey(argKey) == canonical) return true;
                }
            }
            return false;
        }

        /// Whether `receiver` configures an already-expired cookie (past `Expires` or non-positive `MaxAge`).
        /// `MinValue` / parameterless `new DateTime()` counts as a past-date deletion only when the object's `Expires`
        /// property is `Nullable<DateTimeOffset>` (`CookieOptions.Expires`); on `System.DateTime` (`HttpCookie.Expires`),
        /// `DateTime.MinValue` creates a session cookie rather than deleting it.
        private bool IsDeletedCookie(IOperation site, IOperation? receiver)
        {
            if (receiver == null) return false;
            var facts = Facts(site);
            var key = facts.Key(receiver);
            if (key == null) return false;
            var allowMinValue = receiver.Type != null && receiver.Type.GetMembers("Expires").OfType<IPropertySymbol>()
                .Any(p => p.Type is INamedTypeSymbol { ConstructedFrom.SpecialType: SpecialType.System_Nullable_T, TypeArguments: [var inner] }
                    && SymbolMatch.MetadataName(inner) == "System.DateTimeOffset");
            if (facts.PropertyValues(key, "Expires").SelectMany(v => Candidates(v, facts, 0)).Any(c => IsPastDate(c, allowMinValue))) return true;
            if (facts.PropertyValues(key, "MaxAge").SelectMany(v => Candidates(v, facts, 0)).Any(IsNonPositiveTimeSpan)) return true;
            return false;
        }

        private static bool IsPastDate(IOperation op, bool allowMinValue)
        {
            op = SinkConditions.Unwrap(op)!;
            switch (op)
            {
                case IDefaultValueOperation d when allowMinValue && IsDateType(d.Type):
                    return true;
                case IFieldReferenceOperation f when IsDateType(f.Field.ContainingType)
                    && (f.Field.Name == "UnixEpoch" || (allowMinValue && f.Field.Name == "MinValue")):
                case IPropertyReferenceOperation p when IsDateType(p.Property.ContainingType)
                    && (p.Property.Name == "UnixEpoch" || (allowMinValue && p.Property.Name == "MinValue")):
                    return true;
                case IInvocationOperation inv when IsDateType(inv.TargetMethod.ContainingType):
                    if (inv.TargetMethod.Name is "AddDays" or "AddYears" or "AddMonths" or "AddHours" or "AddMinutes" or "AddSeconds" or "AddMilliseconds" or "AddMicroseconds" or "AddTicks")
                        return inv.Arguments.Length == 1 && TryNumber(inv.Arguments[0].Value, out var delta) && delta < 0;
                    if (inv.TargetMethod.Name is "FromUnixTimeSeconds" or "FromUnixTimeMilliseconds")
                        return inv.Arguments.Length == 1 && TryNumber(inv.Arguments[0].Value, out var unix) && unix <= 0;
                    if (inv.TargetMethod.Name == "Add" && inv.Arguments.Length == 1)
                        return IsStrictlyNegativeTimeSpan(inv.Arguments[0].Value);
                    if (inv.TargetMethod.Name == "Subtract" && inv.Arguments.Length == 1 && IsCurrentDateRead(inv.Instance))
                        return IsPositiveTimeSpan(inv.Arguments[0].Value);
                    return false;
                case IBinaryOperation { OperatorKind: BinaryOperatorKind.Subtract } sub when IsDateType(sub.Type) && IsCurrentDateRead(sub.LeftOperand):
                    return IsPositiveTimeSpan(sub.RightOperand);
                case IObjectCreationOperation ctor when IsDateType(ctor.Type):
                    if (ctor.Arguments.Length == 0) return allowMinValue;
                    if (ctor.Arguments.Length is 1 or 2 && IsDateType(ctor.Arguments[0].Value.Type))
                        return IsPastDate(ctor.Arguments[0].Value, allowMinValue);
                    if (ctor.Arguments.Length >= 3 && TryNumber(ctor.Arguments[0].Value, out var year))
                        return allowMinValue ? year <= 1970 : year > 1 && year <= 1970;
                    if (ctor.Arguments.Length is 1 or 2 && TryNumber(ctor.Arguments[0].Value, out var ticks))
                        return allowMinValue ? ticks <= 0 : ticks < 0;
                    return false;
                default:
                    return false;
            }
        }

        private static bool IsDateType(ITypeSymbol? type) =>
            type != null && SymbolMatch.MetadataName(type) is "System.DateTime" or "System.DateTimeOffset";

        private static bool IsTimeSpanType(ITypeSymbol? type) =>
            type != null && SymbolMatch.MetadataName(type) == "System.TimeSpan";

        private static bool IsCurrentDateRead(IOperation? op) =>
            SinkConditions.Unwrap(op) is IPropertyReferenceOperation p && IsDateType(p.Property.ContainingType) && p.Property.Name is "Now" or "UtcNow" or "Today";

        private static bool IsNonPositiveTimeSpan(IOperation op) =>
            TryTimeSpanSign(op, out var sign) && sign <= 0;

        private static bool IsStrictlyNegativeTimeSpan(IOperation op) =>
            TryTimeSpanSign(op, out var sign) && sign < 0;

        private static bool IsPositiveTimeSpan(IOperation op) =>
            TryTimeSpanSign(op, out var sign) && sign > 0;

        private static bool TryTimeSpanSign(IOperation op, out int sign)
        {
            op = SinkConditions.Unwrap(op)!;
            sign = 0;
            switch (op)
            {
                case IDefaultValueOperation d when IsTimeSpanType(d.Type):
                    sign = 0;
                    return true;
                case IFieldReferenceOperation f when IsTimeSpanType(f.Field.ContainingType):
                    if (f.Field.Name == "Zero") { sign = 0; return true; }
                    if (f.Field.Name == "MinValue") { sign = -1; return true; }
                    if (f.Field.Name == "MaxValue") { sign = 1; return true; }
                    return false;
                case IUnaryOperation { OperatorKind: UnaryOperatorKind.Minus } neg when IsTimeSpanType(neg.Type):
                    if (TryTimeSpanSign(neg.Operand, out var inner)) { sign = -inner; return true; }
                    return false;
                case IInvocationOperation inv when IsTimeSpanType(inv.TargetMethod.ContainingType):
                    if (inv.TargetMethod.Name is "FromDays" or "FromHours" or "FromMinutes" or "FromSeconds" or "FromMilliseconds" or "FromMicroseconds" or "FromTicks"
                        && inv.Arguments.Length == 1 && TryNumber(inv.Arguments[0].Value, out var v))
                    {
                        sign = Math.Sign(v);
                        return true;
                    }
                    if (inv.TargetMethod.Name == "Negate" && inv.Instance != null && TryTimeSpanSign(inv.Instance, out var negSign))
                    {
                        sign = -negSign;
                        return true;
                    }
                    return false;
                case IObjectCreationOperation ctor when IsTimeSpanType(ctor.Type):
                {
                    if (ctor.Arguments.Length == 0) { sign = 0; return true; }
                    var nums = new double[ctor.Arguments.Length];
                    for (var i = 0; i < ctor.Arguments.Length; i++)
                        if (!TryNumber(ctor.Arguments[i].Value, out nums[i])) return false;
                    double total = nums.Length switch
                    {
                        1 => nums[0],
                        3 => nums[0] * 3600.0 + nums[1] * 60.0 + nums[2],
                        4 => nums[0] * 86400.0 + nums[1] * 3600.0 + nums[2] * 60.0 + nums[3],
                        5 => (nums[0] * 86400.0 + nums[1] * 3600.0 + nums[2] * 60.0 + nums[3]) * 1000.0 + nums[4],
                        6 => ((nums[0] * 86400.0 + nums[1] * 3600.0 + nums[2] * 60.0 + nums[3]) * 1000.0 + nums[4]) * 1000.0 + nums[5],
                        _ => double.NaN,
                    };
                    if (double.IsNaN(total)) return false;
                    sign = Math.Sign(total);
                    return true;
                }
                default:
                    return false;
            }
        }

        private static bool TryNumber(IOperation? op, out double value)
        {
            switch (Constant(op))
            {
                case sbyte v: value = v; return true;
                case byte v: value = v; return true;
                case short v: value = v; return true;
                case ushort v: value = v; return true;
                case int v: value = v; return true;
                case uint v: value = v; return true;
                case long v: value = v; return true;
                case ulong v: value = v; return true;
                case float v: value = v; return true;
                case double v: value = v; return true;
                case decimal v: value = (double)v; return true;
                default: value = 0; return false;
            }
        }

        private bool AllArgsSafe(IOperation call, IReadOnlyList<int> ordinals, IReadOnlyList<MemberPattern> safeCalls)
        {
            BodyFacts? facts = null;
            foreach (var ordinal in ordinals)
            {
                var arg = SinkConditions.ArgumentValue(call, ordinal);
                if (arg == null) continue;
                facts ??= Facts(call);
                if (!IsConstantOrSafe(arg, facts, safeCalls, 0, new HashSet<ILocalSymbol>(SymbolEqualityComparer.Default)))
                    return false;
            }
            return true;
        }

        private bool AllDynamicArgsSafe(IOperation site, System.Collections.Immutable.ImmutableArray<IOperation> arguments, IReadOnlyList<int> ordinals, IReadOnlyList<MemberPattern> safeCalls)
        {
            BodyFacts? facts = null;
            foreach (var ordinal in ordinals)
            {
                if (ordinal >= arguments.Length) continue;
                facts ??= Facts(site);
                if (!IsConstantOrSafe(arguments[ordinal], facts, safeCalls, 0, new HashSet<ILocalSymbol>(SymbolEqualityComparer.Default)))
                    return false;
            }
            return true;
        }

        /// Whether `op` is built solely from compile-time constants (`string.Empty` included) and calls matching
        /// `safeCalls`, through conversions, `?:`, `??`, string `+`, interpolated strings, `string.Concat`/`Format`/
        /// `Join`, locals assigned only safe values, and immediately-preceding unconditional field assignments.
        private bool IsConstantOrSafe(IOperation? op, BodyFacts facts, IReadOnlyList<MemberPattern> safeCalls, int depth, HashSet<ILocalSymbol> visiting, bool allowInlineArray = false)
        {
            if (depth > 16) return false;
            while (op is IConversionOperation or IParenthesizedOperation)
            {
                if (op.ConstantValue.HasValue) return true;
                op = op is IConversionOperation c ? c.Operand : ((IParenthesizedOperation)op).Operand;
            }
            if (op == null) return false;
            if (op.ConstantValue.HasValue) return true;
            switch (op)
            {
                case IDefaultValueOperation:
                    return true;
                case IFieldReferenceOperation fieldRef:
                    if (fieldRef.Field.Name == "Empty" && fieldRef.Field.ContainingType.SpecialType == SpecialType.System_String)
                        return true;
                    return safeCalls.Count > 0 && TryPriorFieldAssignment(fieldRef, facts, safeCalls, depth, visiting);
                case IConditionalOperation cond:
                    return IsConstantOrSafe(cond.WhenTrue, facts, safeCalls, depth + 1, visiting)
                        && IsConstantOrSafe(cond.WhenFalse, facts, safeCalls, depth + 1, visiting);
                case ICoalesceOperation coal:
                    return IsConstantOrSafe(coal.Value, facts, safeCalls, depth + 1, visiting)
                        && IsConstantOrSafe(coal.WhenNull, facts, safeCalls, depth + 1, visiting);
                case ILocalReferenceOperation local:
                {
                    if (facts.LocalValues(local.Local) is not { Count: > 0 } values) return false;
                    if (!visiting.Add(local.Local)) return false;
                    try
                    {
                        return values.All(v => IsConstantOrSafe(v, facts, safeCalls, depth + 1, visiting));
                    }
                    finally
                    {
                        visiting.Remove(local.Local);
                    }
                }
                case IBinaryOperation { OperatorKind: BinaryOperatorKind.Add } add when add.Type?.SpecialType == SpecialType.System_String:
                    return IsConstantOrSafe(add.LeftOperand, facts, safeCalls, depth + 1, visiting)
                        && IsConstantOrSafe(add.RightOperand, facts, safeCalls, depth + 1, visiting);
                case IInterpolatedStringOperation interp:
                    foreach (var part in interp.Parts)
                    {
                        if (part is IInterpolatedStringTextOperation) continue;
                        if (part is IInterpolationOperation hole)
                        {
                            if (!IsConstantOrSafe(hole.Expression, facts, safeCalls, depth + 1, visiting)) return false;
                            continue;
                        }
                        return false;
                    }
                    return true;
                case IInvocationOperation inv:
                    if (safeCalls.Count > 0 && safeCalls.Any(p => SymbolMatch.Matches(p, inv.TargetMethod)))
                        return true;
                    if (inv.TargetMethod.ContainingType?.SpecialType == SpecialType.System_String
                        && inv.TargetMethod.Name is "Concat" or "Format" or "Join")
                    {
                        return inv.Arguments.Length > 0 && inv.Arguments.All(a =>
                            (a.Parameter?.Type is { } pt && SymbolMatch.MetadataName(pt) == "System.IFormatProvider")
                            || IsConstantOrSafe(a.Value, facts, safeCalls, depth + 1, visiting, allowInlineArray: true));
                    }
                    return false;
                case IArrayCreationOperation { Initializer: { } init } when allowInlineArray:
                    return init.ElementValues.All(e => IsConstantOrSafe(e, facts, safeCalls, depth + 1, visiting));
                case ICollectionExpressionOperation coll when allowInlineArray:
                    return coll.Elements.All(e => e is not ISpreadOperation && IsConstantOrSafe(e, facts, safeCalls, depth + 1, visiting));
                default:
                    return false;
            }
        }

        /// Checks whether `fieldRef` (an instance field of `this` or a static field) is unconditionally assigned by the
        /// immediately preceding simple-assignment statement in the same block (e.g. Razor's generated
        /// `__tagHelperStringValueBuffer = EndWriteTagHelperAttribute();`).
        private bool TryPriorFieldAssignment(IFieldReferenceOperation fieldRef, BodyFacts facts, IReadOnlyList<MemberPattern> safeCalls, int depth, HashSet<ILocalSymbol> visiting)
        {
            if (fieldRef.Instance is not (null or IInstanceReferenceOperation { ReferenceKind: InstanceReferenceKind.ContainingTypeInstance }))
                return false;
            var currentStmt = fieldRef.Syntax.FirstAncestorOrSelf<StatementSyntax>();
            if (currentStmt?.Parent is not BlockSyntax block) return false;
            var index = block.Statements.IndexOf(currentStmt);
            if (index <= 0) return false;
            if (block.Statements[index - 1] is ExpressionStatementSyntax { Expression: AssignmentExpressionSyntax { RawKind: (int)SyntaxKind.SimpleAssignmentExpression } assign }
                && Model.GetOperation(assign, _ct) is ISimpleAssignmentOperation assignOp
                && SinkConditions.Unwrap(assignOp.Target) is IFieldReferenceOperation assignedField
                && SymbolEqualityComparer.Default.Equals(assignedField.Field, fieldRef.Field)
                && (assignedField.Instance == null) == (fieldRef.Instance == null)
                && (assignedField.Instance == null || assignedField.Instance is IInstanceReferenceOperation { ReferenceKind: InstanceReferenceKind.ContainingTypeInstance }))
            {
                return IsConstantOrSafe(assignOp.Value, facts, safeCalls, depth + 1, visiting);
            }
            return false;
        }

        /// Whether `syntax` is inside a branch guarded by one of `guards` (an `if`/`else`/early-exit condition
        /// matching a method or property guard, or an active `#if SYMBOL` preprocessor block).
        private bool IsGuardedByIf(SyntaxNode syntax, IOperation op, IReadOnlyList<OutsideIfGuard> guards)
        {
            if (guards.Any(g => g.Preprocessor != null) && IsGuardedByPreprocessor(syntax, guards))
                return true;
            BodyFacts? facts = null;
            BodyFacts GetFacts() => facts ??= Facts(op);
            for (SyntaxNode child = syntax, parent = syntax.Parent!; parent != null; child = parent, parent = parent.Parent!)
            {
                switch (parent)
                {
                    case BaseMethodDeclarationSyntax or AccessorDeclarationSyntax or BaseTypeDeclarationSyntax:
                        return false;
                    case IfStatementSyntax ifStmt:
                        if (ifStmt.Statement == child && ConditionGuarantees(ifStmt.Condition, true, guards, GetFacts)) return true;
                        if (ifStmt.Else == child && ConditionGuarantees(ifStmt.Condition, false, guards, GetFacts)) return true;
                        break;
                    case ConditionalExpressionSyntax conditional:
                        if (conditional.WhenTrue == child && ConditionGuarantees(conditional.Condition, true, guards, GetFacts)) return true;
                        if (conditional.WhenFalse == child && ConditionGuarantees(conditional.Condition, false, guards, GetFacts)) return true;
                        break;
                    case BlockSyntax block when child is StatementSyntax stmt:
                        if (HasEarlyExitGuard(block.Statements, block.Statements.IndexOf(stmt), guards, GetFacts)) return true;
                        break;
                    case SwitchSectionSyntax section when child is StatementSyntax stmt:
                        if (HasEarlyExitGuard(section.Statements, section.Statements.IndexOf(stmt), guards, GetFacts)) return true;
                        break;
                    case CompilationUnitSyntax unit when child is GlobalStatementSyntax globalStmt:
                        var idx = unit.Members.IndexOf(globalStmt);
                        for (var k = idx - 1; k >= 0; k--)
                            if (unit.Members[k] is GlobalStatementSyntax { Statement: IfStatementSyntax guard } && GuardProtectsFollowing(guard, guards, GetFacts))
                                return true;
                        return false;
                }
            }
            return false;
        }

        private bool IsGuardedByPreprocessor(SyntaxNode syntax, IReadOnlyList<OutsideIfGuard> guards)
        {
            var symbols = guards.Where(g => g.Preprocessor != null).Select(g => g.Preprocessor!).ToHashSet(StringComparer.Ordinal);
            var stack = new Stack<(bool ElseGuaranteed, bool CurrentGuaranteed)>();
            for (var d = _tree.GetRoot(_ct).GetFirstDirective(); d != null && d.SpanStart < syntax.SpanStart; d = d.GetNextDirective())
            {
                switch (d)
                {
                    case IfDirectiveTriviaSyntax ifDir:
                        stack.Push((DirectiveGuarantees(ifDir.Condition, false, symbols), DirectiveGuarantees(ifDir.Condition, true, symbols)));
                        break;
                    case ElifDirectiveTriviaSyntax elifDir:
                        if (stack.Count > 0) stack.Pop();
                        stack.Push((false, DirectiveGuarantees(elifDir.Condition, true, symbols)));
                        break;
                    case ElseDirectiveTriviaSyntax:
                        if (stack.Count > 0)
                        {
                            var (elseGuaranteed, _) = stack.Pop();
                            stack.Push((false, elseGuaranteed));
                        }
                        break;
                    case EndIfDirectiveTriviaSyntax:
                        if (stack.Count > 0) stack.Pop();
                        break;
                }
            }
            return stack.Any(frame => frame.CurrentGuaranteed);
        }

        private static bool DirectiveGuarantees(ExpressionSyntax expr, bool expected, HashSet<string> symbols) => expr switch
        {
            ParenthesizedExpressionSyntax p => DirectiveGuarantees(p.Expression, expected, symbols),
            IdentifierNameSyntax id => expected && symbols.Contains(id.Identifier.ValueText),
            PrefixUnaryExpressionSyntax { RawKind: (int)SyntaxKind.LogicalNotExpression } not => DirectiveGuarantees(not.Operand, !expected, symbols),
            BinaryExpressionSyntax { RawKind: (int)SyntaxKind.LogicalAndExpression } and => expected
                ? DirectiveGuarantees(and.Left, true, symbols) || DirectiveGuarantees(and.Right, true, symbols)
                : DirectiveGuarantees(and.Left, false, symbols) && DirectiveGuarantees(and.Right, false, symbols),
            BinaryExpressionSyntax { RawKind: (int)SyntaxKind.LogicalOrExpression } or => expected
                ? DirectiveGuarantees(or.Left, true, symbols) && DirectiveGuarantees(or.Right, true, symbols)
                : DirectiveGuarantees(or.Left, false, symbols) || DirectiveGuarantees(or.Right, false, symbols),
            _ => false,
        };

        private bool HasEarlyExitGuard(SyntaxList<StatementSyntax> statements, int index, IReadOnlyList<OutsideIfGuard> guards, Func<BodyFacts> getFacts)
        {
            for (var k = index - 1; k >= 0; k--)
                if (statements[k] is IfStatementSyntax guard && GuardProtectsFollowing(guard, guards, getFacts))
                    return true;
            return false;
        }

        private bool GuardProtectsFollowing(IfStatementSyntax guard, IReadOnlyList<OutsideIfGuard> guards, Func<BodyFacts> getFacts)
        {
            if (AlwaysExits(guard.Statement) && ConditionGuarantees(guard.Condition, false, guards, getFacts)) return true;
            if (guard.Else != null && AlwaysExits(guard.Else.Statement) && ConditionGuarantees(guard.Condition, true, guards, getFacts)) return true;
            return false;
        }

        private static bool AlwaysExits(StatementSyntax statement) => statement switch
        {
            ReturnStatementSyntax or ThrowStatementSyntax or BreakStatementSyntax or ContinueStatementSyntax => true,
            BlockSyntax block => block.Statements.Any(AlwaysExits),
            IfStatementSyntax ifStmt => ifStmt.Else != null && AlwaysExits(ifStmt.Statement) && AlwaysExits(ifStmt.Else.Statement),
            _ => false,
        };

        private bool ConditionGuarantees(ExpressionSyntax condition, bool expected, IReadOnlyList<OutsideIfGuard> guards, Func<BodyFacts> getFacts) =>
            Model.GetOperation(condition, _ct) is { } op && OperationGuarantees(op, expected, guards, getFacts, 0);

        /// Whether `op` evaluating to `expected` guarantees that one of `guards` holds.
        private static bool OperationGuarantees(IOperation op, bool expected, IReadOnlyList<OutsideIfGuard> guards, Func<BodyFacts> getFacts, int depth)
        {
            if (depth > 16) return false;
            while (op is IConversionOperation c) op = c.Operand;
            switch (op)
            {
                case IInvocationOperation call:
                {
                    if (!expected) return false;
                    foreach (var guard in guards)
                    {
                        if (guard.Member is { Kind: MemberKind.Method } && SymbolMatch.Matches(guard.Member, call.TargetMethod))
                        {
                            if (guard.Arg < 0) return true;
                            if (SinkConditions.ArgumentValue(call, guard.Arg) is { } argVal && GuardValueMatches(argVal, guard, getFacts()))
                                return true;
                        }
                    }
                    if (call.TargetMethod.ContainingType?.SpecialType == SpecialType.System_String && call.TargetMethod.Name == "Equals")
                    {
                        IOperation? left = null;
                        IOperation? right = null;
                        if (call.TargetMethod.IsStatic && call.Arguments.Length >= 2)
                        {
                            left = call.Arguments[0].Value;
                            right = call.Arguments[1].Value;
                        }
                        else if (!call.TargetMethod.IsStatic && call.Instance != null && call.Arguments.Length >= 1)
                        {
                            left = call.Instance;
                            right = call.Arguments[0].Value;
                        }
                        if (left != null && right != null && PropertyComparisonMatches(left, right, guards, getFacts))
                            return true;
                    }
                    return false;
                }
                case IUnaryOperation { OperatorKind: UnaryOperatorKind.Not } not:
                    return OperationGuarantees(not.Operand, !expected, guards, getFacts, depth + 1);
                case IBinaryOperation { OperatorKind: BinaryOperatorKind.ConditionalAnd } and:
                    return expected
                        ? OperationGuarantees(and.LeftOperand, true, guards, getFacts, depth + 1)
                            || OperationGuarantees(and.RightOperand, true, guards, getFacts, depth + 1)
                        : OperationGuarantees(and.LeftOperand, false, guards, getFacts, depth + 1)
                            && OperationGuarantees(and.RightOperand, false, guards, getFacts, depth + 1);
                case IBinaryOperation { OperatorKind: BinaryOperatorKind.ConditionalOr } or:
                    return expected
                        ? OperationGuarantees(or.LeftOperand, true, guards, getFacts, depth + 1)
                            && OperationGuarantees(or.RightOperand, true, guards, getFacts, depth + 1)
                        : OperationGuarantees(or.LeftOperand, false, guards, getFacts, depth + 1)
                            || OperationGuarantees(or.RightOperand, false, guards, getFacts, depth + 1);
                case IBinaryOperation { OperatorKind: BinaryOperatorKind.Equals or BinaryOperatorKind.NotEquals } eq:
                {
                    var isEq = eq.OperatorKind == BinaryOperatorKind.Equals;
                    if (Constant(eq.RightOperand) is bool r) return OperationGuarantees(eq.LeftOperand, (isEq ? r : !r) == expected, guards, getFacts, depth + 1);
                    if (Constant(eq.LeftOperand) is bool l) return OperationGuarantees(eq.RightOperand, (isEq ? l : !l) == expected, guards, getFacts, depth + 1);
                    if (isEq == expected && PropertyComparisonMatches(eq.LeftOperand, eq.RightOperand, guards, getFacts)) return true;
                    return false;
                }
                case IIsPatternOperation isPat:
                {
                    if (isPat.Pattern is IConstantPatternOperation { Value: { } val } && Constant(val) is bool b)
                        return OperationGuarantees(isPat.Value, b == expected, guards, getFacts, depth + 1);
                    return PatternGuardMatches(isPat.Value, isPat.Pattern, expected, guards, getFacts);
                }
                case ILocalReferenceOperation local when getFacts().LocalValues(local.Local) is [var single]:
                    return OperationGuarantees(single, expected, guards, getFacts, depth + 1);
                default:
                    return false;
            }
        }

        private static bool PropertyComparisonMatches(IOperation a, IOperation b, IReadOnlyList<OutsideIfGuard> guards, Func<BodyFacts> getFacts)
        {
            foreach (var guard in guards)
            {
                if (guard.Member is not { Kind: MemberKind.PropertyGet }) continue;
                if (SinkConditions.Reads(a, guard.Member) && GuardValueMatches(b, guard, getFacts())) return true;
                if (SinkConditions.Reads(b, guard.Member) && GuardValueMatches(a, guard, getFacts())) return true;
            }
            return false;
        }

        private static bool PatternGuardMatches(IOperation value, IPatternOperation pattern, bool expected, IReadOnlyList<OutsideIfGuard> guards, Func<BodyFacts> getFacts)
        {
            switch (pattern)
            {
                case INegatedPatternOperation neg:
                    return PatternGuardMatches(value, neg.Pattern, !expected, guards, getFacts);
                case IConstantPatternOperation { Value: { } val }:
                    return expected && PropertyComparisonMatches(value, val, guards, getFacts);
                case IBinaryPatternOperation { OperatorKind: BinaryOperatorKind.Or } orPat:
                    return expected
                        && PatternGuardMatches(value, orPat.LeftPattern, true, guards, getFacts)
                        && PatternGuardMatches(value, orPat.RightPattern, true, guards, getFacts);
                default:
                    return false;
            }
        }

        private static bool GuardValueMatches(IOperation value, OutsideIfGuard guard, BodyFacts facts)
        {
            var candidates = Candidates(value, facts, 0).ToList();
            if (candidates.Count == 0) return false;
            return candidates.All(c =>
                (guard.Matches != null && Constant(c) is string s && guard.Matches.IsMatch(s))
                || (guard.Is != null && SinkConditions.Reads(c, guard.Is)));
        }

        /// Whether the enclosing body invokes one of `companions` on the same receiver object or fluent chain as `site`,
        /// excluding companions in mutually exclusive branches of the same `if`/`else` or `switch`.
        private bool HasWithCall(IOperation site, IOperation? receiver, IReadOnlyList<MemberPattern> companions)
        {
            if (receiver == null) return false;
            var facts = Facts(site);
            var targetKey = ReceiverKey(receiver, facts);
            if (targetKey == null) return false;
            foreach (var inv in facts.Invocations)
            {
                if (ReferenceEquals(inv, site)) continue;
                if (!companions.Any(p => SymbolMatch.Matches(p, inv.TargetMethod))) continue;
                if (InOppositeBranch(site.Syntax, inv.Syntax)) continue;
                if (ReceiverKey(CallReceiver(inv), facts) == targetKey) return true;
            }
            return false;
        }

        private static bool InOppositeBranch(SyntaxNode a, SyntaxNode b)
        {
            Dictionary<IfStatementSyntax, bool>? ifBranches = null;
            Dictionary<SwitchStatementSyntax, SwitchSectionSyntax>? switchBranches = null;
            for (SyntaxNode child = a, parent = a.Parent!; parent != null; child = parent, parent = parent.Parent!)
            {
                if (parent is BaseMethodDeclarationSyntax or AccessorDeclarationSyntax or AnonymousFunctionExpressionSyntax or LocalFunctionStatementSyntax) break;
                if (parent is IfStatementSyntax ifStmt)
                {
                    if (ifStmt.Statement == child) (ifBranches ??= new())[ifStmt] = false;
                    else if (ifStmt.Else == child) (ifBranches ??= new())[ifStmt] = true;
                }
                else if (parent is SwitchStatementSyntax sw && child is SwitchSectionSyntax section)
                {
                    (switchBranches ??= new())[sw] = section;
                }
            }
            if (ifBranches == null && switchBranches == null) return false;
            for (SyntaxNode child = b, parent = b.Parent!; parent != null; child = parent, parent = parent.Parent!)
            {
                if (parent is BaseMethodDeclarationSyntax or AccessorDeclarationSyntax or AnonymousFunctionExpressionSyntax or LocalFunctionStatementSyntax) break;
                if (ifBranches != null && parent is IfStatementSyntax ifStmt && ifBranches.TryGetValue(ifStmt, out var aInElse))
                {
                    if (ifStmt.Statement == child && aInElse) return true;
                    if (ifStmt.Else == child && !aInElse) return true;
                }
                else if (switchBranches != null && parent is SwitchStatementSyntax sw && child is SwitchSectionSyntax section
                    && switchBranches.TryGetValue(sw, out var aSection) && aSection != section)
                {
                    return true;
                }
            }
            return false;
        }

        private static IOperation? CallReceiver(IInvocationOperation inv) =>
            inv.Instance ?? (inv.TargetMethod.IsExtensionMethod ? SinkConditions.ArgumentValue(inv, 0) : null);

        /// Unwraps fluent chained calls (`a.M1().M2()`) back to the chain's root receiver expression.
        private static IOperation? FluentRoot(IOperation? op)
        {
            for (var depth = 0; depth < 32; depth++)
            {
                op = SinkConditions.Unwrap(op);
                if (op is IInvocationOperation inv && CallReceiver(inv) is { } next && FluentCompatible(inv.Type, next.Type))
                {
                    op = next;
                    continue;
                }
                return op;
            }
            return op;
        }

        private static bool FluentCompatible(ITypeSymbol? ret, ITypeSymbol? recv)
        {
            if (ret == null || recv == null) return false;
            if (ret.SpecialType == SpecialType.System_Object || recv.SpecialType == SpecialType.System_Object) return false;
            return AssignableTo(ret, recv) || AssignableTo(recv, ret);
        }

        private static bool AssignableTo(ITypeSymbol from, ITypeSymbol to)
        {
            for (var t = from; t != null; t = t.BaseType)
                if (SymbolEqualityComparer.Default.Equals(t, to)) return true;
            return from.AllInterfaces.Any(i => SymbolEqualityComparer.Default.Equals(i, to));
        }

        /// Canonical receiver identity for `with-call:`, following fluent chains and single-assignment locals.
        private static string? ReceiverKey(IOperation? op, BodyFacts facts, int depth = 0)
        {
            if (op == null || depth > 16) return null;
            op = FluentRoot(op);
            if (op == null) return null;
            if (op is ILocalReferenceOperation local && facts.LocalValues(local.Local) is [var only])
            {
                var unwrapped = SinkConditions.Unwrap(only);
                if (unwrapped is IInvocationOperation inv && CallReceiver(inv) is { } next && FluentCompatible(inv.Type, next.Type))
                    return ReceiverKey(next, facts, depth + 1);
                if (unwrapped is ILocalReferenceOperation or IParameterReferenceOperation)
                    return ReceiverKey(unwrapped, facts, depth + 1);
            }
            if (facts.Key(op) is { } key) return facts.CanonicalKey(key);
            return "E" + op.Syntax.SpanStart.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        // ---- Attributes (`attributes:`) ----

        private void Attribute(AttributeSyntax attr)
        {
            var ctor = Model.GetSymbolInfo(attr, _ct).Symbol as IMethodSymbol;
            var attrClass = ctor?.ContainingType ?? Model.GetTypeInfo(attr, _ct).Type as INamedTypeSymbol;
            if (attrClass == null) return;
            foreach (var rule in _rules)
            {
                foreach (var check in rule.Misuse!.Attributes)
                {
                    if (!DerivesOrEquals(attrClass, check.Type)) continue;
                    if (!AttributeMatches(attr, ctor, check)) continue;
                    var desc = $"applies {_ctx.Name(attrClass)}";
                    Report(rule, attr.GetLocation(), check.Message != null ? $"{desc}: {check.Message}" : desc, check.Message);
                }
            }
        }

        private static bool DerivesOrEquals(INamedTypeSymbol type, string metadataName)
        {
            for (INamedTypeSymbol? t = type; t != null; t = t.BaseType)
                if (SymbolMatch.MetadataName(t) == metadataName) return true;
            return false;
        }

        private bool AttributeMatches(AttributeSyntax attr, IMethodSymbol? ctor, AttributeCheck check)
        {
            if (check.Args.Count == 0 && check.Named.Count == 0) return true;
            var positional = new Dictionary<int, List<ExpressionSyntax>>();
            var named = new Dictionary<string, ExpressionSyntax>(StringComparer.Ordinal);
            if (attr.ArgumentList != null)
            {
                var posIndex = 0;
                foreach (var arg in attr.ArgumentList.Arguments)
                {
                    if (arg.NameEquals != null)
                    {
                        named[arg.NameEquals.Name.Identifier.ValueText] = arg.Expression;
                    }
                    else if (arg.NameColon != null)
                    {
                        var name = arg.NameColon.Name.Identifier.ValueText;
                        var param = ctor?.Parameters.FirstOrDefault(p => p.Name == name);
                        if (param != null) AddPos(positional, param.Ordinal, arg.Expression);
                    }
                    else
                    {
                        var ordinal = ctor != null && ctor.Parameters.Length > 0 && ctor.Parameters[^1].IsParams && posIndex >= ctor.Parameters.Length - 1
                            ? ctor.Parameters.Length - 1
                            : posIndex;
                        AddPos(positional, ordinal, arg.Expression);
                        posIndex++;
                    }
                }
            }
            foreach (var argCheck in check.Args)
            {
                var values = new List<object?>();
                if (positional.TryGetValue(argCheck.Arg, out var exprs))
                {
                    foreach (var expr in exprs) CollectAttributeConstants(expr, values);
                }
                else if (ctor != null && argCheck.Arg < ctor.Parameters.Length && ctor.Parameters[argCheck.Arg].HasExplicitDefaultValue)
                {
                    values.Add(ctor.Parameters[argCheck.Arg].ExplicitDefaultValue);
                }
                else
                {
                    return false;
                }
                var matched = argCheck.Constant != null
                    ? values.Any(v => Equals(v, argCheck.Constant))
                    : values.Any(v => v is string s && argCheck.Matches!.IsMatch(s));
                if (!matched) return false;
            }
            foreach (var (name, expected) in check.Named)
            {
                if (!named.TryGetValue(name, out var expr)) return false;
                var cv = Model.GetConstantValue(expr, _ct);
                if (!cv.HasValue || !Equals(cv.Value, expected)) return false;
            }
            return true;

            static void AddPos(Dictionary<int, List<ExpressionSyntax>> map, int ordinal, ExpressionSyntax expr)
            {
                if (!map.TryGetValue(ordinal, out var list)) map[ordinal] = list = new List<ExpressionSyntax>(1);
                list.Add(expr);
            }
        }

        private void CollectAttributeConstants(ExpressionSyntax expr, List<object?> into)
        {
            switch (expr)
            {
                case ArrayCreationExpressionSyntax { Initializer: { } init }:
                    foreach (var e in init.Expressions) CollectAttributeConstants(e, into);
                    return;
                case ImplicitArrayCreationExpressionSyntax { Initializer: { } init }:
                    foreach (var e in init.Expressions) CollectAttributeConstants(e, into);
                    return;
                case CollectionExpressionSyntax collection:
                    foreach (var e in collection.Elements)
                        if (e is ExpressionElementSyntax ee) CollectAttributeConstants(ee.Expression, into);
                    return;
            }
            var cv = Model.GetConstantValue(expr, _ct);
            if (cv.HasValue) into.Add(cv.Value);
        }

        /// Whether the object `key` has its property set to one of the enum members (or a string constant matching `Matches`) anywhere in the body.
        private static bool SetTo(BodyFacts facts, string key, PropertyValues property) =>
            property.Matches != null
                ? facts.PropertyValues(key, property.Property).SelectMany(v => Candidates(v, facts, 0)).Any(c => Constant(c) is string s && property.Matches.IsMatch(s))
                : facts.PropertyValues(key, property.Property).SelectMany(v => Candidates(v, facts, 0)).Any(c => IsMember(c, property.Values));

        private static bool IsMember(IOperation op, IReadOnlyList<string> names)
        {
            var type = op.Type is INamedTypeSymbol { ConstructedFrom.SpecialType: SpecialType.System_Nullable_T } nullable ? nullable.TypeArguments[0] : op.Type;
            var constant = Constant(op);
            if (type is not INamedTypeSymbol { TypeKind: TypeKind.Enum } || constant == null) return false;
            return names.Any(n => type.GetMembers(n).OfType<IFieldSymbol>().Any(f => f.HasConstantValue && Equals(f.ConstantValue, constant)));
        }

        private static object? Constant(IOperation? op)
        {
            for (; op != null; op = (op as IConversionOperation)?.Operand)
                if (op.ConstantValue.HasValue) return op.ConstantValue.Value;
            return null;
        }

        /// What a value may be: through conversions, a delegate creation's target, both branches of `?:` and `??`, and a
        /// local's assigned values (a local written another way is itself).
        private static IEnumerable<IOperation> Candidates(IOperation? op, BodyFacts facts, int depth)
        {
            while (true)
            {
                if (op is IConversionOperation c) op = c.Operand;
                else if (op is IDelegateCreationOperation d) op = d.Target;
                else break;
            }
            if (op == null || depth > 8) yield break;
            switch (op)
            {
                case IConditionalOperation conditional:
                    foreach (var v in Candidates(conditional.WhenTrue, facts, depth + 1)) yield return v;
                    foreach (var v in Candidates(conditional.WhenFalse, facts, depth + 1)) yield return v;
                    break;
                case ICoalesceOperation coalesce:
                    foreach (var v in Candidates(coalesce.Value, facts, depth + 1)) yield return v;
                    foreach (var v in Candidates(coalesce.WhenNull, facts, depth + 1)) yield return v;
                    break;
                case ILocalReferenceOperation local when facts.LocalValues(local.Local) is { } values:
                    foreach (var value in values)
                        foreach (var v in Candidates(value, facts, depth + 1)) yield return v;
                    break;
                case IArrayCreationOperation { Initializer: { } init }:
                    foreach (var element in init.ElementValues)
                        foreach (var v in Candidates(element, facts, depth + 1)) yield return v;
                    break;
                case ICollectionExpressionOperation collection:
                    foreach (var element in collection.Elements)
                        foreach (var v in Candidates(element, facts, depth + 1)) yield return v;
                    break;
                default:
                    yield return op;
                    break;
            }
        }

        private BodyFacts Facts(IOperation op)
        {
            var root = op;
            while (root.Parent != null) root = root.Parent;
            var unit = root.Syntax switch
            {
                GlobalStatementSyntax { Parent: CompilationUnitSyntax u } => u,
                { Parent: GlobalStatementSyntax { Parent: CompilationUnitSyntax u } } => u,
                _ => null,
            };
            if (unit != null)
            {
                if (!_facts.TryGetValue(unit, out var unitFacts))
                {
                    var ops = unit.Members.OfType<GlobalStatementSyntax>()
                        .Select(g => Model.GetOperation(g.Statement, _ct))
                        .Where(o => o != null)!;
                    _facts[unit] = unitFacts = new BodyFacts(ops!);
                }
                return unitFacts;
            }
            if (!_facts.TryGetValue(root.Syntax, out var facts)) _facts[root.Syntax] = facts = new BodyFacts(root);
            return facts;
        }

        // calls: of properties (a read).
        private void Read(ExpressionSyntax syntax, SimpleNameSyntax name)
        {
            if (Bound(syntax) is not IPropertyReferenceOperation read) return;
            if (read.Parent is IAssignmentOperation assignment && assignment.Target == read && assignment is not ICompoundAssignmentOperation) return;
            foreach (var rule in _rules)
                foreach (var c in rule.Misuse!.Calls)
                {
                    if (c.Member.Kind != MemberKind.PropertyGet || !SymbolMatch.Matches(c.Member, read.Property)) continue;
                    if (c.OutsideIf.Count > 0 && IsGuardedByIf(syntax, read, c.OutsideIf)) continue;
                    if (c.WithCall.Count > 0 && !HasWithCall(read, read.Instance, c.WithCall)) continue;
                    if (c.WithoutCall.Count > 0 && HasAnyCall(read, c.WithoutCall)) continue;
                    var desc = $"reads {_ctx.Name(read.Property)}";
                    Report(rule, name.GetLocation(), c.Message != null ? $"{desc}: {c.Message}" : desc, c.Message);
                }
        }

        // enum-values: the written member (a property or field, by its symbol or the name that binds to it) and the value.
        private void EnumValue(ExpressionSyntax target, ExpressionSyntax value, SyntaxNode at) =>
            EnumValue(Model.GetSymbolInfo(target, _ct).Symbol, value, at);

        private void EnumValue(ISymbol? member, ExpressionSyntax value, SyntaxNode at)
        {
            var type = member switch
            {
                IPropertySymbol p => p.Type,
                IFieldSymbol { IsConst: false } f => f.Type,   // a const is no setting: where it is written is
                _ => null,
            };
            if (type is INamedTypeSymbol { ConstructedFrom.SpecialType: SpecialType.System_Nullable_T } nullable) type = nullable.TypeArguments[0];
            if (type is not INamedTypeSymbol { TypeKind: TypeKind.Enum } enumType) return;
            var constant = Model.GetConstantValue(value, _ct);
            if (!constant.HasValue || constant.Value == null) return;
            var typeName = SymbolMatch.MetadataName(enumType);
            foreach (var rule in _rules)
            {
                foreach (var check in rule.Misuse!.EnumValues)
                {
                    if (check.Type != typeName) continue;
                    var safe = check.Safe.Any(n => enumType.GetMembers(n).OfType<IFieldSymbol>().Any(f => f.HasConstantValue && Equals(f.ConstantValue, constant.Value)));
                    if (safe) continue;
                    var named = enumType.GetMembers().OfType<IFieldSymbol>().FirstOrDefault(f => f.HasConstantValue && Equals(f.ConstantValue, constant.Value))?.Name
                        ?? constant.Value.ToString();
                    Report(rule, at.GetLocation(), $"sets {member!.Name} to {enumType.Name}.{named}");
                }
            }
        }

        // accepts-all-methods: a method or local function declaration.
        private void Method(SyntaxNode declaration, SyntaxToken identifier)
        {
            if (Model.GetDeclaredSymbol(declaration, _ct) is not IMethodSymbol { ReturnType.SpecialType: SpecialType.System_Boolean } method) return;
            var applicable = _rules.Where(r => r.Misuse!.AcceptsAllMethods is { } t && method.Parameters.Any(p => SymbolMatch.MetadataName(p.Type) == t)).ToList();
            if (applicable.Count == 0) return;
            var body = Model.GetOperation(declaration, _ct) switch
            {
                IMethodBodyOperation { BlockBody: { } block, ExpressionBody: null } => block,
                IMethodBodyOperation { BlockBody: null, ExpressionBody: { } expression } => expression,
                ILocalFunctionOperation { Body: { } block, IgnoredBody: null } => block,
                _ => null,
            };
            if (body == null || !AcceptsAll(body)) return;
            foreach (var rule in applicable)
                Report(rule, identifier.GetLocation(), $"{method.Name} accepts every certificate (every return is true)");
        }

        /// Every return of the body (not of nested lambdas or local functions) returns an always-true value, there is at
        /// least one, and the body throws nowhere.
        private static bool AcceptsAll(IBlockOperation body)
        {
            var returns = 0;
            var stack = new Stack<IOperation>();
            stack.Push(body);
            while (stack.Count > 0)
            {
                var op = stack.Pop();
                switch (op)
                {
                    case IThrowOperation:
                        return false;
                    case IReturnOperation r:
                        if (r.ReturnedValue == null || !AlwaysTrue(r.ReturnedValue, 0)) return false;
                        returns++;
                        break;
                    case IAnonymousFunctionOperation or ILocalFunctionOperation:
                        continue;
                }
                foreach (var child in op.ChildOperations) stack.Push(child);
            }
            return returns > 0;
        }

        private IBlockOperation? MethodBodyOf(IMethodSymbol method)
        {
            foreach (var sr in method.DeclaringSyntaxReferences)
            {
                if (!_compilation.ContainsSyntaxTree(sr.SyntaxTree)) continue;
                var sm = _compilation.GetSemanticModel(sr.SyntaxTree);
                var op = sm.GetOperation(sr.GetSyntax(_ct), _ct);
                var body = op switch
                {
                    IMethodBodyOperation { BlockBody: { } block, ExpressionBody: null } => block,
                    IMethodBodyOperation { BlockBody: null, ExpressionBody: { } expression } => expression,
                    ILocalFunctionOperation { Body: { } block, IgnoredBody: null } => block,
                    _ => null,
                };
                if (body != null) return body;
            }
            return null;
        }

        /// Whether a callback body performs no throw, no branching, and no calls other than `allowed` (or constructors
        /// of their declaring types), and every return yields a creation or invocation matching `allowed`.
        private static bool ReturnsOnly(IBlockOperation body, IReadOnlyList<MemberPattern> allowed)
        {
            var facts = new BodyFacts(body);
            var allowedHandlerTypes = allowed.Where(p => p.Kind == MemberKind.Method).Select(p => p.TypeName).ToHashSet(StringComparer.Ordinal);
            var returns = 0;
            var stack = new Stack<IOperation>();
            stack.Push(body);
            while (stack.Count > 0)
            {
                var op = stack.Pop();
                switch (op)
                {
                    case IThrowOperation or IConditionalOperation or ISwitchOperation or ISwitchExpressionOperation or IBranchOperation or ILoopOperation:
                        return false;
                    case IInvocationOperation inv:
                        if (!allowed.Any(p => p.Kind == MemberKind.Method && SymbolMatch.Matches(p, inv.TargetMethod))) return false;
                        break;
                    case IObjectCreationOperation { Constructor: { } ctor }:
                        if (!allowed.Any(p => p.Kind == MemberKind.Constructor && SymbolMatch.Matches(p, ctor))
                            && !allowedHandlerTypes.Contains(SymbolMatch.MetadataName(ctor.ContainingType)))
                            return false;
                        break;
                    case IReturnOperation r:
                    {
                        if (r.ReturnedValue == null) return false;
                        var candidates = Candidates(r.ReturnedValue, facts, 0).ToList();
                        if (candidates.Count == 0 || !candidates.All(c => MatchesAllowed(c, allowed))) return false;
                        returns++;
                        break;
                    }
                    case IAnonymousFunctionOperation or ILocalFunctionOperation:
                        continue;
                }
                foreach (var child in op.ChildOperations) stack.Push(child);
            }
            return returns > 0;
        }

        private static bool MatchesAllowed(IOperation op, IReadOnlyList<MemberPattern> allowed) => op switch
        {
            IInvocationOperation inv => allowed.Any(p => p.Kind == MemberKind.Method && SymbolMatch.Matches(p, inv.TargetMethod)),
            IObjectCreationOperation { Constructor: { } ctor } => allowed.Any(p => p.Kind == MemberKind.Constructor && SymbolMatch.Matches(p, ctor)),
            _ => false,
        };

        private static bool AlwaysTrue(IOperation op, int depth)
        {
            while (op is IConversionOperation c) op = c.Operand;
            if (depth > 16) return false;
            if (op.ConstantValue is { HasValue: true, Value: true }) return true;
            return op switch
            {
                IBinaryOperation { OperatorKind: BinaryOperatorKind.ConditionalOr } or => AlwaysTrue(or.LeftOperand, depth + 1) || AlwaysTrue(or.RightOperand, depth + 1),
                IBinaryOperation { OperatorKind: BinaryOperatorKind.ConditionalAnd } and => AlwaysTrue(and.LeftOperand, depth + 1) && AlwaysTrue(and.RightOperand, depth + 1),
                IConditionalOperation { WhenFalse: { } whenFalse } ternary => AlwaysTrue(ternary.WhenTrue, depth + 1) && AlwaysTrue(whenFalse, depth + 1),
                _ => false,
            };
        }

        private void Report(RuleModel rule, Location at, string message, string? findingMessage = null) =>
            _ctx.ReportMisuse(rule.RuleId, at, message, findingMessage);
    }
}

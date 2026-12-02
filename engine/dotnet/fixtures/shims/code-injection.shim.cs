// Shim for the engine harness: code-injection
// Microsoft.CodeAnalysis.CSharp.Scripting and System.Linq.Dynamic.Core are not in FixtureReferences.All;
// signatures follow the official Roslyn Scripting API (learn.microsoft.com/en-us/dotnet/api/microsoft.codeanalysis.csharp.scripting)
// and System.Linq.Dynamic.Core API (dynamic-linq.net).
global using System.Text;

namespace Microsoft.CodeAnalysis.Scripting
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;

    public sealed class ScriptOptions
    {
        public static ScriptOptions Default { get; } = new();
        public ScriptOptions WithImports(params string[] imports) => this;
        public ScriptOptions WithReferences(params System.Reflection.Assembly[] references) => this;
    }

    public abstract class Script
    {
        public Script<object> ContinueWith(string code, ScriptOptions options = null) => null;
        public Script<TResult> ContinueWith<TResult>(string code, ScriptOptions options = null) => null;
        public Task<ScriptState<object>> RunAsync(object globals = null, CancellationToken cancellationToken = default) => Task.FromResult<ScriptState<object>>(null);
    }

    public sealed class Script<T> : Script
    {
        public new Task<ScriptState<T>> RunAsync(object globals = null, CancellationToken cancellationToken = default) => Task.FromResult<ScriptState<T>>(null);
    }

    public abstract class ScriptState
    {
        public object ReturnValue { get; }
        public Task<ScriptState<object>> ContinueWithAsync(string code, ScriptOptions options = null, CancellationToken cancellationToken = default) => Task.FromResult<ScriptState<object>>(null);
        public Task<ScriptState<TResult>> ContinueWithAsync<TResult>(string code, ScriptOptions options = null, CancellationToken cancellationToken = default) => Task.FromResult<ScriptState<TResult>>(null);
    }

    public sealed class ScriptState<T> : ScriptState
    {
        public new T ReturnValue { get; }
    }
}

namespace Microsoft.CodeAnalysis.CSharp.Scripting
{
    using System;
    using System.Threading;
    using System.Threading.Tasks;
    using Microsoft.CodeAnalysis.Scripting;

    public static class CSharpScript
    {
        public static Script<object> Create(string code, ScriptOptions options = null, Type globalsType = null) => null;
        public static Script<object> Create(System.IO.Stream code, ScriptOptions options = null, Type globalsType = null) => null;
        public static Script<T> Create<T>(string code, ScriptOptions options = null, Type globalsType = null) => null;
        public static Script<T> Create<T>(System.IO.Stream code, ScriptOptions options = null, Type globalsType = null) => null;
        public static Task<object> EvaluateAsync(string code, ScriptOptions options = null, object globals = null, Type globalsType = null, CancellationToken cancellationToken = default) => Task.FromResult<object>(null);
        public static Task<T> EvaluateAsync<T>(string code, ScriptOptions options = null, object globals = null, Type globalsType = null, CancellationToken cancellationToken = default) => Task.FromResult<T>(default);
        public static Task<ScriptState<object>> RunAsync(string code, ScriptOptions options = null, object globals = null, Type globalsType = null, CancellationToken cancellationToken = default) => Task.FromResult<ScriptState<object>>(null);
        public static Task<ScriptState<T>> RunAsync<T>(string code, ScriptOptions options = null, object globals = null, Type globalsType = null, CancellationToken cancellationToken = default) => Task.FromResult<ScriptState<T>>(null);
    }
}

namespace System.Linq.Dynamic.Core
{
    using System;
    using System.Linq;
    using System.Linq.Expressions;

    public class ParsingConfig
    {
        public static ParsingConfig Default { get; } = new();
    }

    public static class DynamicQueryableExtensions
    {
        public static IQueryable<TSource> Where<TSource>(this IQueryable<TSource> source, string predicate, params object[] args) => source;
        public static IQueryable<TSource> Where<TSource>(this IQueryable<TSource> source, ParsingConfig config, string predicate, params object[] args) => source;
        public static IOrderedQueryable<TSource> OrderBy<TSource>(this IQueryable<TSource> source, string ordering, params object[] args) => null;
        public static IOrderedQueryable<TSource> OrderBy<TSource>(this IQueryable<TSource> source, ParsingConfig config, string ordering, params object[] args) => null;
        public static IOrderedQueryable<TSource> ThenBy<TSource>(this IOrderedQueryable<TSource> source, string ordering, params object[] args) => null;
        public static IOrderedQueryable<TSource> ThenBy<TSource>(this IOrderedQueryable<TSource> source, ParsingConfig config, string ordering, params object[] args) => null;
        public static IQueryable Select(this IQueryable source, string selector, params object[] args) => source;
        public static IQueryable Select(this IQueryable source, ParsingConfig config, string selector, params object[] args) => source;
        public static IQueryable<TResult> Select<TResult>(this IQueryable source, string selector, params object[] args) => null;
        public static IQueryable<TResult> Select<TResult>(this IQueryable source, ParsingConfig config, string selector, params object[] args) => null;
        public static IQueryable GroupBy(this IQueryable source, string keySelector, params object[] args) => source;
        public static IQueryable GroupBy(this IQueryable source, ParsingConfig config, string keySelector, params object[] args) => source;
        public static IQueryable GroupBy(this IQueryable source, string keySelector, string elementSelector, params object[] args) => source;
        public static IQueryable GroupBy(this IQueryable source, ParsingConfig config, string keySelector, string elementSelector, params object[] args) => source;
        public static bool Any(this IQueryable source, string predicate, params object[] args) => false;
        public static bool Any(this IQueryable source, ParsingConfig config, string predicate, params object[] args) => false;
        public static bool All(this IQueryable source, string predicate, params object[] args) => false;
        public static bool All(this IQueryable source, ParsingConfig config, string predicate, params object[] args) => false;
        public static int Count(this IQueryable source, string predicate, params object[] args) => 0;
        public static int Count(this IQueryable source, ParsingConfig config, string predicate, params object[] args) => 0;
        public static long LongCount(this IQueryable source, string predicate, params object[] args) => 0;
        public static TSource First<TSource>(this IQueryable<TSource> source, string predicate, params object[] args) => default;
        public static TSource First<TSource>(this IQueryable<TSource> source, ParsingConfig config, string predicate, params object[] args) => default;
        public static TSource FirstOrDefault<TSource>(this IQueryable<TSource> source, string predicate, params object[] args) => default;
        public static TSource FirstOrDefault<TSource>(this IQueryable<TSource> source, ParsingConfig config, string predicate, params object[] args) => default;
        public static TSource Last<TSource>(this IQueryable<TSource> source, string predicate, params object[] args) => default;
        public static TSource LastOrDefault<TSource>(this IQueryable<TSource> source, string predicate, params object[] args) => default;
        public static TSource Single<TSource>(this IQueryable<TSource> source, string predicate, params object[] args) => default;
        public static TSource Single<TSource>(this IQueryable<TSource> source, ParsingConfig config, string predicate, params object[] args) => default;
        public static TSource SingleOrDefault<TSource>(this IQueryable<TSource> source, string predicate, params object[] args) => default;
        public static TSource SingleOrDefault<TSource>(this IQueryable<TSource> source, ParsingConfig config, string predicate, params object[] args) => default;
        public static IQueryable<TSource> SkipWhile<TSource>(this IQueryable<TSource> source, string predicate, params object[] args) => source;
        public static IQueryable<TSource> TakeWhile<TSource>(this IQueryable<TSource> source, string predicate, params object[] args) => source;
    }

    public static class DynamicExpressionParser
    {
        public static LambdaExpression ParseLambda(Type itType, Type resultType, string expression, params object[] values) => null;
        public static LambdaExpression ParseLambda(ParameterExpression[] parameters, Type resultType, string expression, params object[] values) => null;
        public static LambdaExpression ParseLambda(bool createParameterCtor, Type itType, Type resultType, string expression, params object[] values) => null;
        public static LambdaExpression ParseLambda(ParsingConfig parsingConfig, Type itType, Type resultType, string expression, params object[] values) => null;
        public static LambdaExpression ParseLambda(ParsingConfig parsingConfig, bool createParameterCtor, Type itType, Type resultType, string expression, params object[] values) => null;
        public static LambdaExpression ParseLambda(ParsingConfig parsingConfig, bool createParameterCtor, ParameterExpression[] parameters, Type resultType, string expression, params object[] values) => null;
        public static Expression<Func<T, TResult>> ParseLambda<T, TResult>(string expression, params object[] values) => null;
        public static Expression<Func<T, TResult>> ParseLambda<T, TResult>(bool createParameterCtor, string expression, params object[] values) => null;
        public static Expression<Func<T, TResult>> ParseLambda<T, TResult>(ParsingConfig parsingConfig, string expression, params object[] values) => null;
        public static Expression<Func<T, TResult>> ParseLambda<T, TResult>(ParsingConfig parsingConfig, bool createParameterCtor, string expression, params object[] values) => null;
        public static Expression<Func<TResult>> ParseLambda<TResult>(string expression, params object[] values) => null;
        public static Expression<Func<TResult>> ParseLambda<TResult>(bool createParameterCtor, string expression, params object[] values) => null;
        public static Expression<Func<TResult>> ParseLambda<TResult>(ParsingConfig parsingConfig, string expression, params object[] values) => null;
        public static Expression<Func<TResult>> ParseLambda<TResult>(ParsingConfig parsingConfig, bool createParameterCtor, string expression, params object[] values) => null;
    }
}

public static class Retry
{
    public static void Run(string name, Delegate action) { }
}

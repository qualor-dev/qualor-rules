// Shim for the engine harness: template-injection
// RazorLight and Scriban are not in FixtureReferences.All (Fluid.Core IS in FixtureReferences.All);
// signatures follow the official RazorLight (github.com/toddams/RazorLight) and Scriban
// (github.com/scriban/scriban) APIs.
global using System.Text;

namespace RazorLight
{
    using System.Dynamic;
    using System.Threading.Tasks;

    public interface IRazorLightEngine
    {
        Task<string> CompileRenderAsync<T>(string key, T model, ExpandoObject viewBag = null);
        Task<string> CompileRenderStringAsync<T>(string key, string content, T model, ExpandoObject viewBag = null);
    }

    public class RazorLightEngine : IRazorLightEngine
    {
        public Task<string> CompileRenderAsync<T>(string key, T model, ExpandoObject viewBag = null) => Task.FromResult("");
        public Task<string> CompileRenderStringAsync<T>(string key, string content, T model, ExpandoObject viewBag = null) => Task.FromResult("");
    }

    public class RazorLightEngineBuilder
    {
        public RazorLightEngineBuilder UseMemoryCachingProvider() => this;
        public RazorLightEngine Build() => new();
    }
}

namespace Scriban
{
    using System.Threading.Tasks;

    public struct ParserOptions { }
    public struct LexerOptions { }

    public class TemplateContext
    {
        public void PushGlobal(Scriban.Runtime.IScriptObject scriptObject) { }
    }

    public class Template
    {
        public static Template Parse(string text, string sourceFilePath = null, ParserOptions? parserOptions = null, LexerOptions? lexerOptions = null) => new();
        public static Template ParseLiquid(string text, string sourceFilePath = null, ParserOptions? parserOptions = null, LexerOptions? lexerOptions = null) => new();
        public string Render(object model = null) => "";
        public string Render(TemplateContext context) => "";
        public ValueTask<string> RenderAsync(object model = null) => ValueTask.FromResult("");
        public ValueTask<string> RenderAsync(TemplateContext context) => ValueTask.FromResult("");
    }
}

namespace Scriban.Runtime
{
    public interface IScriptObject { }

    public class ScriptObject : IScriptObject
    {
        public void Add(string key, object value) { }
    }
}

public static class Retry
{
    public static void Run(string name, Delegate action) { }
}

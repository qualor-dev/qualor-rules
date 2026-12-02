// Shim for the engine harness: razor-raw-html
// Classic ASP.NET System.Web.HtmlString, System.Web.Mvc.HtmlHelper, System.Web.Mvc.MvcHtmlString,
// and System.Web.Security.AntiXss.AntiXssEncoder (.NET Framework) are not in .NET 8 FixtureReferences.All.

namespace System.Web
{
    public interface IHtmlString
    {
        string ToHtmlString();
    }

    public class HtmlString : IHtmlString
    {
        private readonly string _value;
        public HtmlString(string value) => _value = value;
        public string ToHtmlString() => _value;
    }
}

namespace System.Web.Mvc
{
    public sealed class MvcHtmlString : System.Web.HtmlString
    {
        public static readonly MvcHtmlString Empty = new MvcHtmlString("");
        public MvcHtmlString(string value) : base(value) { }
        public static MvcHtmlString Create(string value) => new MvcHtmlString(value);
    }

    public class HtmlHelper
    {
        public System.Web.IHtmlString Raw(string value) => new System.Web.HtmlString(value);
        public System.Web.IHtmlString Raw(object value) => new System.Web.HtmlString(value?.ToString() ?? "");
        public string Encode(string value) => value;
        public string Encode(object value) => value?.ToString() ?? "";
    }

    public class HtmlHelper<TModel> : HtmlHelper { }

    public abstract class WebViewPage
    {
        public HtmlHelper Html { get; set; } = default!;
    }
}

namespace System.Web.Security.AntiXss
{
    public static class AntiXssEncoder
    {
        public static string HtmlEncode(string input, bool useNamedEntities) => input;
    }
}

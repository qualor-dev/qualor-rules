using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Qualor.Taint.Tests.Fixtures;
using Qualor.Taint.Tests.Intraprocedural;

namespace Qualor.Taint.Tests.Capabilities;

/// Classic ASP.NET (.NET Framework System.Web, MVC 5, Web API 2, EF6, System.Data.SqlClient) verified against a
/// compiled external MetadataReference built from classic-aspnet.shim.cs so SymbolKeys.InSource is false, matching
/// real .NET Framework assemblies where propagators.yml and external symbol matching govern taint flow.
public sealed class ClassicAspNetTests
{
    private static readonly Lazy<ModelSet> Models = new(() => ModelLoader.Load(ModelLoaderTests.ShippedModels()));

    private static readonly Lazy<MetadataReference> ClassicRef = new(() =>
    {
        var shimPath = Path.Combine(Repo.EngineDir, "fixtures", "shims", "classic-aspnet.shim.cs");
        var tree = CSharpSyntaxTree.ParseText(File.ReadAllText(shimPath), new CSharpParseOptions(LanguageVersion.CSharp12), shimPath);
        var compilation = CSharpCompilation.Create(
            "ClassicAspNet.External",
            new[] { tree },
            FixtureReferences.All,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Disable));
        using var pe = new MemoryStream();
        var emit = compilation.Emit(pe);
        if (!emit.Success)
            throw new InvalidOperationException("classic-aspnet.shim.cs failed to emit: " +
                string.Join("; ", emit.Diagnostics.Where(d => d.Severity == DiagnosticSeverity.Error)));
        pe.Position = 0;
        return MetadataReference.CreateFromStream(pe);
    });

    private static IReadOnlyList<int> Findings(string code, string rule)
    {
        var parse = new CSharpParseOptions(LanguageVersion.CSharp12);
        var tree = CSharpSyntaxTree.ParseText(code, parse, "Snippet.cs");
        var refs = FixtureReferences.All.Append(ClassicRef.Value).ToList();
        var compilation = CSharpCompilation.Create("ClassicSnippet", new[] { tree }, refs,
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary, nullableContextOptions: NullableContextOptions.Disable));
        var errors = compilation.GetDiagnostics().Where(d => d.Severity == DiagnosticSeverity.Error).ToList();
        Assert.True(errors.Count == 0, "snippet compile errors:\n" + string.Join("\n", errors));
        var input = new CompilationInput("Snippet.csproj", "net48", "ClassicSnippet", OutputKind.DynamicallyLinkedLibrary,
            LanguageVersion.CSharp12, NullableContextOptions.Disable, Array.Empty<string>(), true, null,
            new[] { "Snippet.cs" }, Array.Empty<string>(), Array.Empty<string>(), "Snippet.cs");
        var solution = new LoadedSolution(new[] { new ProjectCompilation(input, compilation, errors) });
        var result = new TaintEngine(Models.Value, Snippet.Options).Analyze(solution, CancellationToken.None);
        Assert.True(result.Complete, "incomplete run: " + result.IncompleteReason);
        Assert.True(result.Stats.FailedMethods == 0, "failed bodies: " + string.Join("; ", result.Stats.FirstErrors));
        return result.Findings
            .Where(f => f.RuleId == rule && Path.GetFileName(f.Sink.SourceTree!.FilePath) == "Snippet.cs")
            .Select(f => f.Sink.GetLineSpan().StartLinePosition.Line + 1)
            .OrderBy(l => l).ToList();
    }

    private static void Expect(string code, string rule) => Assert.Equal(Snippet.Marked(code), Findings(code, rule));

    [Fact]
    public void External_classic_mvc_and_ef6_sources_propagators_and_sinks() => Expect("""
        using System;
        using System.Data.Entity;
        using System.Data.SqlClient;
        using System.IO;
        using System.Threading.Tasks;
        using System.Web;
        using System.Web.Mvc;

        public class OrderRow { public int Id { get; set; } }
        public class AppDb : DbContext { public DbSet<OrderRow> Orders { get; set; } }

        public class OrdersController : Controller
        {
            private readonly SqlConnection _conn = new SqlConnection();
            private readonly AppDb _db = new AppDb();

            public async Task<ActionResult> Run(string term, int page)
            {
                new SqlCommand("SELECT * FROM Orders WHERE Name = '" + term + "'", _conn); /*sink*/
                new SqlCommand("SELECT * FROM Orders WHERE Page = " + page, _conn);
                new SqlCommand("SELECT * FROM Orders WHERE Cookie = '" + Request.Cookies["sid"].Value + "'", _conn); /*sink*/
                new SqlCommand("SELECT * FROM Orders WHERE File = '" + Request.Files["doc"].FileName + "'", _conn); /*sink*/
                new SqlCommand("SELECT * FROM Orders WHERE Raw = '" + Request.Unvalidated["field"] + "'", _conn); /*sink*/
                new SqlCommand("SELECT * FROM Orders WHERE Idx = '" + Request["id"] + "'", _conn); /*sink*/
                _db.Database.SqlQuery<OrderRow>($"SELECT * FROM Orders WHERE Name = '{term}'"); /*sink*/
                _db.Database.SqlQuery(typeof(OrderRow), "SELECT * FROM Orders WHERE Name = '" + term + "'"); /*sink*/
                _db.Database.ExecuteSqlCommand(TransactionalBehavior.DoNotEnsureTransaction, $"DELETE FROM Orders WHERE Name = '{term}'"); /*sink*/
                await _db.Database.ExecuteSqlCommandAsync($"UPDATE Orders SET Seen = 1 WHERE Name = '{term}'"); /*sink*/
                _db.Orders.SqlQuery($"SELECT * FROM Orders WHERE Name = '{term}'"); /*sink*/
                _db.Database.SqlQuery<OrderRow>("SELECT * FROM Orders WHERE Name = {0}", term);
                _db.Database.ExecuteSqlCommand("DELETE FROM Orders WHERE Name = {0}", term);
                return View();
            }

            [ChildActionOnly]
            public ActionResult Menu(string section)
            {
                new SqlCommand("SELECT * FROM Menu WHERE Section = '" + section + "'", _conn);
                return View();
            }

            [NonAction]
            public void Helper(string raw)
            {
                new SqlCommand("SELECT * FROM Menu WHERE Raw = '" + raw + "'", _conn);
            }
        }
        """, "csharp.sql-injection");

    [Fact]
    public void External_web_api_2_and_web_forms_sources() => Expect("""
        using System;
        using System.Data.SqlClient;
        using System.Linq;
        using System.Net.Http;
        using System.Threading.Tasks;
        using System.Web;
        using System.Web.Http;
        using System.Web.UI;

        public class ItemsApiController : ApiController
        {
            private readonly SqlConnection _conn = new SqlConnection();

            public async Task<IHttpActionResult> Get([FromUri] string tag, [FromUri] int count)
            {
                new SqlCommand("SELECT * FROM Items WHERE Tag = '" + tag + "'", _conn); /*sink*/
                new SqlCommand("SELECT TOP " + count + " * FROM Items", _conn);
                new SqlCommand("SELECT * FROM Items WHERE Uri = '" + Request.RequestUri.Query + "'", _conn); /*sink*/
                var body = await Request.Content.ReadAsStringAsync();
                new SqlCommand("SELECT * FROM Items WHERE Body = '" + body + "'", _conn); /*sink*/
                var hdr = Request.Headers.GetValues("X-Tag").First();
                new SqlCommand("SELECT * FROM Items WHERE Hdr = '" + hdr + "'", _conn); /*sink*/
                return Ok();
            }
        }

        public class LegacyPage : Page
        {
            private readonly SqlConnection _conn = new SqlConnection();

            protected void Page_Load(object sender, EventArgs e)
            {
                new SqlCommand("SELECT * FROM Items WHERE Q = '" + Request.QueryString["q"] + "'", _conn); /*sink*/
                new SqlCommand("SELECT * FROM Items WHERE C = '" + HttpContext.Current.Request["k"] + "'", _conn); /*sink*/
            }

            public void InternalLoad(string code)
            {
                new SqlCommand("SELECT * FROM Items WHERE Code = '" + code + "'", _conn);
            }
        }

        public class LegacyHandler : IHttpHandler
        {
            private readonly SqlConnection _conn = new SqlConnection();
            public bool IsReusable => false;
            public void ProcessRequest(HttpContext context)
            {
                new SqlCommand("SELECT * FROM Items WHERE H = '" + context.Request.Params["p"] + "'", _conn); /*sink*/
            }
        }
        """, "csharp.sql-injection");

    [Fact]
    public void External_classic_path_traversal_sinks_and_sanitizers() => Expect("""
        using System;
        using System.IO;
        using System.Web;
        using System.Web.Mvc;

        public class FilesController : Controller
        {
            private const string Root = "/srv/uploads";

            public ActionResult Serve(string name)
            {
                Server.MapPath("~/uploads/" + name); /*sink*/
                Response.TransmitFile(Path.Combine(Root, name)); /*sink*/
                Response.WriteFile(Path.Combine(Root, name)); /*sink*/
                Server.MapPath("~/uploads/" + Path.GetFileName(name));
                Response.WriteFile(IntPtr.Zero, 0, 16);
                var full = Path.GetFullPath(Path.Combine(Root, name));
                if (!full.StartsWith(Root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return HttpNotFound();
                Response.TransmitFile(full);
                return View();
            }
        }
        """, "csharp.path-traversal");

    [Fact]
    public void External_classic_ssrf_webclient_and_webrequest() => Expect("""
        using System;
        using System.Net;
        using System.Web;
        using System.Web.Mvc;

        public class ProxyController : Controller
        {
            public ActionResult Fetch(string url, string slug)
            {
                using var wc = new WebClient();
                wc.DownloadString(url); /*sink*/
                wc.UploadString(Request["endpoint"], "data"); /*sink*/
                wc.BaseAddress = url; /*sink*/
                WebRequest.Create(Request.QueryString["u"]); /*sink*/
                wc.DownloadString("https://api.example.com/items/" + slug);
                return View();
            }
        }
        """, "csharp.ssrf");

    [Fact]
    public void External_classic_xss_sinks_content_type_and_sanitizers() => Expect("""
        using System.Web;
        using System.Web.Mvc;
        using System.Web.Security.AntiXss;

        public class RenderController : Controller
        {
            public HtmlHelper Html { get; set; }

            public ActionResult Echo(string q)
            {
                Response.Write("<p>" + q + "</p>"); /*sink*/
                Response.Write(Request.Path); /*sink*/
                Html.Raw(q); /*sink*/
                MvcHtmlString.Create(q); /*sink*/
                new HtmlString(q); /*sink*/
                Content("<p>" + q + "</p>", "text/html"); /*sink*/
                Response.Write(AntiXssEncoder.HtmlEncode(q, false));
                Response.Write(Server.HtmlEncode(q));
                Response.Write(HttpUtility.HtmlEncode(q));
                return View();
            }

            public ActionResult EchoPlain(string q)
            {
                Response.ContentType = "text/plain";
                Response.Write(q);
                return View();
            }

            public ActionResult EchoUnrelatedAndDynamic(string q, bool asJson)
            {
                var req = (System.Net.HttpWebRequest)System.Net.WebRequest.Create("https://api.example.com/data");
                req.ContentType = "application/json";
                Response.Write(q); /*sink*/
                System.Web.HttpContext.Current?.Response.Write(q); /*sink*/
                GetResponse().Write(q); /*sink*/
                if (asJson)
                {
                    Response.ContentType = "application/json";
                    Response.Write(q);
                    return Content(q, "application/json");
                }
                Response.ContentType = "text/html";
                Response.Write(q); /*sink*/
                return View();
            }

            public ActionResult EchoHtmlOverriddenToJson(string q)
            {
                Response.ContentType = "text/html";
                Response.ContentType = "application/json";
                Response.Write(q);
                return View();
            }

            private HttpResponseBase GetResponse() => Response;
        }
        """, "csharp.xss");

    [Fact]
    public void External_classic_open_redirect_sinks_and_url_helper_guard() => Expect("""
        using System;
        using System.Web;
        using System.Web.Http;
        using System.Web.Mvc;

        public class AuthController : Controller
        {
            public ActionResult SignIn(string returnUrl)
            {
                Redirect(returnUrl); /*sink*/
                RedirectPermanent(returnUrl); /*sink*/
                new System.Web.Mvc.RedirectResult(returnUrl); /*sink*/
                Response.Redirect(returnUrl); /*sink*/
                Response.RedirectPermanent(returnUrl); /*sink*/
                Response.AppendHeader("Location", returnUrl); /*sink*/
                Response.AddHeader("Location", returnUrl); /*sink*/
                Response.RedirectLocation = returnUrl; /*sink*/
                Response.Headers["Location"] = returnUrl; /*sink*/
                Response.Headers.Add("Location", returnUrl); /*sink*/
                Response.Headers.Set("Location", returnUrl); /*sink*/
                Response.AppendHeader("X-Other", returnUrl);
                Response.Headers.Set("X-Other", returnUrl);
                Redirect(Url.Action("Index", "Home", new { q = returnUrl }));
                if (Url.IsLocalUrl(returnUrl)) return Redirect(returnUrl);
                return Redirect("/");
            }
        }

        public class JumpApiController : ApiController
        {
            public IHttpActionResult Jump([FromUri] string target)
            {
                return Redirect(new Uri(target)); /*sink*/
            }
        }
        """, "csharp.open-redirect");
}

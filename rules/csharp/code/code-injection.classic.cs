using System;
using System.Linq;
using System.Linq.Dynamic.Core;
using System.Threading.Tasks;
using Microsoft.CodeAnalysis.CSharp.Scripting;

namespace ClassicCodeMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicFormulaController : Controller
    {
        private readonly IQueryable<string> _items;

        public ClassicFormulaController(IQueryable<string> items) => _items = items;

        public async Task<ActionResult> Evaluate(string expr, int count)
        {
            // ruleid: csharp.code-injection
            await CSharpScript.EvaluateAsync(expr);
            // ruleid: csharp.code-injection
            _items.Where(Request.QueryString["filter"]);
            // ruleid: csharp.code-injection
            _items.OrderBy(Request["sort"]);
            // ruleid: csharp.code-injection
            await CSharpScript.RunAsync(Request.Params["script"]);
            // ruleid: csharp.code-injection
            CSharpScript.Create(Request.Unvalidated.Form["code"]);
            // ruleid: csharp.code-injection
            _items.Select(Request.Cookies["cols"].Value);

            // ok: csharp.code-injection
            _items.Where("Length > " + count);
            // ok: csharp.code-injection
            _items.Where("it == @0", expr);
            return View();
        }

        [NonAction]
        public Task<object> InternalEval(string raw)
        {
            // ok: csharp.code-injection
            return CSharpScript.EvaluateAsync(raw);
        }

        [ChildActionOnly]
        public ActionResult Preview(string expr)
        {
            // ok: csharp.code-injection
            CSharpScript.Create(expr);
            return View();
        }
    }

    public class ClassicAsyncFormulaController : AsyncController
    {
        public async Task<ActionResult> Run(string code)
        {
            // ruleid: csharp.code-injection
            await CSharpScript.EvaluateAsync(code);
            return View();
        }
    }

    public class ClassicCodeUploadHelper
    {
        public void CheckName(HttpPostedFileBase upload)
        {
            // ruleid: csharp.code-injection
            CSharpScript.Create(upload.FileName);
        }
    }
}

namespace ClassicCodeWebApi
{
    using System.Web.Http;

    public class ClassicScriptApiController : ApiController
    {
        private readonly IQueryable<string> _items;

        public ClassicScriptApiController(IQueryable<string> items) => _items = items;

        public async Task<IHttpActionResult> Query([FromUri] string sort, [FromUri] int max)
        {
            // ruleid: csharp.code-injection
            _items.OrderBy(sort);
            // ok: csharp.code-injection
            _items.Where("Length <= " + max);
            // ruleid: csharp.code-injection
            CSharpScript.Create(Request.RequestUri.Query);
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.code-injection
            await CSharpScript.EvaluateAsync(body);
            return Ok();
        }
    }
}

namespace ClassicCodeWebForms
{
    using System.Web;
    using System.Web.UI;

    public class FormulaPage : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.code-injection
            CSharpScript.Create(Request.Form["code"]);
            // ruleid: csharp.code-injection
            CSharpScript.RunAsync(HttpContext.Current.Request["expr"]);
        }

        public void RunPreset(string expr)
        {
            // ok: csharp.code-injection
            CSharpScript.Create(expr);
        }
    }

    public class FormulaHandler : IHttpHandler
    {
        private readonly IQueryable<string> _items;

        public FormulaHandler(IQueryable<string> items) => _items = items;

        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.code-injection
            _items.Where(context.Request.QueryString["q"]);
            // ruleid: csharp.code-injection
            CSharpScript.Create(context.Request["code"]);
        }
    }
}

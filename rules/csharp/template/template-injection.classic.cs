using System;
using System.Threading.Tasks;
using RazorLight;
using Scriban;

namespace ClassicTemplateMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicMailController : Controller
    {
        private readonly IRazorLightEngine _razor;

        public ClassicMailController(IRazorLightEngine razor) => _razor = razor;

        public async Task<ActionResult> Render(string body, int version)
        {
            // ruleid: csharp.template-injection
            await _razor.CompileRenderStringAsync("mail", body, new { });
            // ruleid: csharp.template-injection
            Template.Parse(Request.QueryString["tpl"]);
            // ruleid: csharp.template-injection
            Template.ParseLiquid(Request["tpl"]);
            // ruleid: csharp.template-injection
            await _razor.CompileRenderStringAsync("p", Request.Params["body"], new { });
            // ruleid: csharp.template-injection
            Template.Parse(Request.Unvalidated.Form["html"]);
            // ruleid: csharp.template-injection
            Template.Parse(Request.Cookies["layout"].Value);

            // ok: csharp.template-injection
            Template.Parse("Version: " + version);
            // ok: csharp.template-injection
            await _razor.CompileRenderStringAsync("mail", "Hello @Model.Name", new { Name = body });
            return View();
        }

        [NonAction]
        public Template InternalParse(string raw)
        {
            // ok: csharp.template-injection
            return Template.Parse(raw);
        }

        [ChildActionOnly]
        public ActionResult Footer(string tpl)
        {
            // ok: csharp.template-injection
            Template.Parse(tpl);
            return View();
        }
    }

    public class ClassicAsyncMailController : AsyncController
    {
        public ActionResult Preview(string tpl)
        {
            // ruleid: csharp.template-injection
            Template.Parse(tpl);
            return View();
        }
    }

    public class ClassicTemplateUploadHelper
    {
        public void RenderUpload(HttpPostedFileBase upload)
        {
            // ruleid: csharp.template-injection
            Template.Parse(upload.FileName);
        }
    }
}

namespace ClassicTemplateWebApi
{
    using System.Web.Http;

    public class ClassicTemplateApiController : ApiController
    {
        private readonly IRazorLightEngine _razor;

        public ClassicTemplateApiController(IRazorLightEngine razor) => _razor = razor;

        public async Task<IHttpActionResult> Render([FromUri] string tpl, [FromUri] int count)
        {
            // ruleid: csharp.template-injection
            Template.Parse(tpl);
            // ok: csharp.template-injection
            Template.Parse("Count: " + count);
            // ruleid: csharp.template-injection
            Template.Parse(Request.RequestUri.Query);
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.template-injection
            await _razor.CompileRenderStringAsync("api", body, new { });
            return Ok();
        }
    }
}

namespace ClassicTemplateWebForms
{
    using System.Web;
    using System.Web.UI;

    public class MailPreviewPage : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.template-injection
            Template.Parse(Request.Form["tpl"]);
            // ruleid: csharp.template-injection
            Template.ParseLiquid(HttpContext.Current.Request["tpl"]);
        }

        public void RenderPreset(string tpl)
        {
            // ok: csharp.template-injection
            Template.Parse(tpl);
        }
    }

    public class MailTemplateHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.template-injection
            Template.Parse(context.Request.QueryString["tpl"]);
            // ruleid: csharp.template-injection
            Template.ParseLiquid(context.Request["tpl"]);
        }
    }
}

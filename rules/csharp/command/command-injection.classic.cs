using System;
using System.Diagnostics;
using System.IO;
using System.Threading.Tasks;

namespace ClassicCommandMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicOpsController : Controller
    {
        public ActionResult Diagnostics(string host, int count)
        {
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c ping -n 1 " + host);

            // ok: csharp.command-injection
            Process.Start("cmd.exe", "/c ping -n " + count + " 127.0.0.1");

            // ok: csharp.command-injection
            var info = new ProcessStartInfo("ping");
            info.ArgumentList.Add(host);
            Process.Start(info);

            return View();
        }

        public ActionResult RequestSources()
        {
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c ping " + Request.QueryString["host"]);
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c ping " + Request["host"]);
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c ping " + Request.Params["host"]);
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c ping " + Request.Unvalidated.Form["host"]);
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c echo " + Request.Cookies["tag"].Value);
            // ruleid: csharp.command-injection
            Process.Start(Request.Files["tool"].FileName);
            return View();
        }

        [NonAction]
        public void RunInternal(string cmd)
        {
            // ok: csharp.command-injection
            Process.Start("cmd.exe", "/c " + cmd);
        }

        [ChildActionOnly]
        public ActionResult StatusBar(string label)
        {
            // ok: csharp.command-injection
            Process.Start("cmd.exe", "/c echo " + label);
            return View();
        }
    }

    public class ClassicAsyncOpsController : AsyncController
    {
        public ActionResult Run(string tool)
        {
            // ruleid: csharp.command-injection
            Process.Start(tool);
            return View();
        }
    }

    public class ClassicCommandUploadHelper
    {
        public void Inspect(HttpPostedFileBase upload)
        {
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c file " + upload.FileName);
        }
    }
}

namespace ClassicCommandWebApi
{
    using System.Web.Http;

    public class ClassicToolsApiController : ApiController
    {
        public async Task<IHttpActionResult> Check([FromUri] string target, [FromUri] int retries)
        {
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c ping " + target);
            // ok: csharp.command-injection
            Process.Start("cmd.exe", "/c ping -n " + retries + " 127.0.0.1");
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c echo " + Request.RequestUri.Query);
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c " + body);
            return Ok();
        }
    }
}

namespace ClassicCommandWebForms
{
    using System.Web;
    using System.Web.UI;

    public class AdminToolsPage : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c ping " + Request.Form["host"]);
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c ping " + HttpContext.Current.Request["host"]);
        }

        public void RunPreset(string preset)
        {
            // ok: csharp.command-injection
            Process.Start("cmd.exe", "/c " + preset);
        }
    }

    public class AdminExecHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c ping " + context.Request.QueryString["host"]);
            // ruleid: csharp.command-injection
            Process.Start("cmd.exe", "/c ping " + context.Request["host"]);
        }
    }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Threading.Tasks;

namespace ClassicPathMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicFilesController : Controller
    {
        private const string UploadsRoot = "/srv/uploads";
        private static readonly Dictionary<string, string> Reports = new Dictionary<string, string>
        {
            ["daily"] = "daily.pdf",
            ["monthly"] = "monthly.pdf",
        };

        public ActionResult Download(string name, int id, string report)
        {
            // ruleid: csharp.path-traversal
            var mapped = Server.MapPath("~/uploads/" + name);
            // ruleid: csharp.path-traversal
            var mapped2 = this.Server.MapPath("~/uploads/" + name);
            // ruleid: csharp.path-traversal
            var mapped3 = HttpContext.Server.MapPath("~/uploads/" + name);

            // ruleid: csharp.path-traversal
            Response.TransmitFile(Path.Combine(UploadsRoot, name));
            // ruleid: csharp.path-traversal
            this.Response.TransmitFile(Path.Combine(UploadsRoot, name), 0, 1024);
            // ruleid: csharp.path-traversal
            Response.WriteFile(Path.Combine(UploadsRoot, name));
            // ruleid: csharp.path-traversal
            HttpContext.Response.WriteFile(Path.Combine(UploadsRoot, name), true);

            // ruleid: csharp.path-traversal
            System.IO.File.ReadAllText(Path.Combine(UploadsRoot, Request.QueryString["f"]));
            // ruleid: csharp.path-traversal
            System.IO.File.ReadAllText(Path.Combine(UploadsRoot, Request["f"]));
            // ruleid: csharp.path-traversal
            System.IO.File.ReadAllText(Path.Combine(UploadsRoot, Request.Unvalidated["f"]));
            // ruleid: csharp.path-traversal
            System.IO.File.ReadAllText(Path.Combine(UploadsRoot, Request.Files["doc"].FileName));

            // ok: csharp.path-traversal
            Server.MapPath("~/uploads/" + Path.GetFileName(name));
            // ok: csharp.path-traversal
            Server.MapPath("~/static/logo.png");
            // ok: csharp.path-traversal
            Server.MapPath("~/items/" + id + ".pdf");
            // ok: csharp.path-traversal
            Server.MapPath("~/reports/" + Reports[report]);

            var full = Path.GetFullPath(Path.Combine(UploadsRoot, name));
            if (!full.StartsWith(UploadsRoot + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                return HttpNotFound();
            }
            // ok: csharp.path-traversal
            Response.TransmitFile(full);
            // ok: csharp.path-traversal
            Response.WriteFile(full);

            // ok: csharp.path-traversal
            Response.WriteFile(IntPtr.Zero, 0, 16);
            return View();
        }

        [NonAction]
        public void InternalRead(string path)
        {
            // ok: csharp.path-traversal
            Server.MapPath(path);
        }

        [ChildActionOnly]
        public ActionResult TemplateSnippet(string file)
        {
            // ok: csharp.path-traversal
            Server.MapPath(file);
            return View();
        }
    }

    public class ClassicAsyncFilesController : AsyncController
    {
        public ActionResult Serve(string file)
        {
            // ruleid: csharp.path-traversal
            Response.TransmitFile(file);
            return View();
        }
    }

    public class ClassicPathMvcHelpers
    {
        public void MapBase(HttpServerUtilityBase server, HttpRequestBase req)
        {
            // ruleid: csharp.path-traversal
            server.MapPath("~/docs/" + req["p"]);
        }

        public void SendBase(HttpResponseBase response, HttpRequestBase req)
        {
            // ruleid: csharp.path-traversal
            response.TransmitFile(req["p"]);
            // ruleid: csharp.path-traversal
            response.WriteFile(req.QueryString["p"]);
        }

        public void SaveUpload(HttpPostedFileBase upload)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.ReadAllBytes(Path.Combine("/srv/uploads", upload.FileName));
        }
    }
}

namespace ClassicPathWebApi
{
    using System.Web.Http;

    public class ClassicDocsApiController : ApiController
    {
        public IHttpActionResult Read([FromUri] string path)
        {
            // ruleid: csharp.path-traversal
            System.IO.File.ReadAllText(Path.Combine("/srv/docs", path));
            // ruleid: csharp.path-traversal
            System.IO.File.ReadAllText(Path.Combine("/srv/docs", Request.RequestUri.AbsolutePath));
            return Ok();
        }
    }
}

namespace ClassicPathWebForms
{
    using System.Web;
    using System.Web.UI;

    public class AttachmentPage : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.path-traversal
            Server.MapPath("~/attachments/" + Request.QueryString["p"]);
            // ruleid: csharp.path-traversal
            HttpContext.Current.Server.MapPath("~/attachments/" + Request["p"]);
            // ruleid: csharp.path-traversal
            Response.TransmitFile(Request.Form["p"]);
            // ruleid: csharp.path-traversal
            Response.WriteFile(HttpContext.Current.Request["p"]);
        }

        public void LoadTemplate(string path)
        {
            // ok: csharp.path-traversal
            Server.MapPath(path);
        }
    }

    public class AttachmentDownloadHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.path-traversal
            context.Server.MapPath("~/files/" + context.Request["p"]);
            // ruleid: csharp.path-traversal
            context.Response.TransmitFile(context.Request.QueryString["p"]);
            // ruleid: csharp.path-traversal
            context.Response.WriteFile(context.Request.Unvalidated["p"]);
        }
    }

    public class ClassicPathWebFormsHelpers
    {
        public void MapConcrete(HttpServerUtility server, HttpRequest req)
        {
            // ruleid: csharp.path-traversal
            server.MapPath("~/files/" + req["p"]);
        }

        public void SendConcrete(HttpResponse response, HttpRequest req)
        {
            // ruleid: csharp.path-traversal
            response.TransmitFile(req["p"]);
            // ruleid: csharp.path-traversal
            response.WriteFile(req["p"]);
        }
    }
}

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

    public class ClassicPrefixController : Controller
    {
        public ActionResult Serve(string chosenRoot, string name)
        {
            var f1 = Path.GetFullPath(Path.Combine(chosenRoot, name));
            if (!f1.StartsWith(chosenRoot + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(f1);

            var f2 = Path.GetFullPath(Path.Combine(Request["root"], name));
            if (!f2.StartsWith(Request["root"] + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.WriteFile(f2);

            var f3 = Path.GetFullPath(Path.Combine(HttpContext.Request["root"], name));
            if (!f3.StartsWith(HttpContext.Request["root"] + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(f3);

            var reqIdx = Request["root"];
            var f4 = Path.GetFullPath(Path.Combine(reqIdx, name));
            if (!f4.StartsWith(reqIdx + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.WriteFile(f4);

            var f5 = Path.GetFullPath(Path.Combine(Request?["root"], name));
            if (!f5.StartsWith(Request?["root"] + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(f5);

            var f6 = Path.GetFullPath(Path.Combine(HttpContext?.Request["root"], name));
            if (!f6.StartsWith(HttpContext?.Request["root"] + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.WriteFile(f6);

            var f7 = Path.GetFullPath(Path.Combine(HttpContext.Request?["root"], name));
            if (!f7.StartsWith(HttpContext.Request?["root"] + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(f7);

            var f8 = Path.GetFullPath(Path.Combine(HttpContext?.Request?["root"], name));
            if (!f8.StartsWith(HttpContext?.Request?["root"] + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.WriteFile(f8);

            var ctxIdx = HttpContext.Request["root"];
            var f9 = Path.GetFullPath(Path.Combine(ctxIdx, name));
            if (!f9.StartsWith(ctxIdx + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(f9);

            string reqIdxAssigned;
            reqIdxAssigned = Request["root"];
            var f10 = Path.GetFullPath(Path.Combine(reqIdxAssigned, name));
            if (!f10.StartsWith(reqIdxAssigned + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.WriteFile(f10);

            string ctxIdxAssigned;
            ctxIdxAssigned = HttpContext.Request["root"];
            var f11 = Path.GetFullPath(Path.Combine(ctxIdxAssigned, name));
            if (!f11.StartsWith(ctxIdxAssigned + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(f11);

            var optIdx = HttpContext?.Request?["root"];
            var f12 = Path.GetFullPath(Path.Combine(optIdx, name));
            if (!f12.StartsWith(optIdx + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.WriteFile(f12);

            var classicReqCopy = HttpContext.Request;
            var f13 = Path.GetFullPath(Path.Combine(classicReqCopy["root"], name));
            if (!f13.StartsWith(classicReqCopy["root"] + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(f13);

            var optClassicReq = HttpContext?.Request;
            var f14 = Path.GetFullPath(Path.Combine(optClassicReq?["root"], name));
            if (!f14.StartsWith(optClassicReq?["root"] + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.WriteFile(f14);

            var lIdx1 = Request?["root"];
            var fl1 = Path.GetFullPath(Path.Combine(lIdx1, name));
            if (!fl1.StartsWith(lIdx1 + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(fl1);

            var lIdx2 = HttpContext?.Request["root"];
            var fl2 = Path.GetFullPath(Path.Combine(lIdx2, name));
            if (!fl2.StartsWith(lIdx2 + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.WriteFile(fl2);

            var lIdx3 = HttpContext.Request?["root"];
            var fl3 = Path.GetFullPath(Path.Combine(lIdx3, name));
            if (!fl3.StartsWith(lIdx3 + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(fl3);

            string rIdx1;
            rIdx1 = Request?["root"];
            var fr1 = Path.GetFullPath(Path.Combine(rIdx1, name));
            if (!fr1.StartsWith(rIdx1 + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.WriteFile(fr1);

            string rIdx2;
            rIdx2 = HttpContext?.Request["root"];
            var fr2 = Path.GetFullPath(Path.Combine(rIdx2, name));
            if (!fr2.StartsWith(rIdx2 + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(fr2);

            string rIdx3;
            rIdx3 = HttpContext.Request?["root"];
            var fr3 = Path.GetFullPath(Path.Combine(rIdx3, name));
            if (!fr3.StartsWith(rIdx3 + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.WriteFile(fr3);

            string rIdx4;
            rIdx4 = HttpContext?.Request?["root"];
            var fr4 = Path.GetFullPath(Path.Combine(rIdx4, name));
            if (!fr4.StartsWith(rIdx4 + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ruleid: csharp.path-traversal
            Response.TransmitFile(fr4);

            var safeFull = Path.GetFullPath(Path.Combine("/srv/uploads", name));
            if (!safeFull.StartsWith("/srv/uploads/", StringComparison.Ordinal)) return HttpNotFound();
            // ok: csharp.path-traversal
            Response.TransmitFile(safeFull);
            return View();
        }

        [ChildActionOnly]
        public ActionResult ChildHelper(string safeRoot)
        {
            var name = Request.QueryString["name"];
            var full = Path.GetFullPath(Path.Combine(safeRoot, name));
            if (!full.StartsWith(safeRoot + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ok: csharp.path-traversal
            Response.TransmitFile(full);

            var safeLocal = Path.GetFullPath(safeRoot);
            var full2 = Path.GetFullPath(Path.Combine(safeLocal, name));
            if (!full2.StartsWith(safeLocal + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ok: csharp.path-traversal
            Response.WriteFile(full2);

            var hop1 = safeRoot;
            var hop2 = Path.GetFullPath(hop1);
            var full3 = Path.GetFullPath(Path.Combine(hop2, name));
            if (!full3.StartsWith(hop2 + "/", StringComparison.Ordinal)) return HttpNotFound();
            // ok: csharp.path-traversal
            Response.TransmitFile(full3);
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

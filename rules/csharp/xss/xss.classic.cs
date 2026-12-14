using System;
using System.Net.Mime;

namespace ClassicXssMvc
{
    using System.Web;
    using System.Web.Mvc;
    using System.Web.Security.AntiXss;

    public class ClassicRenderController : Controller
    {
        public ActionResult EchoHtml(string q, int count)
        {
            // ruleid: csharp.xss
            Response.Write("<p>" + q + "</p>");
            // ruleid: csharp.xss
            this.Response.Write(q);
            // ruleid: csharp.xss
            Response.Write(q.ToCharArray(), 0, q.Length);
            // ruleid: csharp.xss
            HttpContext.Response.Write(q);

            // ruleid: csharp.xss
            Response.Write(Request.QueryString["q"]);
            // ruleid: csharp.xss
            Response.Write(Request["q"]);
            // ruleid: csharp.xss
            Response.Write(Request.Unvalidated.Form["q"]);
            // ruleid: csharp.xss
            Response.Write(Request.Cookies["theme"].Value);
            // ruleid: csharp.xss
            Response.Write(Request.Files["doc"].FileName);
            // ruleid: csharp.xss
            Response.Write(Request.Path);

            // ruleid: csharp.xss
            var c1 = Content("<p>" + q + "</p>", "text/html");
            // ruleid: csharp.xss
            var c2 = new ContentResult { Content = "<p>" + q + "</p>", ContentType = "text/html" };
            // ok: csharp.xss
            var cPlain = Content(q, "text/plain");

            // ruleid: csharp.xss
            var h1 = new HtmlString(q);
            // ruleid: csharp.xss
            var h2 = new System.Web.HtmlString(q);
            // ruleid: csharp.xss
            var h3 = new MvcHtmlString(q);
            // ruleid: csharp.xss
            var h4 = new System.Web.Mvc.MvcHtmlString(q);
            // ruleid: csharp.xss
            var h5 = MvcHtmlString.Create(q);
            // ruleid: csharp.xss
            var h6 = System.Web.Mvc.MvcHtmlString.Create(q);

            // ok: csharp.xss
            Response.Write("<p>Count: " + count + "</p>");
            // ok: csharp.xss
            Response.Write(AntiXssEncoder.HtmlEncode(q, false));
            // ok: csharp.xss
            Response.Write(System.Web.Security.AntiXss.AntiXssEncoder.HtmlEncode(q, true));
            // ok: csharp.xss
            Response.Write(HttpUtility.HtmlEncode(q));
            // ok: csharp.xss
            Response.Write(Server.HtmlEncode(q));
            // ok: csharp.xss
            Response.Write(this.Server.HtmlEncode(q));
            // ok: csharp.xss
            Response.Write(HttpContext.Server.HtmlEncode(q));

            // exact: true check - a sink nested inside an encoder argument still fires.
            // ruleid: csharp.xss
            var nested = AntiXssEncoder.HtmlEncode(new MvcHtmlString(q).ToHtmlString(), false);
            return View();
        }

        public ActionResult ExplicitHtmlContentType(string q)
        {
            Response.ContentType = "text/html; charset=utf-8";
            // ruleid: csharp.xss
            Response.Write("<p>" + q + "</p>");
            return View();
        }

        public ActionResult PlainTextWrite(string q)
        {
            Response.ContentType = "text/plain";
            // ok: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult JsonWrite(string q)
        {
            Response.ContentType = "application/json; charset=utf-8";
            // ok: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult MediaTypePlainWrite(string q)
        {
            Response.ContentType = MediaTypeNames.Text.Plain;
            // ok: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult UnrelatedContentTypeWrite(string q)
        {
            var upstream = (System.Net.HttpWebRequest)System.Net.WebRequest.Create("https://api.example.com/data");
            upstream.ContentType = "application/json";
            // ruleid: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult JsonThenHtmlWrite(string q)
        {
            Response.ContentType = "application/json";
            Response.ContentType = "text/html";
            // ruleid: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult PlainThenMediaTypeHtmlWrite(string q)
        {
            Response.ContentType = "text/plain";
            Response.ContentType = MediaTypeNames.Text.Html;
            // ruleid: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult MediaTypePlainThenHtmlWrite(string q)
        {
            Response.ContentType = MediaTypeNames.Text.Plain;
            Response.ContentType = "text/html";
            // ruleid: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult MediaTypePlainThenMediaTypeHtmlWrite(string q)
        {
            Response.ContentType = MediaTypeNames.Text.Plain;
            Response.ContentType = MediaTypeNames.Text.Html;
            // ruleid: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult HtmlThenJsonWrite(string q)
        {
            Response.ContentType = "text/html";
            Response.ContentType = "application/json";
            // ok: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult HtmlThenMediaTypePlainWrite(string q)
        {
            Response.ContentType = "text/html";
            Response.ContentType = MediaTypeNames.Text.Plain;
            // ok: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult HtmlThenJsonThenHtmlWrite(string q)
        {
            Response.ContentType = "text/html";
            Response.ContentType = "application/json";
            Response.ContentType = "text/html";
            // ruleid: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult IfJsonWriteReturnElseHtml(string q, bool asJson)
        {
            if (asJson)
            {
                Response.ContentType = "application/json";
                // ok: csharp.xss
                Response.Write(q);
                return View();
            }
            Response.ContentType = "text/html";
            // ruleid: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult ThisResponseJsonThenUnqualifiedWrite(string q)
        {
            this.Response.ContentType = "application/json";
            // ok: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult ThisResponseMediaTypePlainThenUnqualifiedWrite(string q)
        {
            this.Response.ContentType = MediaTypeNames.Text.Plain;
            // ok: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult UnqualifiedJsonThenThisResponseWrite(string q)
        {
            Response.ContentType = "application/json";
            // ok: csharp.xss
            this.Response.Write(q);
            return View();
        }

        public ActionResult ConditionalHtmlBranch(string q, bool asJson)
        {
            if (asJson)
            {
                Response.ContentType = "application/json";
                // ok: csharp.xss
                return Content(q, "application/json");
            }
            Response.ContentType = "text/html";
            // ruleid: csharp.xss
            Response.Write(q);
            return View();
        }

        public ActionResult NullConditionalWrite(string q)
        {
            // ruleid: csharp.xss
            System.Web.HttpContext.Current?.Response.Write(q);
            return View();
        }

        public ActionResult NullConditionalUnrelatedContentType(string q)
        {
            var upstream = (System.Net.HttpWebRequest)System.Net.WebRequest.Create("https://api.example.com/data");
            upstream.ContentType = "application/json";
            // ruleid: csharp.xss
            System.Web.HttpContext.Current?.Response.Write(q);
            return View();
        }

        [NonAction]
        public void FormatInternal(string markup)
        {
            // ok: csharp.xss
            Response.Write(markup);
        }

        [ChildActionOnly]
        public ActionResult FooterWidget(string html)
        {
            // ok: csharp.xss
            Response.Write(html);
            return View();
        }
    }

    public class ClassicAsyncRenderController : AsyncController
    {
        public ActionResult Banner(string title)
        {
            // ruleid: csharp.xss
            Response.Write("<h1>" + title + "</h1>");
            return View();
        }
    }

    public class ClassicXssMvcHelpers
    {
        public void WriteBase(HttpResponseBase response, HttpServerUtilityBase server, HttpRequestBase req)
        {
            // ruleid: csharp.xss
            response.Write(req["q"]);
            // ok: csharp.xss
            response.Write(server.HtmlEncode(req["q"]));
        }

        public void WriteBasePlain(HttpResponseBase response, HttpRequestBase req)
        {
            response.ContentType = "text/plain";
            // ok: csharp.xss
            response.Write(req["q"]);
        }

        public void WriteBaseJsonThenHtml(HttpResponseBase response, HttpRequestBase req)
        {
            response.ContentType = "application/json";
            response.ContentType = "text/html";
            // ruleid: csharp.xss
            response.Write(req["q"]);
        }

        public void RenderWithHelpers(HtmlHelper helper, HtmlHelper<string> typedHelper, HttpRequestBase req)
        {
            // ruleid: csharp.xss
            helper.Raw(req["q"]);
            // ruleid: csharp.xss
            typedHelper.Raw(req["q"]);
            // ok: csharp.xss
            new MvcHtmlString(helper.Encode(req["q"]));
            // ok: csharp.xss
            new MvcHtmlString(typedHelper.Encode(req["q"]));
        }

        public void UploadName(HttpPostedFileBase upload)
        {
            // ruleid: csharp.xss
            MvcHtmlString.Create(upload.FileName);
        }
    }

    public class ClassicRazorViewPage : WebViewPage
    {
        public void Execute()
        {
            var q = HttpContext.Current.Request.QueryString["q"];
            // ruleid: csharp.xss
            Html.Raw(q);
            // ok: csharp.xss
            var safe = new MvcHtmlString(Html.Encode(q));
        }
    }
}

namespace ClassicXssWebApi
{
    using System.Web;
    using System.Web.Http;

    public class ClassicMarkupApiController : ApiController
    {
        public IHttpActionResult Preview([FromUri] string html)
        {
            // ruleid: csharp.xss
            var a = new HtmlString(html);
            // ruleid: csharp.xss
            var b = new HtmlString(Request.RequestUri.Query);
            return Ok();
        }
    }
}

namespace ClassicXssWebForms
{
    using System.Web;
    using System.Web.Security.AntiXss;
    using System.Web.UI;

    public class SearchResultsPage : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.xss
            Response.Write(Request.QueryString["q"]);
            // ruleid: csharp.xss
            Response.Write(Request["q"]);
            // ruleid: csharp.xss
            HttpContext.Current.Response.Write(HttpContext.Current.Request.Form["q"]);
            // ruleid: csharp.xss
            Response.Write(Request.Unvalidated["q"]);
            // ruleid: csharp.xss
            Response.Write(Request.Path);
            // ruleid: csharp.xss
            Response.Write(HttpContext.Current?.Request?.Path);

            // ok: csharp.xss
            Response.Write(Server.HtmlEncode(Request["q"]));
            // ok: csharp.xss
            Response.Write(AntiXssEncoder.HtmlEncode(Request["q"], false));
            // ok: csharp.xss
            Response.Write(HttpUtility.HtmlEncode(Request["q"]));
        }

        public void RenderBanner(string banner)
        {
            // ok: csharp.xss
            Response.Write(banner);
        }
    }

    public class HtmlEchoHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.xss
            context.Response.Write(context.Request["q"]);
        }
    }

    public class JsonEchoHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            context.Response.ContentType = "application/json";
            // ok: csharp.xss
            context.Response.Write(context.Request["q"]);
        }
    }

    public class MediaTypePlainEchoHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            context.Response.ContentType = MediaTypeNames.Text.Plain;
            // ok: csharp.xss
            context.Response.Write(context.Request["q"]);
        }
    }

    public class NullConditionalJsonHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            context.Response.ContentType = "application/json";
            // ok: csharp.xss
            context?.Response.Write(context.Request["q"]);
        }
    }

    public class NullConditionalMediaTypePlainHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            context.Response.ContentType = MediaTypeNames.Text.Plain;
            // ok: csharp.xss
            context?.Response.Write(context.Request["q"]);
        }
    }

    public class ClassicXssWebFormsHelpers
    {
        public void WriteConcrete(HttpResponse response, HttpServerUtility server, HttpRequest req)
        {
            // ruleid: csharp.xss
            response.Write(req["q"]);
            // ok: csharp.xss
            response.Write(server.HtmlEncode(req["q"]));
        }

        public void WriteConcretePlain(HttpResponse response, HttpRequest req)
        {
            response.ContentType = "text/plain";
            // ok: csharp.xss
            response.Write(req["q"]);
        }

        public void WriteConcreteJsonThenHtml(HttpResponse response, HttpRequest req)
        {
            response.ContentType = "application/json";
            response.ContentType = "text/html";
            // ruleid: csharp.xss
            response.Write(req["q"]);
        }

        public void WriteConcreteHtmlThenJson(HttpResponse response, HttpRequest req)
        {
            response.ContentType = "text/html";
            response.ContentType = "application/json";
            // ok: csharp.xss
            response.Write(req["q"]);
        }
    }
}

namespace CoreXssWithSystemWebImport
{
    using System.Web;
    using Microsoft.AspNetCore.Html;
    using Microsoft.AspNetCore.Mvc;

    public class MixedImportsController : Microsoft.AspNetCore.Mvc.ControllerBase
    {
        public IActionResult Render()
        {
            var encoded = HttpUtility.HtmlEncode("x");
            // ok: csharp.xss
            var a = new Microsoft.AspNetCore.Html.HtmlString(Request.Path);
            // ok: csharp.xss
            var b = new Microsoft.AspNetCore.Html.HtmlString(Request.PathBase);
            // ruleid: csharp.xss
            var c = new Microsoft.AspNetCore.Html.HtmlString(Request.Path.Value);
            // ruleid: csharp.xss
            var d = new Microsoft.AspNetCore.Html.HtmlString(Request.PathBase.Value);
            return Content(encoded, "text/plain");
        }
    }
}

namespace ClassicDecodeOfEncode
{
    using System.Net;
    using System.Web;
    using System.Web.Mvc;
    using System.Web.Security.AntiXss;

    public class ClassicDecodeController : Controller
    {
        public ActionResult DecodeOfEncode(string q)
        {
            // ruleid: csharp.xss
            Response.Write(Server.HtmlDecode(Server.HtmlEncode(q)));
            // ruleid: csharp.xss
            Response.Write(HttpContext.Server.HtmlDecode(AntiXssEncoder.HtmlEncode(q, false)));
            // ruleid: csharp.xss
            Response.Write(Server.UrlDecode(Server.HtmlEncode(q)));
            // ruleid: csharp.xss
            Response.Write(HttpContext.Server.UrlDecode(AntiXssEncoder.HtmlEncode(q, false)));
            // ruleid: csharp.xss
            Response.Write(Server.UrlDecode(WebUtility.UrlEncode(q)));
            // ruleid: csharp.xss
            Response.Write(HttpContext.Server.UrlDecode(WebUtility.UrlEncode(q)));
            // ok: csharp.xss
            Response.Write(Server.HtmlDecode(WebUtility.UrlEncode(q)));
            // ok: csharp.xss
            Response.Write(Server.HtmlEncode(Server.UrlDecode(WebUtility.UrlEncode(q))));
            return View();
        }
    }

    public class ClassicDecodeHelpers
    {
        public void WriteWithServer(HttpResponseBase response, HttpServerUtility srv, HttpRequestBase req)
        {
            // ruleid: csharp.xss
            response.Write(srv.HtmlDecode(WebUtility.HtmlEncode(req["q"])));
            // ruleid: csharp.xss
            response.Write(srv.UrlDecode(WebUtility.UrlEncode(req["q"])));
        }

        public void WriteWithBase(HttpResponseBase response, HttpServerUtilityBase srvBase, HttpRequestBase req)
        {
            // ruleid: csharp.xss
            response.Write(srvBase.HtmlDecode(srvBase.HtmlEncode(req["q"])));
            // ruleid: csharp.xss
            response.Write(srvBase.UrlDecode(srvBase.HtmlEncode(req["q"])));
            // ruleid: csharp.xss
            response.Write(srvBase.UrlDecode(WebUtility.UrlEncode(req["q"])));
        }
    }

    public class ClassicDecodeViewPage : WebViewPage
    {
        public void Execute()
        {
            var q = HttpContext.Current.Request.QueryString["q"];
            // ruleid: csharp.xss
            _ = new MvcHtmlString(HttpUtility.HtmlDecode(Html.Encode(q)));
            // ruleid: csharp.xss
            _ = new MvcHtmlString(HttpUtility.UrlDecode(Html.Encode(q)));
        }
    }
}

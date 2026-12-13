using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;

namespace ClassicSsrfMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicProxyController : Controller
    {
        public async Task<ActionResult> Fetch(string url, string slug, int id)
        {
            using var wc = new WebClient();
            // ruleid: csharp.ssrf
            wc.DownloadString(url);
            // ruleid: csharp.ssrf
            wc.DownloadData(url);
            // ruleid: csharp.ssrf
            wc.DownloadFile(url, "/tmp/out");
            // ruleid: csharp.ssrf
            await wc.DownloadStringTaskAsync(url);
            // ruleid: csharp.ssrf
            wc.OpenRead(url);
            // ruleid: csharp.ssrf
            wc.OpenWrite(url);
            // ruleid: csharp.ssrf
            wc.UploadString(url, "payload");
            // ruleid: csharp.ssrf
            wc.UploadData(url, Array.Empty<byte>());
            // ruleid: csharp.ssrf
            wc.BaseAddress = url;
            // ruleid: csharp.ssrf
            var wcInit = new WebClient { BaseAddress = url };

            // ruleid: csharp.ssrf
            WebRequest.Create(url);
            // ruleid: csharp.ssrf
            WebRequest.CreateHttp(Request.QueryString["u"]);
            // ruleid: csharp.ssrf
            HttpWebRequest.Create(Request["u"]);
            // ruleid: csharp.ssrf
            WebRequest.Create(Request.Unvalidated["u"]);
            // ruleid: csharp.ssrf
            WebRequest.Create(Request.UrlReferrer.AbsoluteUri);
            // ruleid: csharp.ssrf
            WebRequest.Create("https://" + Request.Url.Authority + "/api");
            // ruleid: csharp.ssrf
            WebRequest.Create("https://" + Request.Headers["Host"] + "/api");

            // ok: csharp.ssrf
            wc.DownloadString("https://api.example.com/hosts/" + Request.Url.Host);
            // ok: csharp.ssrf
            wc.DownloadString("https://api.example.com/items/" + slug);
            // ok: csharp.ssrf
            wc.DownloadString("https://api.example.com/items/" + Uri.EscapeDataString(slug));
            // ok: csharp.ssrf
            wc.DownloadString("https://api.example.com/items/" + HttpUtility.UrlEncode(slug));
            // ok: csharp.ssrf
            wc.DownloadString("https://api.example.com/items/" + id);
            // ok: csharp.ssrf
            wc.DownloadString("https://status.example.com/health");
            return View();
        }

        [NonAction]
        public void InternalFetch(string target)
        {
            using var wc = new WebClient();
            // ok: csharp.ssrf
            wc.DownloadString(target);
        }

        [ChildActionOnly]
        public ActionResult FeedWidget(string feedUrl)
        {
            using var wc = new WebClient();
            // ok: csharp.ssrf
            wc.DownloadString(feedUrl);
            return View();
        }
    }

    public class ClassicAsyncProxyController : AsyncController
    {
        public ActionResult Pull(string endpoint)
        {
            // ruleid: csharp.ssrf
            WebRequest.Create(endpoint);
            return View();
        }
    }
}

namespace ClassicSsrfWebApi
{
    using System.Web.Http;

    public class ClassicWebhookApiController : ApiController
    {
        public async Task<IHttpActionResult> Dispatch([FromUri] string callback, [FromUri] int id)
        {
            using var wc = new WebClient();
            // ruleid: csharp.ssrf
            wc.DownloadString(callback);
            // ok: csharp.ssrf
            wc.DownloadString("https://hooks.example.com/" + id);
            // ruleid: csharp.ssrf
            WebRequest.Create(Request.RequestUri.Query);
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.ssrf
            wc.UploadString(body, "ok");
            return Ok();
        }
    }
}

namespace ClassicSsrfWebForms
{
    using System.Web;
    using System.Web.UI;

    public class FeedPreviewPage : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            using var wc = new WebClient();
            // ruleid: csharp.ssrf
            WebRequest.Create(Request.QueryString["url"]);
            // ruleid: csharp.ssrf
            wc.DownloadString(HttpContext.Current.Request["url"]);
        }

        public void LoadKnownFeed(string endpoint)
        {
            using var wc = new WebClient();
            // ok: csharp.ssrf
            wc.DownloadString(endpoint);
        }
    }

    public class FeedProxyHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            using var wc = new WebClient();
            // ruleid: csharp.ssrf
            WebRequest.CreateHttp(context.Request["url"]);
            // ruleid: csharp.ssrf
            wc.DownloadData(context.Request.Unvalidated["url"]);
        }
    }
}

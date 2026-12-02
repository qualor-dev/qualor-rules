using System;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace ClassicRegexMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicSearchController : Controller
    {
        public ActionResult MatchText(string pattern, int maxLen)
        {
            // ruleid: csharp.regex-injection
            Regex.IsMatch("sample", pattern);
            // ruleid: csharp.regex-injection
            var r1 = new Regex(Request.QueryString["p"]);
            // ruleid: csharp.regex-injection
            Regex.Match("sample", Request["p"]);
            // ruleid: csharp.regex-injection
            Regex.Matches("sample", Request.Params["p"]);
            // ruleid: csharp.regex-injection
            Regex.Replace("sample", Request.Unvalidated.Form["p"], "x");
            // ruleid: csharp.regex-injection
            Regex.Split("sample", Request.Cookies["pat"].Value);

            // ok: csharp.regex-injection
            Regex.IsMatch("sample", Regex.Escape(pattern));
            // ok: csharp.regex-injection
            Regex.IsMatch(pattern, "^[a-z]+$");
            // ok: csharp.regex-injection
            var rLen = new Regex("^\\w{1," + maxLen + "}$");
            return View();
        }

        [NonAction]
        public bool InternalMatch(string pat)
        {
            // ok: csharp.regex-injection
            return Regex.IsMatch("sample", pat);
        }

        [ChildActionOnly]
        public ActionResult HighlightBox(string pat)
        {
            // ok: csharp.regex-injection
            Regex.IsMatch("sample", pat);
            return View();
        }
    }

    public class ClassicAsyncSearchController : AsyncController
    {
        public ActionResult Filter(string expr)
        {
            // ruleid: csharp.regex-injection
            var r = new Regex(expr);
            return View();
        }
    }

    public class ClassicRegexUploadHelper
    {
        public void MatchUploadName(HttpPostedFileBase upload)
        {
            // ruleid: csharp.regex-injection
            Regex.IsMatch("sample", upload.FileName);
        }
    }
}

namespace ClassicRegexWebApi
{
    using System.Web.Http;

    public class ClassicPatternApiController : ApiController
    {
        public async Task<IHttpActionResult> Check([FromUri] string pat, [FromUri] int count)
        {
            // ruleid: csharp.regex-injection
            Regex.IsMatch("sample", pat);
            // ok: csharp.regex-injection
            var rCount = new Regex("^a{" + count + "}$");
            // ruleid: csharp.regex-injection
            Regex.IsMatch("sample", Request.RequestUri.Query);
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.regex-injection
            var rBody = new Regex(body);
            return Ok();
        }
    }
}

namespace ClassicRegexWebForms
{
    using System.Web;
    using System.Web.UI;

    public class LogFilterPage : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.regex-injection
            Regex.IsMatch("entry", Request.Form["pat"]);
            // ruleid: csharp.regex-injection
            var r = new Regex(HttpContext.Current.Request["pat"]);
        }

        public void MatchPreset(string preset)
        {
            // ok: csharp.regex-injection
            Regex.IsMatch("entry", preset);
        }
    }

    public class LogFilterHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.regex-injection
            Regex.IsMatch("entry", context.Request.QueryString["pat"]);
            // ruleid: csharp.regex-injection
            var r = new Regex(context.Request["pat"]);
        }
    }
}

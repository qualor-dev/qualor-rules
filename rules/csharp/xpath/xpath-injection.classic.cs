using System;
using System.Threading.Tasks;
using System.Xml;
using System.Xml.Linq;
using System.Xml.XPath;

namespace ClassicXpathMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicCatalogController : Controller
    {
        private readonly XmlDocument _doc = new XmlDocument();
        private readonly XDocument _xdoc = new XDocument();

        public ActionResult Lookup(string title, int year)
        {
            // ruleid: csharp.xpath-injection
            _doc.SelectNodes("//book[title='" + title + "']");
            // ruleid: csharp.xpath-injection
            _doc.SelectSingleNode("//book[author='" + Request.QueryString["a"] + "']");
            // ruleid: csharp.xpath-injection
            _doc.SelectNodes("//book[code='" + Request["code"] + "']");
            // ruleid: csharp.xpath-injection
            _doc.SelectNodes("//book[tag='" + Request.Params["tag"] + "']");
            // ruleid: csharp.xpath-injection
            _doc.SelectNodes("//book[raw='" + Request.Unvalidated.Form["raw"] + "']");
            // ruleid: csharp.xpath-injection
            _xdoc.XPathSelectElements("//book[cookie='" + Request.Cookies["pref"].Value + "']");

            // ok: csharp.xpath-injection
            _doc.SelectNodes("//book[year=" + year + "]");
            // ok: csharp.xpath-injection
            var expr = XPathExpression.Compile("//book[title=$title]");
            return View();
        }

        [NonAction]
        public void InternalQuery(string raw)
        {
            // ok: csharp.xpath-injection
            _doc.SelectNodes("//book[title='" + raw + "']");
        }

        [ChildActionOnly]
        public ActionResult FeaturedBox(string genre)
        {
            // ok: csharp.xpath-injection
            _doc.SelectNodes("//book[genre='" + genre + "']");
            return View();
        }
    }

    public class ClassicAsyncCatalogController : AsyncController
    {
        private readonly XmlDocument _doc = new XmlDocument();

        public ActionResult Search(string isbn)
        {
            // ruleid: csharp.xpath-injection
            _doc.SelectSingleNode("//book[isbn='" + isbn + "']");
            return View();
        }
    }

    public class ClassicXpathUploadHelper
    {
        private readonly XmlDocument _doc = new XmlDocument();

        public void MatchUpload(HttpPostedFileBase upload)
        {
            // ruleid: csharp.xpath-injection
            _doc.SelectNodes("//attachment[name='" + upload.FileName + "']");
        }
    }
}

namespace ClassicXpathWebApi
{
    using System.Web.Http;

    public class ClassicXmlApiController : ApiController
    {
        private readonly XmlDocument _doc = new XmlDocument();

        public async Task<IHttpActionResult> Query([FromUri] string author, [FromUri] int count)
        {
            // ruleid: csharp.xpath-injection
            _doc.SelectNodes("//book[author='" + author + "']");
            // ok: csharp.xpath-injection
            _doc.SelectNodes("//book[position()<=" + count + "]");
            // ruleid: csharp.xpath-injection
            _doc.SelectNodes("//book[uri='" + Request.RequestUri.Query + "']");
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.xpath-injection
            _doc.SelectSingleNode("//book[body='" + body + "']");
            return Ok();
        }
    }
}

namespace ClassicXpathWebForms
{
    using System.Web;
    using System.Web.UI;

    public class BookLookupPage : Page
    {
        private readonly XmlDocument _doc = new XmlDocument();

        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.xpath-injection
            _doc.SelectNodes("//book[title='" + Request.Form["title"] + "']");
            // ruleid: csharp.xpath-injection
            _doc.SelectSingleNode("//book[id='" + HttpContext.Current.Request["id"] + "']");
        }

        public void LoadPreset(string expr)
        {
            // ok: csharp.xpath-injection
            _doc.SelectNodes("//book[code='" + expr + "']");
        }
    }

    public class BookQueryHandler : IHttpHandler
    {
        private readonly XmlDocument _doc = new XmlDocument();
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.xpath-injection
            _doc.SelectNodes("//book[title='" + context.Request.QueryString["t"] + "']");
            // ruleid: csharp.xpath-injection
            _doc.SelectSingleNode("//book[id='" + context.Request["id"] + "']");
        }
    }
}

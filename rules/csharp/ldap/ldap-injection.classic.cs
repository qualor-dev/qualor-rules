using System;
using System.DirectoryServices;
using System.DirectoryServices.Protocols;
using System.Threading.Tasks;

namespace ClassicLdapMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicDirectoryController : Controller
    {
        public ActionResult Find(string name, int deptId)
        {
            using var searcher = new DirectorySearcher();
            // ruleid: csharp.ldap-injection
            searcher.Filter = "(&(objectClass=user)(cn=" + name + "))";
            // ruleid: csharp.ldap-injection
            var s2 = new DirectorySearcher("(uid=" + Request.QueryString["u"] + ")");
            // ruleid: csharp.ldap-injection
            var s3 = new DirectorySearcher("(uid=" + Request["u"] + ")");
            // ruleid: csharp.ldap-injection
            var s4 = new DirectorySearcher("(uid=" + Request.Params["u"] + ")");
            // ruleid: csharp.ldap-injection
            var s5 = new DirectorySearcher("(uid=" + Request.Unvalidated.Form["u"] + ")");
            // ruleid: csharp.ldap-injection
            var sr = new SearchRequest("dc=example,dc=com", "(mail=" + Request.Cookies["mail"].Value + ")", System.DirectoryServices.Protocols.SearchScope.Subtree);

            // ok: csharp.ldap-injection
            searcher.Filter = "(&(objectClass=user)(cn=" + Encoder.LdapFilterEncode(name) + "))";
            // ok: csharp.ldap-injection
            searcher.Filter = "(departmentNumber=" + deptId + ")";
            return View();
        }

        [NonAction]
        public void InternalFind(string raw)
        {
            // ok: csharp.ldap-injection
            var s = new DirectorySearcher("(cn=" + raw + ")");
        }

        [ChildActionOnly]
        public ActionResult DirectoryCard(string cn)
        {
            // ok: csharp.ldap-injection
            var s = new DirectorySearcher("(cn=" + cn + ")");
            return View();
        }
    }

    public class ClassicAsyncDirectoryController : AsyncController
    {
        public ActionResult Lookup(string alias)
        {
            // ruleid: csharp.ldap-injection
            var s = new DirectorySearcher("(sn=" + alias + ")");
            return View();
        }
    }

    public class ClassicLdapUploadHelper
    {
        public void SearchByUpload(HttpPostedFileBase upload)
        {
            // ruleid: csharp.ldap-injection
            var s = new DirectorySearcher("(cn=" + upload.FileName + ")");
        }
    }
}

namespace ClassicLdapWebApi
{
    using System.Web.Http;

    public class ClassicUsersApiController : ApiController
    {
        public async Task<IHttpActionResult> Search([FromUri] string cn, [FromUri] int limit)
        {
            // ruleid: csharp.ldap-injection
            var s1 = new DirectorySearcher("(cn=" + cn + ")");
            // ok: csharp.ldap-injection
            var sOk = new DirectorySearcher("(uidNumber=" + limit + ")");
            // ruleid: csharp.ldap-injection
            var s2 = new DirectorySearcher("(cn=" + Request.RequestUri.Query + ")");
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.ldap-injection
            var s3 = new DirectorySearcher("(cn=" + body + ")");
            return Ok();
        }
    }
}

namespace ClassicLdapWebForms
{
    using System.Web;
    using System.Web.UI;

    public class PeopleLookupPage : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.ldap-injection
            var s1 = new DirectorySearcher("(cn=" + Request.Form["cn"] + ")");
            // ruleid: csharp.ldap-injection
            var s2 = new DirectorySearcher("(cn=" + HttpContext.Current.Request["cn"] + ")");
        }

        public void LoadPreset(string filter)
        {
            // ok: csharp.ldap-injection
            var s = new DirectorySearcher("(cn=" + filter + ")");
        }
    }

    public class PeopleLookupHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.ldap-injection
            var s1 = new DirectorySearcher("(cn=" + context.Request.QueryString["cn"] + ")");
            // ruleid: csharp.ldap-injection
            var s2 = new DirectorySearcher("(cn=" + context.Request["cn"] + ")");
        }
    }
}

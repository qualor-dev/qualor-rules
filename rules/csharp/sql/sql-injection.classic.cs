using System;
using System.Data.Entity;
using System.Data.SqlClient;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Threading.Tasks;

namespace ClassicSqlModel
{
    public class ClassicOrder
    {
        public int Id { get; set; }
        public string Code { get; set; }
    }

    public class ClassicShopContext : DbContext
    {
        public DbSet<ClassicOrder> Orders { get; set; }
    }
}

namespace ClassicSqlMvc
{
    using System.Web;
    using System.Web.Mvc;
    using ClassicSqlModel;

    public class ClassicOrdersController : Controller
    {
        private readonly SqlConnection _conn = new SqlConnection();
        private readonly ClassicShopContext _db = new ClassicShopContext();

        public ActionResult Search(string filter, int page, Guid tenantId, DateTime since, bool includeClosed)
        {
            // ruleid: csharp.sql-injection
            var c1 = new SqlCommand("SELECT * FROM Orders WHERE Code = '" + filter + "'", _conn);

            // ok: csharp.sql-injection
            var okScalar = new SqlCommand("SELECT * FROM Orders WHERE Page = " + page + " AND Tenant = '" + tenantId + "' AND Created > '" + since + "' AND Closed = " + includeClosed, _conn);

            // ok: csharp.sql-injection
            var okParam = new SqlCommand("SELECT * FROM Orders WHERE Code = @code", _conn);
            okParam.Parameters.AddWithValue("@code", filter);

            return View();
        }

        public ActionResult ClassicRequestParts()
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Q = '" + Request.QueryString["q"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE F = '" + Request.Form["f"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE P = '" + Request.Params["p"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE H = '" + Request.Headers["X-Tag"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE C = '" + Request.Cookies["pref"].Value + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE R = '" + Request.RawUrl + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE U = '" + Request.Url.PathAndQuery + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Pa = '" + Request.Path + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Pi = '" + Request.PathInfo + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Fp = '" + Request.FilePath + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Ua = '" + Request.UserAgent + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Ip = '" + Request.UserHostAddress + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Hn = '" + Request.UserHostName + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Ref = '" + Request.UrlReferrer.AbsoluteUri + "'", _conn);
            var body = new StreamReader(Request.InputStream).ReadToEnd();
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Body = '" + body + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Upload = '" + Request.Files["doc"].FileName + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Idx = '" + Request["id"] + "'", _conn);
            return View();
        }

        public ActionResult UnvalidatedAndLocals()
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Uq = '" + Request.Unvalidated.QueryString["q"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Uf = '" + Request.Unvalidated.Form["f"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Uc = '" + Request.Unvalidated.Cookies["c"].Value + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Uh = '" + Request.Unvalidated.Headers["X-Raw"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Ur = '" + Request.Unvalidated.RawUrl + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Uu = '" + Request.Unvalidated.Url.Query + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Up = '" + Request.Unvalidated.Path + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Upi = '" + Request.Unvalidated.PathInfo + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Ufi = '" + Request.Unvalidated.Files["doc"].FileName + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Ui = '" + Request.Unvalidated["field"] + "'", _conn);

            var localReq = Request;
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE L1 = '" + localReq.Params["k"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE L2 = '" + localReq["k"] + "'", _conn);

            var ctxReq = HttpContext.Request;
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE L3 = '" + ctxReq.Form["k"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE L4 = '" + ctxReq["k"] + "'", _conn);
            return View();
        }

        public async Task<ActionResult> Ef6Sinks(string code)
        {
            var cmd = new SqlCommand();
            // ruleid: csharp.sql-injection
            cmd.CommandText = "SELECT * FROM Orders WHERE Code = '" + code + "'";
            // ruleid: csharp.sql-injection
            var adapter = new SqlDataAdapter("SELECT * FROM Orders WHERE Code = '" + code + "'", _conn);

            // ruleid: csharp.sql-injection
            _db.Database.SqlQuery<ClassicOrder>("SELECT * FROM Orders WHERE Code = '" + code + "'");
            // ruleid: csharp.sql-injection
            _db.Database.SqlQuery<ClassicOrder>($"SELECT * FROM Orders WHERE Code = '{code}'");
            // ruleid: csharp.sql-injection
            _db.Database.SqlQuery(typeof(ClassicOrder), "SELECT * FROM Orders WHERE Code = '" + code + "'");
            Type entityType = typeof(ClassicOrder);
            // ruleid: csharp.sql-injection
            _db.Database.SqlQuery(entityType, $"SELECT * FROM Orders WHERE Code = '{code}'");

            // ruleid: csharp.sql-injection
            _db.Database.ExecuteSqlCommand("DELETE FROM Orders WHERE Code = '" + code + "'");
            // ruleid: csharp.sql-injection
            _db.Database.ExecuteSqlCommand($"DELETE FROM Orders WHERE Code = '{code}'");
            // ruleid: csharp.sql-injection
            _db.Database.ExecuteSqlCommand(TransactionalBehavior.DoNotEnsureTransaction, "DELETE FROM Orders WHERE Code = '" + code + "'");
            // ruleid: csharp.sql-injection
            _db.Database.ExecuteSqlCommand(System.Data.Entity.TransactionalBehavior.DoNotEnsureTransaction, "DELETE FROM Orders WHERE Code = '" + code + "'");
            TransactionalBehavior behavior = TransactionalBehavior.EnsureTransaction;
            // ruleid: csharp.sql-injection
            _db.Database.ExecuteSqlCommand(behavior, $"DELETE FROM Orders WHERE Code = '{code}'");

            // ruleid: csharp.sql-injection
            await _db.Database.ExecuteSqlCommandAsync("UPDATE Orders SET Seen = 1 WHERE Code = '" + code + "'");
            // ruleid: csharp.sql-injection
            await _db.Database.ExecuteSqlCommandAsync($"UPDATE Orders SET Seen = 1 WHERE Code = '{code}'");
            // ruleid: csharp.sql-injection
            await _db.Database.ExecuteSqlCommandAsync(TransactionalBehavior.DoNotEnsureTransaction, $"UPDATE Orders SET Seen = 1 WHERE Code = '{code}'");

            // ruleid: csharp.sql-injection
            _db.Orders.SqlQuery("SELECT * FROM Orders WHERE Code = '" + code + "'");
            // ruleid: csharp.sql-injection
            _db.Orders.SqlQuery($"SELECT * FROM Orders WHERE Code = '{code}'");
            DbSet nonGenericSet = _db.Set(typeof(ClassicOrder));
            // ruleid: csharp.sql-injection
            nonGenericSet.SqlQuery("SELECT * FROM Orders WHERE Code = '" + code + "'");

            // ok: csharp.sql-injection
            _db.Database.SqlQuery<ClassicOrder>("SELECT * FROM Orders WHERE Code = {0}", code);
            // ok: csharp.sql-injection
            _db.Database.SqlQuery(typeof(ClassicOrder), "SELECT * FROM Orders WHERE Code = {0}", code);
            // ok: csharp.sql-injection
            _db.Database.ExecuteSqlCommand("DELETE FROM Orders WHERE Code = {0}", code);
            // ok: csharp.sql-injection
            _db.Database.ExecuteSqlCommand(TransactionalBehavior.DoNotEnsureTransaction, "DELETE FROM Orders WHERE Code = @p0", new SqlParameter("@p0", code));
            // ok: csharp.sql-injection
            await _db.Database.ExecuteSqlCommandAsync("UPDATE Orders SET Seen = 1 WHERE Code = {0}", code);
            // ok: csharp.sql-injection
            _db.Orders.SqlQuery("SELECT * FROM Orders WHERE Code = {0}", code);
            return View();
        }

        [NonAction]
        public void InternalHelper(string raw)
        {
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Code = '" + raw + "'", _conn);
        }

        [System.Web.Mvc.NonAction]
        public void QualifiedNonActionHelper(string raw)
        {
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Code = '" + raw + "'", _conn);
        }

        [NonActionAttribute]
        public void SuffixedNonActionHelper(string raw)
        {
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Code = '" + raw + "'", _conn);
        }

        [ChildActionOnly]
        public ActionResult SidebarWidget(string section)
        {
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Widgets WHERE Section = '" + section + "'", _conn);
            return View();
        }

        [System.Web.Mvc.ChildActionOnly]
        public ActionResult QualifiedChildWidget(string section)
        {
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Widgets WHERE Section = '" + section + "'", _conn);
            return View();
        }

        [ChildActionOnlyAttribute]
        public ActionResult SuffixedChildWidget(string section)
        {
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Widgets WHERE Section = '" + section + "'", _conn);
            return View();
        }
    }

    public class ClassicAsyncOrdersController : AsyncController
    {
        private readonly SqlConnection _conn = new SqlConnection();

        public ActionResult Lookup(string term)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Term = '" + term + "'", _conn);
            return View();
        }
    }

    public class ClassicMvcHelpers
    {
        private readonly SqlConnection _conn = new SqlConnection();

        public void InspectBaseRequest(HttpRequestBase req)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Logs WHERE Agent = '" + req.UserAgent + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Logs WHERE Key = '" + req["k"] + "'", _conn);
        }

        public void InspectPostedBase(HttpPostedFileBase upload)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Files WHERE Name = '" + upload.FileName + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Files WHERE Type = '" + upload.ContentType + "'", _conn);
            var text = new StreamReader(upload.InputStream).ReadToEnd();
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Files WHERE Body = '" + text + "'", _conn);
        }
    }
}

namespace ClassicSqlWebApi
{
    using System.Web.Http;

    public class ClassicCatalogApiController : ApiController
    {
        private readonly SqlConnection _conn = new SqlConnection();

        public async Task<IHttpActionResult> GetItems([FromUri] string tag, [FromUri] int limit, string keyword)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Items WHERE Tag = '" + tag + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Items WHERE Name = '" + keyword + "'", _conn);
            // ok: csharp.sql-injection
            new SqlCommand("SELECT TOP " + limit + " * FROM Items", _conn);

            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Items WHERE Uri = '" + Request.RequestUri.Query + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Items WHERE Path = '" + this.Request.RequestUri.PathAndQuery + "'", _conn);
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Items WHERE Body = '" + body + "'", _conn);
            var hdr = Request.Headers.GetValues("X-Filter").First();
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Items WHERE Hdr = '" + hdr + "'", _conn);
            var msg = Request;
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Items WHERE Loc = '" + msg.RequestUri.Query + "'", _conn);
            return Ok();
        }

        public IHttpActionResult CreateItem([FromBody] string title)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("INSERT INTO Items(Title) VALUES ('" + title + "')", _conn);
            return Ok();
        }

        [NonAction]
        public void Helper(string internalSql)
        {
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Items WHERE Kind = '" + internalSql + "'", _conn);
        }

        [System.Web.Http.NonAction]
        public void QualifiedApiHelper(string internalSql)
        {
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Items WHERE Kind = '" + internalSql + "'", _conn);
        }
    }

    public class StandaloneWebApiBinding
    {
        private readonly SqlConnection _conn = new SqlConnection();

        public void BoundFromUri([FromUri] string query)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Items WHERE Q = '" + query + "'", _conn);
        }

        public void OutgoingRequestMessage()
        {
            var outgoing = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/status");
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Audit WHERE Target = '" + outgoing.RequestUri.AbsoluteUri + "'", _conn);
        }
    }
}

namespace ClassicSqlWebForms
{
    using System.Web;
    using System.Web.UI;

    public class OrderDetailsPage : Page
    {
        private readonly SqlConnection _conn = new SqlConnection();

        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Q = '" + Request.QueryString["id"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE K = '" + Request["id"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE F = '" + HttpContext.Current.Request.Form["note"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE C = '" + HttpContext.Current.Request["note"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE U = '" + Request.Unvalidated.Form["raw"] + "'", _conn);
        }

        public void LoadByCode(string code)
        {
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Code = '" + code + "'", _conn);
        }
    }

    public class OrderExportHandler : IHttpHandler
    {
        private readonly SqlConnection _conn = new SqlConnection();
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE Q = '" + context.Request.QueryString["id"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE K = '" + context.Request["id"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE U = '" + context.Request.Unvalidated["id"] + "'", _conn);
        }
    }

    public class ClassicWebFormsHelpers
    {
        private readonly SqlConnection _conn = new SqlConnection();

        public void InspectRequest(HttpRequest req)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Logs WHERE Agent = '" + req.UserAgent + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Logs WHERE Key = '" + req["k"] + "'", _conn);
        }

        public void InspectPostedFile(HttpPostedFile upload)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Files WHERE Name = '" + upload.FileName + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Files WHERE Type = '" + upload.ContentType + "'", _conn);
            var text = new StreamReader(upload.InputStream).ReadToEnd();
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Files WHERE Body = '" + text + "'", _conn);
        }
    }

    public class NullConditionalClassicPage : Page
    {
        private readonly SqlConnection _conn = new SqlConnection();

        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE F = '" + HttpContext.Current?.Request.Form["note"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE C1 = '" + HttpContext.Current?.Request["note"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE C2 = '" + HttpContext.Current.Request?["note"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE C3 = '" + HttpContext.Current?.Request?["note"] + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE R = '" + Request?["id"] + "'", _conn);
            var cr = HttpContext.Current?.Request;
            if (cr != null)
            {
                // ruleid: csharp.sql-injection
                new SqlCommand("SELECT * FROM Orders WHERE A = '" + cr["a"] + "'", _conn);
            }
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Orders WHERE B = '" + cr?["b"] + "'", _conn);
            var outgoing = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/status");
            // ok: csharp.sql-injection
            new SqlCommand("SELECT * FROM Audit WHERE Target = '" + outgoing?.RequestUri?.AbsoluteUri + "'", _conn);
        }
    }

    public class NullConditionalClassicHelpers
    {
        private readonly SqlConnection _conn = new SqlConnection();

        public void InspectRequest(HttpRequest req, HttpRequest? maybeReq)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Logs WHERE K = '" + req?["k"] + "'", _conn);
            if (maybeReq != null)
            {
                // ruleid: csharp.sql-injection
                new SqlCommand("SELECT * FROM Logs WHERE K1 = '" + maybeReq["k1"] + "'", _conn);
            }
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Logs WHERE K2 = '" + maybeReq?["k2"] + "'", _conn);
        }

        public void InspectBaseRequest(HttpRequestBase req, HttpRequestBase? maybeReq)
        {
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Logs WHERE A = '" + req?.UserAgent + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Logs WHERE K = '" + req?["k"] + "'", _conn);
            if (maybeReq != null)
            {
                // ruleid: csharp.sql-injection
                new SqlCommand("SELECT * FROM Logs WHERE U = '" + maybeReq.RawUrl + "'", _conn);
                // ruleid: csharp.sql-injection
                new SqlCommand("SELECT * FROM Logs WHERE K1 = '" + maybeReq["k1"] + "'", _conn);
            }
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Logs WHERE M = '" + maybeReq?.UserAgent + "'", _conn);
            // ruleid: csharp.sql-injection
            new SqlCommand("SELECT * FROM Logs WHERE K2 = '" + maybeReq?["k2"] + "'", _conn);
        }
    }
}

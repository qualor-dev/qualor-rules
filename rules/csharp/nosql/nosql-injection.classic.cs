using System;
using System.Threading.Tasks;
using MongoDB.Bson;
using MongoDB.Bson.Serialization;
using MongoDB.Driver;

namespace ClassicNosqlMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicAccountsController : Controller
    {
        private readonly IMongoCollection<BsonDocument> _users;

        public ClassicAccountsController(IMongoCollection<BsonDocument> users) => _users = users;

        public ActionResult Lookup(string name, int age)
        {
            // ruleid: csharp.nosql-injection
            BsonDocument.Parse("{ \"name\": \"" + name + "\" }");
            // ruleid: csharp.nosql-injection
            _users.Find("{ \"q\": \"" + Request.QueryString["q"] + "\" }");
            // ruleid: csharp.nosql-injection
            _users.Find("{ \"code\": \"" + Request["code"] + "\" }");
            // ruleid: csharp.nosql-injection
            new JsonFilterDefinition<BsonDocument>("{ \"tag\": \"" + Request.Params["tag"] + "\" }");
            // ruleid: csharp.nosql-injection
            new BsonJavaScript("this.raw == '" + Request.Unvalidated.Form["raw"] + "'");
            // ruleid: csharp.nosql-injection
            BsonSerializer.Deserialize<BsonDocument>(Request.Cookies["filter"].Value);

            // ok: csharp.nosql-injection
            BsonDocument.Parse("{ \"age\": " + age + " }");
            // ok: csharp.nosql-injection
            _users.Find(Builders<BsonDocument>.Filter.Eq("name", name));
            return View();
        }

        [NonAction]
        public void InternalFind(string raw)
        {
            // ok: csharp.nosql-injection
            BsonDocument.Parse(raw);
        }

        [ChildActionOnly]
        public ActionResult SummaryBox(string role)
        {
            // ok: csharp.nosql-injection
            BsonDocument.Parse("{ \"role\": \"" + role + "\" }");
            return View();
        }
    }

    public class ClassicAsyncAccountsController : AsyncController
    {
        public ActionResult Search(string term)
        {
            // ruleid: csharp.nosql-injection
            BsonDocument.Parse("{ \"term\": \"" + term + "\" }");
            return View();
        }
    }

    public class ClassicNosqlUploadHelper
    {
        public void IndexUpload(HttpPostedFileBase upload)
        {
            // ruleid: csharp.nosql-injection
            BsonDocument.Parse("{ \"file\": \"" + upload.FileName + "\" }");
        }
    }
}

namespace ClassicNosqlWebApi
{
    using System.Web.Http;

    public class ClassicUsersApiController : ApiController
    {
        private readonly IMongoCollection<BsonDocument> _users;

        public ClassicUsersApiController(IMongoCollection<BsonDocument> users) => _users = users;

        public async Task<IHttpActionResult> Search([FromUri] string name, [FromUri] int limit)
        {
            // ruleid: csharp.nosql-injection
            _users.Find("{ \"name\": \"" + name + "\" }");
            // ok: csharp.nosql-injection
            BsonDocument.Parse("{ \"limit\": " + limit + " }");
            // ruleid: csharp.nosql-injection
            BsonDocument.Parse("{ \"uri\": \"" + Request.RequestUri.Query + "\" }");
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.nosql-injection
            _users.DeleteOne(body);
            return Ok();
        }
    }
}

namespace ClassicNosqlWebForms
{
    using System.Web;
    using System.Web.UI;

    public class AccountLookupPage : Page
    {
        private readonly IMongoCollection<BsonDocument> _users;

        public AccountLookupPage(IMongoCollection<BsonDocument> users) => _users = users;

        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.nosql-injection
            BsonDocument.Parse("{ \"name\": \"" + Request.Form["name"] + "\" }");
            // ruleid: csharp.nosql-injection
            _users.Find("{ \"id\": \"" + HttpContext.Current.Request["id"] + "\" }");
        }

        public void LoadPreset(string expr)
        {
            // ok: csharp.nosql-injection
            BsonDocument.Parse(expr);
        }
    }

    public class AccountQueryHandler : IHttpHandler
    {
        private readonly IMongoCollection<BsonDocument> _users;

        public AccountQueryHandler(IMongoCollection<BsonDocument> users) => _users = users;

        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.nosql-injection
            BsonDocument.Parse("{ \"name\": \"" + context.Request.QueryString["name"] + "\" }");
            // ruleid: csharp.nosql-injection
            _users.Find("{ \"id\": \"" + context.Request["id"] + "\" }");
        }
    }
}

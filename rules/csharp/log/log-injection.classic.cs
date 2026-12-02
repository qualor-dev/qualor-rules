using System;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace ClassicLogMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicAuditController : Controller
    {
        private readonly ILogger<ClassicAuditController> _logger;

        public ClassicAuditController(ILogger<ClassicAuditController> logger) => _logger = logger;

        public ActionResult Record(string actor, int count)
        {
            // ruleid: csharp.log-injection
            _logger.LogInformation("Actor {Actor}", actor);
            // ruleid: csharp.log-injection
            _logger.LogWarning("Query {Q}", Request.QueryString["q"]);
            // ruleid: csharp.log-injection
            _logger.LogInformation("Indexer {K}", Request["k"]);
            // ruleid: csharp.log-injection
            _logger.LogError("Params {P}", Request.Params["p"]);
            // ruleid: csharp.log-injection
            _logger.LogWarning("Unvalidated {U}", Request.Unvalidated.Form["u"]);
            // ruleid: csharp.log-injection
            _logger.LogDebug("Cookie {C}", Request.Cookies["sid"].Value);
            // ruleid: csharp.log-injection
            _logger.LogInformation("ClassicPath {P}", Request.Path);

            // ok: csharp.log-injection
            _logger.LogInformation("Safe {Actor}", actor.Replace("\r", "").Replace("\n", ""));
            // ok: csharp.log-injection
            _logger.LogInformation("Encoded {Actor}", HttpUtility.UrlEncode(actor));
            // ok: csharp.log-injection
            _logger.LogInformation("Count {Count}", count);
            return View();
        }

        [NonAction]
        public void InternalNote(string note)
        {
            // ok: csharp.log-injection
            _logger.LogInformation("Internal {Note}", note);
        }

        [ChildActionOnly]
        public ActionResult PartialSummary(string note)
        {
            // ok: csharp.log-injection
            _logger.LogInformation("Child {Note}", note);
            return View();
        }
    }

    public class ClassicAsyncAuditController : AsyncController
    {
        private readonly ILogger<ClassicAsyncAuditController> _logger;

        public ClassicAsyncAuditController(ILogger<ClassicAsyncAuditController> logger) => _logger = logger;

        public ActionResult LogEvent(string label)
        {
            // ruleid: csharp.log-injection
            _logger.LogInformation("Async label {Label}", label);
            return View();
        }
    }

    public class ClassicUploadLogHelper
    {
        private readonly ILogger _logger;

        public ClassicUploadLogHelper(ILogger logger) => _logger = logger;

        public void RecordUpload(HttpPostedFileBase upload)
        {
            // ruleid: csharp.log-injection
            _logger.LogInformation("Uploaded {File}", upload.FileName);
        }
    }
}

namespace ClassicLogWebApi
{
    using System.Web.Http;

    public class ClassicLogApiController : ApiController
    {
        private readonly ILogger<ClassicLogApiController> _logger;

        public ClassicLogApiController(ILogger<ClassicLogApiController> logger) => _logger = logger;

        public async Task<IHttpActionResult> Submit([FromUri] string tag, [FromUri] int code)
        {
            // ruleid: csharp.log-injection
            _logger.LogInformation("Tag {Tag}", tag);
            // ok: csharp.log-injection
            _logger.LogInformation("Code {Code}", code);
            // ruleid: csharp.log-injection
            _logger.LogWarning("Uri {Q}", Request.RequestUri.Query);
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.log-injection
            _logger.LogError("Body {B}", body);
            return Ok();
        }
    }
}

namespace ClassicLogWebForms
{
    using System.Web;
    using System.Web.UI;

    public class AuditPage : Page
    {
        private readonly ILogger _logger;

        public AuditPage(ILogger logger) => _logger = logger;

        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.log-injection
            _logger.LogInformation("Form {F}", Request.Form["actor"]);
            // ruleid: csharp.log-injection
            _logger.LogWarning("Current {C}", HttpContext.Current.Request["actor"]);
        }

        public void LogPreset(string preset)
        {
            // ok: csharp.log-injection
            _logger.LogInformation("Preset {P}", preset);
        }
    }

    public class AuditHandler : IHttpHandler
    {
        private readonly ILogger _logger;

        public AuditHandler(ILogger logger) => _logger = logger;

        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.log-injection
            _logger.LogInformation("Handler query {Q}", context.Request.QueryString["actor"]);
            // ruleid: csharp.log-injection
            _logger.LogWarning("Handler item {I}", context.Request["actor"]);
        }
    }
}

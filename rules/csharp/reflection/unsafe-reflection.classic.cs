using System;
using System.Reflection;
using System.Threading.Tasks;

namespace ClassicReflectionMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicPluginsController : Controller
    {
        public ActionResult Load(string typeName, int slot)
        {
            // ruleid: csharp.unsafe-reflection
            Type.GetType(typeName);
            // ruleid: csharp.unsafe-reflection
            Assembly.Load(Request.QueryString["asm"]);
            // ruleid: csharp.unsafe-reflection
            Assembly.LoadFrom(Request["path"]);
            // ruleid: csharp.unsafe-reflection
            Assembly.GetExecutingAssembly().GetType(Request.Params["cls"]);
            // ruleid: csharp.unsafe-reflection
            Activator.CreateInstance("MyApp", Request.Unvalidated.Form["type"]);
            // ruleid: csharp.unsafe-reflection
            Assembly.LoadFile(Request.Cookies["dll"].Value);

            // ok: csharp.unsafe-reflection
            Type.GetType("MyApp.Slot" + slot);
            // ok: csharp.unsafe-reflection
            Activator.CreateInstance(typeof(object));
            return View();
        }

        [NonAction]
        public Type InternalLoad(string raw)
        {
            // ok: csharp.unsafe-reflection
            return Type.GetType(raw);
        }

        [ChildActionOnly]
        public ActionResult PluginBox(string name)
        {
            // ok: csharp.unsafe-reflection
            Type.GetType(name);
            return View();
        }
    }

    public class ClassicAsyncPluginsController : AsyncController
    {
        public ActionResult Resolve(string name)
        {
            // ruleid: csharp.unsafe-reflection
            Type.GetType(name);
            return View();
        }
    }

    public class ClassicReflectionUploadHelper
    {
        public void LoadUploaded(HttpPostedFileBase upload)
        {
            // ruleid: csharp.unsafe-reflection
            Assembly.LoadFrom(upload.FileName);
        }
    }
}

namespace ClassicReflectionWebApi
{
    using System.Web.Http;

    public class ClassicLoaderApiController : ApiController
    {
        public async Task<IHttpActionResult> Load([FromUri] string typeName, [FromUri] int id)
        {
            // ruleid: csharp.unsafe-reflection
            Type.GetType(typeName);
            // ok: csharp.unsafe-reflection
            Type.GetType("MyApp.Plugin" + id);
            // ruleid: csharp.unsafe-reflection
            Type.GetType(Request.RequestUri.Query);
            var body = await Request.Content.ReadAsStringAsync();
            // ruleid: csharp.unsafe-reflection
            Assembly.Load(body);
            return Ok();
        }
    }
}

namespace ClassicReflectionWebForms
{
    using System.Web;
    using System.Web.UI;

    public class PluginPage : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.unsafe-reflection
            Type.GetType(Request.Form["type"]);
            // ruleid: csharp.unsafe-reflection
            Assembly.Load(HttpContext.Current.Request["asm"]);
        }

        public void LoadKnown(string name)
        {
            // ok: csharp.unsafe-reflection
            Type.GetType(name);
        }
    }

    public class PluginHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.unsafe-reflection
            Type.GetType(context.Request.QueryString["t"]);
            // ruleid: csharp.unsafe-reflection
            Assembly.LoadFrom(context.Request["dll"]);
        }
    }
}

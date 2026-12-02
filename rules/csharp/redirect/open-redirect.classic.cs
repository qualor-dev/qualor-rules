using System;

namespace ClassicRedirectMvc
{
    using System.Web;
    using System.Web.Mvc;

    public class ClassicAccountController : Controller
    {
        public ActionResult SignIn(string returnUrl, int step)
        {
            // ruleid: csharp.open-redirect
            var r1 = Redirect(returnUrl);
            // ruleid: csharp.open-redirect
            var r2 = this.Redirect(returnUrl);
            // ruleid: csharp.open-redirect
            var r3 = RedirectPermanent(returnUrl);
            // ruleid: csharp.open-redirect
            var r4 = this.RedirectPermanent(returnUrl);
            // ruleid: csharp.open-redirect
            var r5 = new RedirectResult(returnUrl);
            // ruleid: csharp.open-redirect
            var r6 = new System.Web.Mvc.RedirectResult(returnUrl, true);

            // ruleid: csharp.open-redirect
            Response.Redirect(returnUrl);
            // ruleid: csharp.open-redirect
            this.Response.Redirect(returnUrl, false);
            // ruleid: csharp.open-redirect
            HttpContext.Response.Redirect(returnUrl);
            // ruleid: csharp.open-redirect
            Response.RedirectPermanent(returnUrl);
            // ruleid: csharp.open-redirect
            this.Response.RedirectPermanent(returnUrl, true);
            // ruleid: csharp.open-redirect
            HttpContext.Response.RedirectPermanent(returnUrl);

            // ruleid: csharp.open-redirect
            Response.AppendHeader("Location", returnUrl);
            // ruleid: csharp.open-redirect
            this.Response.AppendHeader("location", returnUrl);
            // ruleid: csharp.open-redirect
            HttpContext.Response.AppendHeader("Location", returnUrl);
            // ruleid: csharp.open-redirect
            Response.AddHeader("Location", returnUrl);
            // ruleid: csharp.open-redirect
            HttpContext.Response.AddHeader("location", returnUrl);
            // ruleid: csharp.open-redirect
            Response.RedirectLocation = returnUrl;
            // ruleid: csharp.open-redirect
            this.Response.RedirectLocation = returnUrl;
            // ruleid: csharp.open-redirect
            HttpContext.Response.RedirectLocation = returnUrl;
            // ruleid: csharp.open-redirect
            Response.Headers["Location"] = returnUrl;
            // ruleid: csharp.open-redirect
            Response.Headers.Add("Location", returnUrl);
            // ruleid: csharp.open-redirect
            Response.Headers.Set("Location", returnUrl);

            // ruleid: csharp.open-redirect
            Redirect(Request.QueryString["next"]);
            // ruleid: csharp.open-redirect
            Redirect(Request["next"]);
            // ruleid: csharp.open-redirect
            Redirect(Request.Unvalidated["next"]);
            // ruleid: csharp.open-redirect
            Redirect(Request.UrlReferrer.AbsoluteUri);

            // ok: csharp.open-redirect
            Response.AppendHeader("X-Trace", returnUrl);
            // ok: csharp.open-redirect
            Response.AddHeader("X-Trace", returnUrl);
            // ok: csharp.open-redirect
            Response.Headers.Set("X-Trace", returnUrl);
            // ok: csharp.open-redirect
            Redirect("/steps/" + step);
            // ok: csharp.open-redirect
            Redirect("/orders/" + returnUrl);
            // ok: csharp.open-redirect
            Redirect(Url.Action("Details", "Orders", new { id = returnUrl }));
            // ok: csharp.open-redirect
            Redirect(Url.RouteUrl("Default", new { id = returnUrl }));
            return View();
        }

        public ActionResult GuardedThen(string returnUrl)
        {
            if (Url.IsLocalUrl(returnUrl))
            {
                // ok: csharp.open-redirect
                return Redirect(returnUrl);
            }
            return Redirect("/");
        }

        public ActionResult GuardedEarlyReturn(string returnUrl)
        {
            if (!Url.IsLocalUrl(returnUrl))
            {
                return Redirect("/");
            }
            // ok: csharp.open-redirect
            return Redirect(returnUrl);
        }

        public ActionResult GuardedTernary(string returnUrl)
        {
            // ok: csharp.open-redirect
            return Url.IsLocalUrl(returnUrl) ? Redirect(returnUrl) : Redirect("/");
        }

        public ActionResult GuardedReassign(string returnUrl)
        {
            if (!Url.IsLocalUrl(returnUrl))
            {
                returnUrl = Url.Action("Index", "Home");
            }
            // ok: csharp.open-redirect
            return Redirect(returnUrl);
        }

        public ActionResult GuardFailedBranch(string returnUrl)
        {
            if (!Url.IsLocalUrl(returnUrl))
            {
                // ruleid: csharp.open-redirect
                return Redirect(returnUrl);
            }
            return Redirect("/");
        }

        [NonAction]
        public ActionResult InternalBounce(string target)
        {
            // ok: csharp.open-redirect
            return Redirect(target);
        }

        [ChildActionOnly]
        public ActionResult NavBanner(string link)
        {
            // ok: csharp.open-redirect
            return Redirect(link);
        }

        public ActionResult FixedHostWithRequestSchemeAndPort()
        {
            var builder = new UriBuilder(Request.Url.Scheme, "cdn.example.com", Request.Url.Port, "/assets/app.js");
            // todook: csharp.open-redirect
            return new RedirectResult(builder.Uri.AbsoluteUri);
        }
    }

    public class ClassicAsyncAccountController : AsyncController
    {
        public ActionResult Continue(string next)
        {
            // ruleid: csharp.open-redirect
            return Redirect(next);
        }
    }

    public class ClassicRedirectMvcHelpers
    {
        public void BounceBase(HttpResponseBase response, HttpRequestBase req)
        {
            // ruleid: csharp.open-redirect
            response.Redirect(req["next"]);
            // ruleid: csharp.open-redirect
            response.RedirectPermanent(req["next"]);
            // ruleid: csharp.open-redirect
            response.AppendHeader("Location", req["next"]);
            // ruleid: csharp.open-redirect
            response.AddHeader("Location", req["next"]);
            // ruleid: csharp.open-redirect
            response.RedirectLocation = req["next"];
            // ruleid: csharp.open-redirect
            response.Headers["Location"] = req["next"];
            // ruleid: csharp.open-redirect
            response.Headers.Add("Location", req["next"]);
            // ruleid: csharp.open-redirect
            response.Headers.Set("Location", req["next"]);
        }

        public ActionResult CheckedWithHelper(UrlHelper urlHelper, HttpRequestBase req)
        {
            var next = req["next"];
            if (urlHelper.IsLocalUrl(next))
            {
                // ok: csharp.open-redirect
                return new RedirectResult(next);
            }
            return new RedirectResult("/");
        }
    }
}

namespace ClassicRedirectWebApi
{
    using System.Web.Http;

    public class ClassicJumpApiController : ApiController
    {
        public IHttpActionResult Go([FromUri] string target)
        {
            // ruleid: csharp.open-redirect
            var a = Redirect(target);
            // ruleid: csharp.open-redirect
            var b = this.Redirect(new Uri(target));
            // ruleid: csharp.open-redirect
            var c = Redirect(Request.RequestUri);
            // ok: csharp.open-redirect
            return Redirect("https://docs.example.com/items/" + Uri.EscapeDataString(target));
        }
    }
}

namespace ClassicRedirectWebForms
{
    using System.Web;
    using System.Web.UI;

    public class LoginPage : Page
    {
        protected void Page_Load(object sender, EventArgs e)
        {
            // ruleid: csharp.open-redirect
            Response.Redirect(Request.QueryString["next"]);
            // ruleid: csharp.open-redirect
            Response.RedirectPermanent(Request["next"]);
            // ruleid: csharp.open-redirect
            HttpContext.Current.Response.Redirect(HttpContext.Current.Request["next"]);
            // ruleid: csharp.open-redirect
            HttpContext.Current.Response.RedirectPermanent(Request["next"]);
            // ruleid: csharp.open-redirect
            Response.AppendHeader("Location", Request["next"]);
            // ruleid: csharp.open-redirect
            Response.AddHeader("Location", Request["next"]);
            // ruleid: csharp.open-redirect
            Response.RedirectLocation = Request["next"];
            // ruleid: csharp.open-redirect
            HttpContext.Current.Response.RedirectLocation = Request["next"];
        }

        public void GoPreset(string url)
        {
            // ok: csharp.open-redirect
            Response.Redirect(url);
        }
    }

    public class BounceHandler : IHttpHandler
    {
        public bool IsReusable => false;

        public void ProcessRequest(HttpContext context)
        {
            // ruleid: csharp.open-redirect
            context.Response.Redirect(context.Request["next"]);
            // ruleid: csharp.open-redirect
            context.Response.RedirectPermanent(context.Request.QueryString["next"]);
            // ruleid: csharp.open-redirect
            context.Response.AppendHeader("Location", context.Request["next"]);
            // ruleid: csharp.open-redirect
            context.Response.AddHeader("Location", context.Request["next"]);
            // ruleid: csharp.open-redirect
            context.Response.RedirectLocation = context.Request["next"];
        }
    }

    public class ClassicRedirectWebFormsHelpers
    {
        public void BounceConcrete(HttpResponse response, HttpRequest req)
        {
            // ruleid: csharp.open-redirect
            response.Redirect(req["next"]);
            // ruleid: csharp.open-redirect
            response.RedirectPermanent(req["next"]);
            // ruleid: csharp.open-redirect
            response.AppendHeader("Location", req["next"]);
            // ruleid: csharp.open-redirect
            response.AddHeader("Location", req["next"]);
            // ruleid: csharp.open-redirect
            response.RedirectLocation = req["next"];
            // ruleid: csharp.open-redirect
            response.Headers["Location"] = req["next"];
            // ruleid: csharp.open-redirect
            response.Headers.Add("Location", req["next"]);
            // ruleid: csharp.open-redirect
            response.Headers.Set("Location", req["next"]);
        }
    }
}

// Shared shim for classic ASP.NET (.NET Framework System.Web, MVC 5, Web API 2, EF6, System.Data.SqlClient)
// companion fixtures (`*.classic.cs`). FixtureRunner includes this file whenever a fixture has a `.classic.cs`
// companion. None of these .NET Framework types exist in the .NET 8 FixtureReferences.All set.
//
// Official API signatures (learn.microsoft.com/en-us/dotnet/api/):
//   system.web.httprequest, system.web.httprequestbase, system.web.httpresponse, system.web.httpresponsebase,
//   system.web.httpserverutility, system.web.httpserverutilitybase, system.web.httpcontext, system.web.httpcontextbase,
//   system.web.httpcookie, system.web.httpcookiecollection, system.web.httpfilecollection, system.web.httpfilecollectionbase,
//   system.web.httppostedfile, system.web.httppostedfilebase, system.web.unvalidatedrequestvalues,
//   system.web.unvalidatedrequestvaluesbase, system.web.ihttphandler, system.web.htmlstring,
//   system.web.ui.page, system.web.mvc.controller, system.web.mvc.asynccontroller, system.web.mvc.urlhelper,
//   system.web.mvc.htmlhelper, system.web.mvc.mvchtmlstring, system.web.mvc.redirectresult,
//   system.web.http.apicontroller, system.web.security.antixss.antixssencoder,
//   system.data.entity.database, system.data.entity.dbset-1, system.data.sqlclient.sqlcommand.

namespace System.Web
{
    using System;
    using System.Collections;
    using System.Collections.Specialized;
    using System.IO;

    public interface IHttpHandler
    {
        bool IsReusable { get; }
        void ProcessRequest(HttpContext context);
    }

    public interface IHtmlString
    {
        string ToHtmlString();
    }

    public class HtmlString : IHtmlString
    {
        private readonly string _value;
        public HtmlString(string value) => _value = value;
        public string ToHtmlString() => _value;
    }

    public sealed class HttpCookie
    {
        public HttpCookie(string name) => Name = name;
        public HttpCookie(string name, string value) { Name = name; Value = value; }
        public string Name { get; set; }
        public string Value { get; set; }
        public NameValueCollection Values { get; }
        public string this[string key]
        {
            get => Values[key];
            set => Values[key] = value;
        }
    }

    public sealed class HttpCookieCollection : NameObjectCollectionBase
    {
        private readonly HttpCookie _item;
        public HttpCookie this[string name] => _item;
        public HttpCookie this[int index] => _item;
        public HttpCookie Get(string name) => _item;
        public HttpCookie Get(int index) => _item;
    }

    public sealed class HttpPostedFile
    {
        public string FileName { get; }
        public Stream InputStream { get; }
        public string ContentType { get; }
        public int ContentLength { get; }
        public void SaveAs(string filename) { }
    }

    public abstract class HttpPostedFileBase
    {
        public virtual string FileName { get; }
        public virtual Stream InputStream { get; }
        public virtual string ContentType { get; }
        public virtual int ContentLength { get; }
        public virtual void SaveAs(string filename) { }
    }

    public sealed class HttpFileCollection : NameObjectCollectionBase
    {
        private readonly HttpPostedFile _item;
        public HttpPostedFile this[string name] => _item;
        public HttpPostedFile this[int index] => _item;
        public HttpPostedFile Get(string name) => _item;
        public HttpPostedFile Get(int index) => _item;
    }

    public abstract class HttpFileCollectionBase : ICollection
    {
        private readonly HttpPostedFileBase _item;
        public virtual HttpPostedFileBase this[string name] => _item;
        public virtual HttpPostedFileBase this[int index] => _item;
        public virtual HttpPostedFileBase Get(string name) => _item;
        public virtual HttpPostedFileBase Get(int index) => _item;
        public virtual int Count => 0;
        public virtual bool IsSynchronized => false;
        public virtual object SyncRoot => this;
        public virtual void CopyTo(Array array, int index) { }
        public virtual IEnumerator GetEnumerator() => Array.Empty<string>().GetEnumerator();
    }

    public sealed class UnvalidatedRequestValues
    {
        private readonly string _item;
        public NameValueCollection Form { get; }
        public NameValueCollection QueryString { get; }
        public NameValueCollection Headers { get; }
        public HttpCookieCollection Cookies { get; }
        public HttpFileCollection Files { get; }
        public string RawUrl { get; }
        public string Path { get; }
        public string PathInfo { get; }
        public Uri Url { get; }
        public string this[string field] => _item;
    }

    public abstract class UnvalidatedRequestValuesBase
    {
        private readonly string _item;
        public virtual NameValueCollection Form { get; }
        public virtual NameValueCollection QueryString { get; }
        public virtual NameValueCollection Headers { get; }
        public virtual HttpCookieCollection Cookies { get; }
        public virtual HttpFileCollectionBase Files { get; }
        public virtual string RawUrl { get; }
        public virtual string Path { get; }
        public virtual string PathInfo { get; }
        public virtual Uri Url { get; }
        public virtual string this[string field] => _item;
    }

    public sealed class HttpRequest
    {
        private readonly string _item;
        public NameValueCollection QueryString { get; }
        public NameValueCollection Form { get; }
        public NameValueCollection Params { get; }
        public NameValueCollection Headers { get; }
        public HttpCookieCollection Cookies { get; }
        public string RawUrl { get; }
        public Uri Url { get; }
        public string Path { get; }
        public string PathInfo { get; }
        public string FilePath { get; }
        public string UserAgent { get; }
        public string UserHostAddress { get; }
        public string UserHostName { get; }
        public Uri UrlReferrer { get; }
        public Stream InputStream { get; }
        public HttpFileCollection Files { get; }
        public UnvalidatedRequestValues Unvalidated { get; }
        public string this[string key] => _item;
    }

    public abstract class HttpRequestBase
    {
        private readonly string _item;
        public virtual NameValueCollection QueryString { get; }
        public virtual NameValueCollection Form { get; }
        public virtual NameValueCollection Params { get; }
        public virtual NameValueCollection Headers { get; }
        public virtual HttpCookieCollection Cookies { get; }
        public virtual string RawUrl { get; }
        public virtual Uri Url { get; }
        public virtual string Path { get; }
        public virtual string PathInfo { get; }
        public virtual string FilePath { get; }
        public virtual string UserAgent { get; }
        public virtual string UserHostAddress { get; }
        public virtual string UserHostName { get; }
        public virtual Uri UrlReferrer { get; }
        public virtual Stream InputStream { get; }
        public virtual HttpFileCollectionBase Files { get; }
        public virtual UnvalidatedRequestValuesBase Unvalidated { get; }
        public virtual string this[string key] => _item;
    }

    public sealed class HttpResponse
    {
        public string ContentType { get; set; }
        public string RedirectLocation { get; set; }
        public NameValueCollection Headers { get; }
        public void Write(string s) { }
        public void Write(object obj) { }
        public void Write(char ch) { }
        public void Write(char[] buffer, int index, int count) { }
        public void Redirect(string url) { }
        public void Redirect(string url, bool endResponse) { }
        public void RedirectPermanent(string url) { }
        public void RedirectPermanent(string url, bool endResponse) { }
        public void AppendHeader(string name, string value) { }
        public void AddHeader(string name, string value) { }
        public void TransmitFile(string filename) { }
        public void TransmitFile(string filename, long offset, long length) { }
        public void WriteFile(string filename) { }
        public void WriteFile(string filename, bool readIntoMemory) { }
        public void WriteFile(string filename, long offset, long size) { }
        public void WriteFile(IntPtr fileHandle, long offset, long size) { }
    }

    public abstract class HttpResponseBase
    {
        public virtual string ContentType { get; set; }
        public virtual string RedirectLocation { get; set; }
        public virtual NameValueCollection Headers { get; }
        public virtual void Write(string s) { }
        public virtual void Write(object obj) { }
        public virtual void Write(char ch) { }
        public virtual void Write(char[] buffer, int index, int count) { }
        public virtual void Redirect(string url) { }
        public virtual void Redirect(string url, bool endResponse) { }
        public virtual void RedirectPermanent(string url) { }
        public virtual void RedirectPermanent(string url, bool endResponse) { }
        public virtual void AppendHeader(string name, string value) { }
        public virtual void AddHeader(string name, string value) { }
        public virtual void TransmitFile(string filename) { }
        public virtual void TransmitFile(string filename, long offset, long length) { }
        public virtual void WriteFile(string filename) { }
        public virtual void WriteFile(string filename, bool readIntoMemory) { }
        public virtual void WriteFile(string filename, long offset, long size) { }
        public virtual void WriteFile(IntPtr fileHandle, long offset, long size) { }
    }

    public sealed class HttpServerUtility
    {
        public string MapPath(string path) => path;
        public string HtmlEncode(string s) => s;
        public void HtmlEncode(string s, TextWriter output) { }
        public string HtmlDecode(string s) => s;
        public string UrlEncode(string s) => s;
        public string UrlDecode(string s) => s;
    }

    public abstract class HttpServerUtilityBase
    {
        public virtual string MapPath(string path) => path;
        public virtual string HtmlEncode(string s) => s;
        public virtual void HtmlEncode(string s, TextWriter output) { }
        public virtual string HtmlDecode(string s) => s;
        public virtual string UrlEncode(string s) => s;
        public virtual string UrlDecode(string s) => s;
    }

    public sealed class HttpContext
    {
        public static HttpContext Current { get; set; }
        public HttpRequest Request { get; }
        public HttpResponse Response { get; }
        public HttpServerUtility Server { get; }
    }

    public abstract class HttpContextBase
    {
        public virtual HttpRequestBase Request { get; }
        public virtual HttpResponseBase Response { get; }
        public virtual HttpServerUtilityBase Server { get; }
    }
}

namespace System.Web.UI
{
    public class Page
    {
        public System.Web.HttpRequest Request { get; }
        public System.Web.HttpResponse Response { get; }
        public System.Web.HttpServerUtility Server { get; }
        public System.Web.HttpContext Context { get; }
    }
}

namespace System.Web.Mvc
{
    using System;
    using System.Text;
    using System.Web;

    public interface IController { }

    public abstract class ActionResult { }

    public class ContentResult : ActionResult
    {
        public string Content { get; set; }
        public string ContentType { get; set; }
    }

    public class RedirectResult : ActionResult
    {
        public RedirectResult(string url) => Url = url;
        public RedirectResult(string url, bool permanent) { Url = url; Permanent = permanent; }
        public string Url { get; }
        public bool Permanent { get; }
    }

    public class HttpStatusCodeResult : ActionResult
    {
        public HttpStatusCodeResult(int statusCode) { }
    }

    public class HttpNotFoundResult : HttpStatusCodeResult
    {
        public HttpNotFoundResult() : base(404) { }
    }

    public class EmptyResult : ActionResult { }

    public class ViewResult : ActionResult { }

    [AttributeUsage(AttributeTargets.Method)]
    public sealed class NonActionAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class ChildActionOnlyAttribute : Attribute { }

    public class UrlHelper
    {
        public bool IsLocalUrl(string url) => false;
        public string Content(string contentPath) => contentPath;
        public string Encode(string url) => url;
        public string Action(string actionName) => "";
        public string Action(string actionName, object routeValues) => "";
        public string Action(string actionName, string controllerName) => "";
        public string Action(string actionName, string controllerName, object routeValues) => "";
        public string Action(string actionName, string controllerName, object routeValues, string protocol) => protocol;
        public string Action(string actionName, string controllerName, object routeValues, string protocol, string hostName) => protocol + hostName;
        public string RouteUrl(object routeValues) => "";
        public string RouteUrl(string routeName) => "";
        public string RouteUrl(string routeName, object routeValues) => "";
        public string RouteUrl(string routeName, object routeValues, string protocol) => protocol;
        public string RouteUrl(string routeName, object routeValues, string protocol, string hostName) => protocol + hostName;
    }

    public sealed class MvcHtmlString : HtmlString
    {
        public static readonly MvcHtmlString Empty = new MvcHtmlString("");
        public MvcHtmlString(string value) : base(value) { }
        public static MvcHtmlString Create(string value) => default;
    }

    public class HtmlHelper
    {
        public IHtmlString Raw(string value) => default;
        public IHtmlString Raw(object value) => default;
        public string Encode(string value) => value;
        public string Encode(object value) => value?.ToString() ?? "";
    }

    public class HtmlHelper<TModel> : HtmlHelper { }

    public abstract class WebViewPage
    {
        public HtmlHelper Html { get; set; }
    }

    public abstract class ControllerBase : IController { }

    public abstract class Controller : ControllerBase
    {
        public HttpContextBase HttpContext { get; }
        public HttpRequestBase Request { get; }
        public HttpResponseBase Response { get; }
        public HttpServerUtilityBase Server { get; }
        public UrlHelper Url { get; set; }
        protected internal ContentResult Content(string content) => default;
        protected internal ContentResult Content(string content, string contentType) => default;
        protected internal ContentResult Content(string content, string contentType, Encoding contentEncoding) => default;
        protected internal virtual RedirectResult Redirect(string url) => default;
        protected internal virtual RedirectResult RedirectPermanent(string url) => default;
        protected internal ViewResult View() => default;
        protected internal HttpNotFoundResult HttpNotFound() => default;
    }

    public abstract class AsyncController : Controller { }
}

namespace System.Web.Http
{
    using System;
    using System.Net.Http;

    public interface IHttpActionResult { }

    [AttributeUsage(AttributeTargets.Parameter)]
    public sealed class FromUriAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Parameter)]
    public sealed class FromBodyAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Method)]
    public sealed class NonActionAttribute : Attribute { }

    namespace Results
    {
        public class RedirectResult : IHttpActionResult
        {
            public RedirectResult(Uri location, ApiController controller) => Location = location;
            public Uri Location { get; }
        }
    }

    public abstract class ApiController
    {
        public HttpRequestMessage Request { get; set; }
        protected internal virtual Results.RedirectResult Redirect(string location) => default;
        protected internal virtual Results.RedirectResult Redirect(Uri location) => default;
        protected internal IHttpActionResult Ok() => default;
        protected internal IHttpActionResult Ok<T>(T content) => default;
        protected internal IHttpActionResult BadRequest() => default;
    }
}

namespace System.Web.Security.AntiXss
{
    public static class AntiXssEncoder
    {
        public static string HtmlEncode(string input, bool useNamedEntities) => input;
    }
}

namespace System.Data.Entity
{
    using System;
    using System.Collections;
    using System.Collections.Generic;
    using System.Threading;
    using System.Threading.Tasks;

    public enum TransactionalBehavior
    {
        EnsureTransaction = 0,
        DoNotEnsureTransaction = 1,
    }

    public class DbRawSqlQuery : IEnumerable
    {
        public IEnumerator GetEnumerator() => Array.Empty<object>().GetEnumerator();
    }

    public class DbRawSqlQuery<TElement> : IEnumerable<TElement>
    {
        public IEnumerator<TElement> GetEnumerator() => ((IEnumerable<TElement>)Array.Empty<TElement>()).GetEnumerator();
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    public class DbSqlQuery : DbRawSqlQuery { }

    public class DbSqlQuery<TEntity> : DbRawSqlQuery<TEntity> { }

    public class Database
    {
        public DbRawSqlQuery SqlQuery(Type elementType, string sql, params object[] parameters) => default;
        public DbRawSqlQuery<TElement> SqlQuery<TElement>(string sql, params object[] parameters) => default;
        public int ExecuteSqlCommand(string sql, params object[] parameters) => 0;
        public int ExecuteSqlCommand(TransactionalBehavior transactionalBehavior, string sql, params object[] parameters) => 0;
        public Task<int> ExecuteSqlCommandAsync(string sql, params object[] parameters) => Task.FromResult(0);
        public Task<int> ExecuteSqlCommandAsync(string sql, CancellationToken cancellationToken, params object[] parameters) => Task.FromResult(0);
        public Task<int> ExecuteSqlCommandAsync(TransactionalBehavior transactionalBehavior, string sql, params object[] parameters) => Task.FromResult(0);
        public Task<int> ExecuteSqlCommandAsync(TransactionalBehavior transactionalBehavior, string sql, CancellationToken cancellationToken, params object[] parameters) => Task.FromResult(0);
    }

    public abstract class DbSet
    {
        public virtual DbSqlQuery SqlQuery(string sql, params object[] parameters) => default;
    }

    public class DbSet<TEntity> where TEntity : class
    {
        public virtual DbSqlQuery<TEntity> SqlQuery(string sql, params object[] parameters) => default;
    }

    public class DbContext : IDisposable
    {
        public Database Database { get; }
        public virtual DbSet<TEntity> Set<TEntity>() where TEntity : class => default;
        public virtual DbSet Set(Type entityType) => default;
        public void Dispose() { }
    }
}

namespace System.Data.SqlClient
{
    using System.Data;
    using System.Data.Common;

    public sealed class SqlConnection : DbConnection
    {
        public SqlConnection() { }
        public SqlConnection(string connectionString) { }
        public override string ConnectionString { get; set; }
        public override string Database => "";
        public override string DataSource => "";
        public override string ServerVersion => "";
        public override ConnectionState State => ConnectionState.Closed;
        public override void ChangeDatabase(string databaseName) { }
        public override void Close() { }
        public override void Open() { }
        protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => default;
        protected override DbCommand CreateDbCommand() => new SqlCommand();
    }

    public sealed class SqlParameter : DbParameter
    {
        public SqlParameter() { }
        public SqlParameter(string parameterName, object value) { ParameterName = parameterName; Value = value; }
        public override DbType DbType { get; set; }
        public override ParameterDirection Direction { get; set; }
        public override bool IsNullable { get; set; }
        public override string ParameterName { get; set; }
        public override int Size { get; set; }
        public override string SourceColumn { get; set; }
        public override bool SourceColumnNullMapping { get; set; }
        public override object Value { get; set; }
        public override void ResetDbType() { }
    }

    public sealed class SqlParameterCollection
    {
        public SqlParameter AddWithValue(string parameterName, object value) => new SqlParameter(parameterName, value);
        public SqlParameter Add(SqlParameter value) => value;
    }

    public sealed class SqlCommand : DbCommand
    {
        public SqlCommand() { }
        public SqlCommand(string cmdText) { }
        public SqlCommand(string cmdText, SqlConnection connection) { }
        public override string CommandText { get; set; }
        public override int CommandTimeout { get; set; }
        public override CommandType CommandType { get; set; }
        public override bool DesignTimeVisible { get; set; }
        public override UpdateRowSource UpdatedRowSource { get; set; }
        protected override DbConnection DbConnection { get; set; }
        protected override DbParameterCollection DbParameterCollection => default;
        protected override DbTransaction DbTransaction { get; set; }
        public new SqlParameterCollection Parameters { get; } = new SqlParameterCollection();
        public override void Cancel() { }
        public override int ExecuteNonQuery() => 0;
        public override object ExecuteScalar() => default;
        public override void Prepare() { }
        protected override DbParameter CreateDbParameter() => new SqlParameter();
        protected override DbDataReader ExecuteDbDataReader(CommandBehavior behavior) => default;
    }

    public sealed class SqlDataAdapter
    {
        public SqlDataAdapter() { }
        public SqlDataAdapter(SqlCommand selectCommand) { }
        public SqlDataAdapter(string selectCommandText, SqlConnection selectConnection) { }
        public SqlDataAdapter(string selectCommandText, string selectConnectionString) { }
        public int Fill(DataTable dataTable) => 0;
    }
}

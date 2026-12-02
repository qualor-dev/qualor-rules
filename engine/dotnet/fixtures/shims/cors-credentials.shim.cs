// Shim for the engine harness: cors-credentials
// ASP.NET Web API 2 CORS attribute (.NET Framework System.Web.Http.Cors) not in .NET 8 reference assemblies.
using System;

namespace System.Web.Http.Cors
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = false)]
    public sealed class EnableCorsAttribute : Attribute
    {
        public EnableCorsAttribute(string origins, string headers, string methods)
        {
            Origins = origins;
            Headers = headers;
            Methods = methods;
        }

        public string Origins { get; }
        public string Headers { get; }
        public string Methods { get; }
        public bool SupportsCredentials { get; set; }
    }
}

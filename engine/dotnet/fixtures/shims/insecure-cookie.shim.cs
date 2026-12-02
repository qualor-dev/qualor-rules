// Shim for the engine harness: insecure-cookie
// Classic ASP.NET System.Web.HttpCookie (.NET Framework System.Web) not in .NET 8 reference assemblies.
using System;

namespace System.Web
{
    public sealed class HttpCookie
    {
        public HttpCookie(string name)
        {
            Name = name;
        }

        public HttpCookie(string name, string value)
        {
            Name = name;
            Value = value;
        }

        public string Name { get; set; }
        public string? Value { get; set; }
        public string? Domain { get; set; }
        public string Path { get; set; } = "/";
        public DateTime Expires { get; set; }
        public bool Secure { get; set; }
        public bool HttpOnly { get; set; }
    }
}

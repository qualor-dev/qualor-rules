// Shim for the engine harness: xss
// The fixture has no `using Microsoft.AspNetCore.Html;` or `using System.Net;` on purpose (OpenGrep tests the short
// and qualified HtmlString / WebUtility apart); a project would bring both namespaces in from a GlobalUsings.cs.
global using System.Net;
global using Microsoft.AspNetCore.Html;
global using HttpUtility = System.Web.HttpUtility;

// The fixture calls Retry.Run with a name and a lambda; the class is a project helper it does not declare.
public static class Retry
{
    public static void Run(string name, Delegate action) { }
}

public class ChatMessage
{
    public string Content { get; set; }
}

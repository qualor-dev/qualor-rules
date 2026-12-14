namespace Qualor.Taint.Tests.Intraprocedural;

/// The shipped csharp.xss model on shapes the OpenGrep fixture does not hold (Task 10 review, fix round 1).
public sealed class XssModelTests
{
    private static void Expect(string code) => Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, "csharp.xss"));

    [Fact]
    public void AppendHtml_of_a_tag_helper_content_is_a_sink_as_is_the_builder_interface() => Expect("""
        using Microsoft.AspNetCore.Html;
        using Microsoft.AspNetCore.Razor.TagHelpers;
        public class PagesController : ControllerBase
        {
            public IActionResult Show(string q)
            {
                TagHelperContent content = new DefaultTagHelperContent();
                content.AppendHtml(q); /*sink*/
                var concrete = new DefaultTagHelperContent();
                concrete.AppendHtml("<b>" + q + "</b>"); /*sink*/
                IHtmlContentBuilder builder = new HtmlContentBuilder();
                builder.AppendHtml(q); /*sink*/
                content.Append(q);
                return Ok();
            }
        }
        """);

    [Fact]
    public void A_PathString_turned_into_text_is_URI_escaped_wherever_it_flows() => Expect("""
        public class PagesController : ControllerBase
        {
            public IActionResult Show()
            {
                Content(Request.Path, "text/html");
                Content("<p>" + Request.Path.ToString() + "</p>", "text/html");
                Content("<p>" + Request.PathBase.ToUriComponent() + "</p>", "text/html");
                string p = Request.Path;
                Content("<p>" + p + "</p>", "text/html");
                Content($"<a href=\"{Request.Path}\">x</a>", "text/html");
                Content("<a href=\"" + Request.PathBase + "/home\">x</a>", "text/html");
                Content("<p>" + Request.Path.Value + "</p>", "text/html"); /*sink*/
                var held = Request.Path;
                Content("<p>" + held.Value + "</p>", "text/html"); /*sink*/
                Content("<p>" + Request.Query["q"] + "</p>", "text/html"); /*sink*/
                return Ok();
            }
        }
        """);

    [Fact]
    public void Decode_of_encode_restores_taint_across_locals_branches_calls_and_delegates() => Expect("""
        using System;
        using System.ComponentModel.DataAnnotations;
        using System.Linq;
        using System.Net;
        using System.Text.Encodings.Web;
        public class PctModel { [RegularExpression("^[a-z0-9%]+$")] public string Code { get; set; } = ""; }
        public class SafeRegexModel { [RegularExpression("^[a-z0-9]+$")] public string Code { get; set; } = ""; }
        public class PagesController : ControllerBase
        {
            private string EncodeUrl(string s) => WebUtility.UrlEncode(s);
            private string DecodeUrl(string s) => WebUtility.UrlDecode(s);
            private string DecodeOuter(string s) => DecodeUrl(WebUtility.UrlEncode(s));
            private string DecodeThenHtmlEncode(string s) => WebUtility.HtmlEncode(WebUtility.UrlDecode(s));
            private void SinkDecoded(string s) => Content("<p>" + WebUtility.UrlDecode(s) + "</p>", "text/html"); /*sink*/

            [HttpGet("flow")]
            public IActionResult Show(string q, bool flag, string[] items)
            {
                var enc = WebUtility.UrlEncode(q);
                var dec = WebUtility.UrlDecode(enc);
                Content("<p>" + dec + "</p>", "text/html"); /*sink*/

                var cross = WebUtility.UrlDecode(WebUtility.HtmlEncode(q));
                Content("<p>" + cross + "</p>", "text/html"); /*sink*/

                // HtmlDecode after UrlEncode stays safe because UrlEncode clears HTML metacharacters.
                var htmlDecOfUrl = WebUtility.HtmlDecode(enc);
                Content("<p>" + htmlDecOfUrl + "</p>", "text/html");

                // JavaScriptEncoder leaves `%` intact (UrlDecode restores `<`), while encoding `<` and `&` (HtmlDecode stays clean).
                var jsEnc = JavaScriptEncoder.Default.Encode(q);
                Content("<p>" + WebUtility.UrlDecode(jsEnc) + "</p>", "text/html"); /*sink*/
                Content("<p>" + WebUtility.HtmlDecode(jsEnc) + "</p>", "text/html");

                // Re-encoding after decoding cleans the value again.
                Content("<p>" + HtmlEncoder.Default.Encode(dec) + "</p>", "text/html");

                // Conditional branch mixing UrlEncode and HtmlEncode becomes unsafe under HtmlDecode.
                var mixed = flag ? WebUtility.UrlEncode(q) : WebUtility.HtmlEncode(q);
                Content("<p>" + WebUtility.HtmlDecode(mixed) + "</p>", "text/html"); /*sink*/

                // Helper propagation and chained helpers.
                Content("<p>" + WebUtility.UrlDecode(EncodeUrl(q)) + "</p>", "text/html"); /*sink*/
                Content("<p>" + WebUtility.HtmlDecode(EncodeUrl(q)) + "</p>", "text/html");
                Content("<p>" + DecodeUrl(enc) + "</p>", "text/html"); /*sink*/
                Content("<p>" + DecodeOuter(q) + "</p>", "text/html"); /*sink*/
                Content("<p>" + WebUtility.HtmlDecode(DecodeThenHtmlEncode(enc)) + "</p>", "text/html"); /*sink*/
                SinkDecoded(enc);

                // Permanent sanitizers stay clean even after decoders.
                var num = int.Parse(q).ToString();
                Content("<p>" + DecodeUrl(num) + "</p>", "text/html");
                Content("<p>" + WebUtility.HtmlDecode(DecodeThenHtmlEncode(num)) + "</p>", "text/html");
                Content("<p>" + DecodeOuter(int.Parse(q).ToString()) + "</p>", "text/html");

                // LINQ method group decoders.
                var mapped = items.Select(WebUtility.UrlEncode).Select(WebUtility.UrlDecode).FirstOrDefault() ?? "";
                Content("<p>" + mapped + "</p>", "text/html"); /*sink*/
                return Ok();
            }

            [HttpPost("validated")]
            public IActionResult Validated([FromQuery] PctModel pct, [FromQuery] SafeRegexModel safe)
            {
                if (!ModelState.IsValid) return BadRequest();
                Content("<p>" + WebUtility.UrlDecode(pct.Code) + "</p>", "text/html"); /*sink*/
                Content("<p>" + WebUtility.UrlDecode(safe.Code) + "</p>", "text/html");
                return Ok();
            }
        }
        """);
}

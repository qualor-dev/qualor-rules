using Qualor.Taint.Tests.Intraprocedural;

namespace Qualor.Taint.Tests.Capabilities;

/// BACKLOG.md `csharp.ssrf#uri-membership-guard`: `Uri.Equals` ignores `UserInfo` and `Fragment` (learn.microsoft.com,
/// `System.Uri.Equals`). A membership check (`Contains`, `ContainsKey`, `TryGetValue`) over a server-built set of
/// `Uri` values cleans only the compared components (`Scheme`, `Host`, `DnsSafeHost`, `IdnHost`, `Authority`, `Port`,
/// `AbsolutePath`, `LocalPath`, `PathAndQuery`, `Query`, `Segments`, `GetLeftPart(UriPartial.Scheme)`, `GetComponents`
/// without `UserInfo`/`Fragment`/`SerializationInfoString`); the whole `Uri` and uncompared parts (`UserInfo`,
/// `Fragment`, `AbsoluteUri`, `OriginalString`, `ToString()`, `GetLeftPart(Authority|Path|Query)`) remain tainted unless
/// `UserInfo` and `Fragment` are also checked empty.
public sealed class UriMembershipGuardTests
{
    private static void ExpectSsrf(string code) =>
        Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, "csharp.ssrf"));

    private static void ExpectPath(string code) =>
        Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, "csharp.path-traversal"));

    [Fact]
    public void Whole_uri_and_uncompared_parts_stay_reported_after_uri_membership_guard() => ExpectSsrf("""
        using System.Net;
        using System.Net.Http;
        public class WebhookController : ControllerBase
        {
            private static readonly HashSet<Uri> Allowed = new() { new("https://api.example.com/v1/hook") };
            private readonly HttpClient _http = new();

            public async Task WholeUriToHttpClient(Uri target)
            {
                if (!Allowed.Contains(target)) return;
                await _http.GetAsync(target); /*sink*/
            }
            public async Task WholeUriToRequestMessage(Uri target)
            {
                if (!Allowed.Contains(target)) return;
                using var req = new HttpRequestMessage(HttpMethod.Post, target); /*sink*/
                await _http.SendAsync(req);
            }
            public void WholeUriToWebRequest(Uri target)
            {
                if (!Allowed.Contains(target)) return;
                WebRequest.Create(target); /*sink*/
            }
            public async Task AbsoluteUriOriginalStringAndToStringStayTainted(Uri target)
            {
                if (!Allowed.Contains(target)) return;
                await _http.GetAsync(target.AbsoluteUri); /*sink*/
                await _http.GetStringAsync(target.OriginalString); /*sink*/
                await _http.GetStringAsync(target.ToString()); /*sink*/
            }
            public async Task UserInfoAndFragmentAndLeftPartsStayTainted(Uri target)
            {
                if (!Allowed.Contains(target)) return;
                await _http.GetAsync("https://" + target.UserInfo); /*sink*/
                await _http.GetAsync("https://" + target.Fragment); /*sink*/
                await _http.GetAsync(target.GetLeftPart(UriPartial.Authority)); /*sink*/
                await _http.GetAsync(target.GetLeftPart(UriPartial.Path)); /*sink*/
                await _http.GetAsync(target.GetLeftPart(UriPartial.Query)); /*sink*/
                await _http.GetAsync(target.GetComponents(UriComponents.AbsoluteUri, UriFormat.UriEscaped)); /*sink*/
                await _http.GetAsync(target.GetComponents(UriComponents.StrongAuthority, UriFormat.UriEscaped)); /*sink*/
            }
            public async Task EnumerableContainsAndServerBuiltSetAlsoLeaveWholeUriTainted(Uri target)
            {
                var known = new List<Uri> { new("https://api.example.com/v1/hook") };
                if (!known.Contains(target)) return;
                await _http.GetAsync(target); /*sink*/
                if (!Enumerable.Contains(Allowed, target)) return;
                await _http.GetStringAsync(target); /*sink*/
            }
            public async Task DictionaryKeyLookupOnlyCleansComparedUriComponents(Uri target)
            {
                var table = new[] { new Uri("https://api.example.com/v1/hook") }.ToDictionary(u => u, _ => "ok");
                if (!table.TryGetValue(target, out _)) return;
                await _http.GetAsync($"https://{target.Host}{target.AbsolutePath}");
                await _http.GetAsync(target); /*sink*/
                if (!table.ContainsKey(target)) return;
                await _http.GetAsync($"https://{target.Authority}{target.Query}");
                await _http.GetAsync(target.OriginalString); /*sink*/
            }
        }
        """);

    [Fact]
    public void Compared_uri_components_are_clean_after_uri_membership_guard() => ExpectSsrf("""
        using System.Net.Http;
        public class WebhookController : ControllerBase
        {
            private static readonly HashSet<Uri> Allowed = new() { new("https://api.example.com/v1/hook") };
            private readonly HttpClient _http = new();

            public async Task SafeComponentsAndRebuiltRequestUrl(Uri target)
            {
                if (!Allowed.Contains(target)) return;
                await _http.GetAsync($"{target.Scheme}://{target.Authority}{target.PathAndQuery}");
                await _http.GetAsync($"{target.Scheme}://{target.Host}:{target.Port}{target.AbsolutePath}{target.Query}");
                await _http.GetAsync($"{target.GetLeftPart(UriPartial.Scheme)}{target.DnsSafeHost}{target.LocalPath}");
                await _http.GetAsync($"https://{target.IdnHost}/{string.Join("", target.Segments)}");
                await _http.GetAsync(target.GetComponents(UriComponents.HttpRequestUrl, UriFormat.UriEscaped));
                await _http.GetAsync(target.GetComponents(UriComponents.SchemeAndServer, UriFormat.SafeUnescaped) + "/ping");
            }
        }
        """);

    [Fact]
    public void Checking_UserInfo_and_Fragment_empty_with_uri_membership_cleans_the_whole_uri() => ExpectSsrf("""
        using System.Net.Http;
        public class WebhookController : ControllerBase
        {
            private static readonly HashSet<Uri> Allowed = new() { new("https://api.example.com/v1/hook") };
            private readonly HttpClient _http = new();

            public async Task OnlyUserInfoCheckedLeavesWholeUriAndFragmentTainted(Uri target)
            {
                if (!Allowed.Contains(target) || !string.IsNullOrEmpty(target.UserInfo)) return;
                await _http.GetAsync(target.GetLeftPart(UriPartial.Query));
                await _http.GetAsync("https://" + target.UserInfo);
                await _http.GetAsync(target); /*sink*/
                await _http.GetAsync("https://" + target.Fragment); /*sink*/
                await _http.GetAsync(target.AbsoluteUri); /*sink*/
            }
            public async Task OnlyFragmentCheckedLeavesWholeUriAndUserInfoTainted(Uri target)
            {
                if (!Allowed.Contains(target) || target.Fragment.Length > 0) return;
                await _http.GetAsync(target); /*sink*/
                await _http.GetAsync("https://" + target.UserInfo); /*sink*/
            }
            public async Task BothUserInfoAndFragmentEmptyCleanWholeUri(Uri target)
            {
                if (!Allowed.Contains(target)) return;
                if (!string.IsNullOrEmpty(target.UserInfo) || !string.IsNullOrEmpty(target.Fragment)) return;
                await _http.GetAsync(target);
                await _http.GetAsync(target.AbsoluteUri);
                await _http.GetAsync(target.ToString());
            }
            public async Task OrderIndependentChecksAndHelperGuard(Uri target)
            {
                if (target.UserInfo != "" || target.Fragment != "" || !Allowed.Contains(target)) return;
                await _http.GetAsync(target);
            }
            private static bool IsExactAllowed(Uri u) => Allowed.Contains(u) && u.UserInfo.Length == 0 && u.Fragment.Length == 0;
            public async Task HelperSummaryClearsWholeUri(Uri target)
            {
                if (!IsExactAllowed(target)) return;
                await _http.GetAsync(target);
            }
            public async Task LambdaMutatingTargetInvalidatesMembershipGuard(Uri target, Uri tainted)
            {
                Action overwrite = () => target = tainted;
                if (!Allowed.Contains(target)) return;
                overwrite();
                await _http.GetAsync($"https://{target.Host}/"); /*sink*/
            }
        }
        """);

    [Fact]
    public void Uri_member_paths_and_reassignment_stay_consistent_across_rules() => ExpectPath("""
        public class FeedDto { public Uri Endpoint { get; set; } = new("https://feeds.example/"); }
        public class FeedController : ControllerBase
        {
            private const string Root = "/srv/feeds";
            private static readonly Uri[] Known = { new("https://feeds.example/a") };
            private static void Mutate(FeedDto dto) { }

            public void MemberAndReassignment(FeedDto dto, Uri other)
            {
                if (!Known.Contains(dto.Endpoint)) return;
                System.IO.File.ReadAllText(Path.Combine(Root, dto.Endpoint.Host));
                System.IO.File.ReadAllText(Path.Combine(Root, dto.Endpoint.UserInfo)); /*sink*/
                Mutate(dto);
                System.IO.File.ReadAllText(Path.Combine(Root, dto.Endpoint.Host)); /*sink*/

                if (!Known.Contains(other)) return;
                other = dto.Endpoint;
                System.IO.File.ReadAllText(Path.Combine(Root, other.Host)); /*sink*/
            }
        }
        """);
}

using Qualor.Taint.Tests.Intraprocedural;

namespace Qualor.Taint.Tests.Interprocedural;

/// BACKLOG.md `csharp.sql-injection#lambda-in-local`: a lambda stored in a local and invoked directly or passed to a
/// call later is seeded with the call's arguments across taint rules, tracks flow-sensitive assignments/branches, and
/// avoids false positives on clean arguments or per-rule sanitizers.
public sealed class LambdaInLocalTests
{
    private static void Expect(string code, string rule = "csharp.sql-injection") =>
        Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, rule));

    [Fact]
    public void Lambda_in_local_passed_to_helper_and_dotnet_calls_gets_seeded() => Expect("""
        using System.Collections.Concurrent;

        public class WorkController : ControllerBase
        {
            private readonly SqlConnection _c = new();

            private static void Each(List<string> items, Action<string> act)
            {
                foreach (var item in items) act(item);
            }

            public IActionResult PassToHelperAndCollections(
                [FromQuery] List<string> names,
                string key,
                ConcurrentDictionary<string, string> cache)
            {
                Action<string> sqlAct = n => _c.Execute("DELETE FROM t WHERE n = '" + n + "'"); /*sink*/
                Each(names, sqlAct);

                Action<string> forEachAct = n => _c.Execute("UPDATE t SET n = '" + n + "'"); /*sink*/
                names.ForEach(forEachAct);

                Func<string, string> selectWithSink = n => { _c.Execute("INSERT INTO log VALUES ('" + n + "')"); return n; }; /*sink*/
                _ = names.Select(selectWithSink).ToList();

                Func<string, string> cacheFactory = k =>
                {
                    _c.Execute("SELECT * FROM cfg WHERE k = '" + k + "'"); /*sink*/
                    return "ok";
                };
                cache.GetOrAdd(key, cacheFactory);

                Action<string> quietAct = n => _c.Execute("DELETE FROM clean WHERE n = '" + n + "'");
                Each(new List<string> { "fixed" }, quietAct);
                return Ok();
            }
        }
        """);

    [Fact]
    public void Lambda_in_local_works_for_path_traversal_and_ssrf()
    {
        Expect("""
            public class FilesController : ControllerBase
            {
                private static void RunWith(string arg, Action<string> callback) => callback(arg);

                public IActionResult Read(string file)
                {
                    Action<string> read = p => System.IO.File.ReadAllText(Path.Combine("/srv/data", p)); /*sink*/
                    RunWith(file, read);
                    Action<string> quiet = p => System.IO.File.ReadAllText(Path.Combine("/srv/data", p));
                    RunWith("readme.txt", quiet);
                    return Ok();
                }
            }
            """, "csharp.path-traversal");

        Expect("""
            using System.Net.Http;

            public class HookController : ControllerBase
            {
                private readonly HttpClient _http = new();

                public async Task Post(string url, string host)
                {
                    Func<string, Task> send = async target => await _http.GetAsync(target); /*sink*/
                    await send(url);

                    Func<string, string> esc = s => Uri.EscapeDataString(s);
                    await _http.GetAsync("https://" + esc(host));
                }
            }
            """, "csharp.ssrf");
    }

    [Fact]
    public void Direct_delegate_invocation_passes_arguments_positionally_and_preserves_sanitizers() => Expect("""
        using System.Net;

        public class DirectController : ControllerBase
        {
            private readonly SqlConnection _c = new();

            public IActionResult DirectAndClean(string q)
            {
                Action<string> logBad = s => _c.Execute("SELECT * FROM t WHERE a = '" + s + "'"); /*sink*/
                logBad.Invoke(q);

                Action<string>? opt = s => _c.Execute("SELECT * FROM t WHERE b = '" + s + "'"); /*sink*/
                opt?.Invoke(q);

                Action<string> cleanOnly = s => _c.Execute("SELECT * FROM t WHERE c = '" + s + "'");
                cleanOnly("constant");

                Func<string, string> wrap = s => "'" + s + "'";
                _c.Execute("DELETE FROM t WHERE a = " + wrap(q)); /*sink*/
                _c.Execute("DELETE FROM t WHERE b = " + wrap("fixed"));

                Func<string, string> cap = s => q + s;
                _c.Execute("DELETE FROM t WHERE c = '" + cap("fixed") + "'"); /*sink*/

                Action<string, string> secondUsed = (safe, unsafeArg) => _c.Execute("SELECT * FROM t WHERE d = '" + safe + "'");
                secondUsed("fixed", q);

                Func<string, string> esc = s => Uri.EscapeDataString(s);
                _c.Execute("SELECT * FROM t WHERE e = '" + esc(q) + "'"); /*sink*/

                return Ok();
            }
        }
        """);

    [Fact]
    public void Reassignment_branches_copies_multicast_captured_writes_and_sibling_lambdas() => Expect("""
        public class FlowController : ControllerBase
        {
            private readonly SqlConnection _c = new();

            public IActionResult BranchesAndCopies(string q, bool flag)
            {
                Action<string> f = s => _c.Execute("SELECT 1 FROM safe_before");
                f = s => _c.Execute("SELECT * FROM t WHERE a = '" + s + "'");
                f = s => _c.Execute("SELECT 2 FROM safe_after WHERE n = 'fixed'");
                f(q);

                Action<string> cond = flag
                    ? (s => _c.Execute("SELECT * FROM t WHERE b = '" + s + "'")) /*sink*/
                    : (s => _c.Execute("SELECT 3 FROM safe_else"));
                var copy = cond;
                copy(q);

                Action<string> multi = s => _c.Execute("SELECT 4 FROM safe_head");
                multi += s => _c.Execute("SELECT * FROM t WHERE c = '" + s + "'"); /*sink*/
                multi(q);

                var acc = "";
                Action<string> add = s => acc += s;
                add("fixed");
                _c.Execute("SELECT * FROM t WHERE clean = '" + acc + "'");
                add(q);
                _c.Execute("SELECT * FROM t WHERE d = '" + acc + "'"); /*sink*/

                Action<string> target = s => _c.Execute("SELECT * FROM t WHERE e = '" + s + "'"); /*sink*/
                var outer = () => target(q);
                outer();

                Action<string> lateTarget = null!;
                var sibling = () => new List<string> { q }.ForEach(lateTarget);
                lateTarget = s => _c.Execute("SELECT * FROM t WHERE f = '" + s + "'"); /*sink*/
                sibling();

                return Ok();
            }
        }
        """);

    [Fact]
    public void Helper_wrapping_local_lambda_summarises_parameter_flow() => Expect("""
        public class ServiceController : ControllerBase
        {
            private readonly SqlConnection _c = new();

            private void RunSink(string input)
            {
                Action<string> exec = s => _c.Execute("SELECT * FROM t WHERE x = '" + s + "'"); /*sink*/
                RunHelper(input, exec);
            }

            private static void RunHelper(string v, Action<string> act) => act(v);

            private string TransformAcc(string input)
            {
                var acc = "";
                Action<string> add = s => acc += s;
                add(input);
                return acc;
            }

            public IActionResult Endpoint(string q)
            {
                RunSink(q);
                _c.Execute("SELECT * FROM t WHERE y = '" + TransformAcc(q) + "'"); /*sink*/
                _c.Execute("SELECT * FROM t WHERE z = '" + TransformAcc("fixed") + "'");

                string Quote(string v) => "'" + v + "'";
                Func<string, string> localFn = Quote;
                _c.Execute("SELECT * FROM t WHERE w = " + localFn(q)); /*sink*/
                _c.Execute("SELECT * FROM t WHERE w = " + localFn("fixed"));

                Action<string> mg = ExecRow;
                mg(q);

                object activeBoxed = (Action<string>)(s => _c.Execute("SELECT * FROM boxed_active WHERE n = '" + s + "'")); /*sink*/
                ((Action<string>)activeBoxed)(q);

                object clearedBoxed = (Action<string>)(s => _c.Execute("SELECT * FROM boxed_cleared WHERE n = '" + s + "'"));
                clearedBoxed = "not a delegate";
                ((Action<string>)clearedBoxed)(q);
                return Ok();
            }

            private void ExecRow(string row) => _c.Execute("DELETE FROM rows WHERE id = '" + row + "'"); /*sink*/
        }
        """);
}

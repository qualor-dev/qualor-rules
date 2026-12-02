namespace Qualor.Taint.Tests.Intraprocedural;

/// Regression tests for `csharp.log-injection` and its `strip-chars:` sanitizer (adversarial review C1-C3, I1).
public sealed class LogInjectionModelTests
{
    private static void Expect(string code) => Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, "csharp.log-injection"));

    [Fact]
    public void NonBacktracking_unsupported_construct_does_not_fail_method_and_keeps_reporting() => Expect("""
        using System.Text.RegularExpressions;
        public class AuditController : ControllerBase
        {
            private readonly ILogger<AuditController> _logger;
            public AuditController(ILogger<AuditController> logger) => _logger = logger;

            public IActionResult Run(string user)
            {
                _logger.LogInformation("V {U}", Regex.Replace(user, @"(?>[\r\n]+)", "", RegexOptions.NonBacktracking)); /*sink*/
                _logger.LogWarning("Sibling {U}", user); /*sink*/
                return Ok();
            }
        }
        """);

    [Fact]
    public void Char_class_parser_rejects_leading_dash_and_range_end_dash_lookaround_bypasses() => Expect("""
        using System.Text.RegularExpressions;
        public class AuditController : ControllerBase
        {
            private readonly ILogger<AuditController> _logger;
            public AuditController(ILogger<AuditController> logger) => _logger = logger;

            public IActionResult Run(string user)
            {
                _logger.LogInformation("Lead {U}", Regex.Replace(user, @"(?:[-[a])?(?![\r\n]*foo)[\r\n]", "")); /*sink*/
                _logger.LogInformation("Range {U}", Regex.Replace(user, @"(?:[!--[a])?(?![\r\n]*foo)[\r\n]", "")); /*sink*/
                _logger.LogInformation("Sub {U}", Regex.Replace(user, @"[\r\n-[\n]]", "")); /*sink*/
                _logger.LogInformation("BadSub {U}", Regex.Replace(user, @"(?:[a-[b]c])?[\r\n]", "")); /*sink*/
                _logger.LogInformation("CtrlEsc {U}", Regex.Replace(user, @"(?:[\c]])?(?![\r\n]*foo)[\r\n]", "")); /*sink*/
                _logger.LogInformation("SafeSub {U}", Regex.Replace(user, @"[\x00-\x1f-[a]]", ""));
                return Ok();
            }
        }
        """);

    [Fact]
    public void Readonly_regex_fields_overwritten_in_constructors_are_not_sanitizers() => Expect("""
        using System.Text.RegularExpressions;
        public class StaticCtorController : ControllerBase
        {
            private static readonly Regex CtorOverwrittenRx = new(@"[\r\n]+");
            private readonly ILogger<StaticCtorController> _logger;

            static StaticCtorController()
            {
                CtorOverwrittenRx = new Regex("a");
            }

            public StaticCtorController(ILogger<StaticCtorController> logger) => _logger = logger;

            public IActionResult Run(string user)
            {
                _logger.LogInformation("Static {U}", CtorOverwrittenRx.Replace(user, "")); /*sink*/
                return Ok();
            }
        }

        public class InstanceCtorController : ControllerBase
        {
            private readonly Regex _instanceOverwrittenRx = new(@"[\r\n]+");
            private readonly ILogger<InstanceCtorController> _logger;

            public InstanceCtorController(ILogger<InstanceCtorController> logger)
            {
                _logger = logger;
                _instanceOverwrittenRx = new Regex("a");
            }

            public IActionResult Run(string user)
            {
                _logger.LogInformation("Instance {U}", _instanceOverwrittenRx.Replace(user, "")); /*sink*/
                return Ok();
            }
        }

        public class SafeStaticController : ControllerBase
        {
            private static readonly Regex SafeRx = new(@"[\r\n]+");
            private readonly ILogger<SafeStaticController> _logger;

            public SafeStaticController(ILogger<SafeStaticController> logger) => _logger = logger;

            public IActionResult Run(string user)
            {
                _logger.LogInformation("Safe {U}", SafeRx.Replace(user, ""));
                return Ok();
            }
        }
        """);

    [Fact]
    public void Multi_step_replace_chains_reintroducing_crlf_are_reported_while_safe_chains_stay_quiet() => Expect("""
        public class AuditController : ControllerBase
        {
            private readonly ILogger<AuditController> _logger;
            public AuditController(ILogger<AuditController> logger) => _logger = logger;

            public IActionResult Run(string user)
            {
                _logger.LogInformation("ReintroLf {U}", user.Replace("\r", "").Replace("\n", "").Replace(" ", "\n")); /*sink*/
                _logger.LogInformation("ReintroCr {U}", user.Replace("\r", "").Replace("\n", "").Replace("a", "\r")); /*sink*/
                _logger.LogInformation("Paren {U}", (user.Replace("\r", "").Replace("\n", "")).Replace(" ", "\n")); /*sink*/
                _logger.LogInformation("LineEndReintro {U}", user.ReplaceLineEndings("").Replace(" ", "\n")); /*sink*/
                _logger.LogInformation("ReplaceThenLineEndBad {U}", user.Replace("\r", "").Replace("\n", "").ReplaceLineEndings("\n")); /*sink*/
                _logger.LogInformation("ReplaceThenLineEndZero {U}", user.Replace("\r", "").Replace("\n", "").ReplaceLineEndings()); /*sink*/
                _logger.LogInformation("ReplaceThenLineEndSafe {U}", user.Replace("\r", "").Replace("\n", "").ReplaceLineEndings(" "));
                _logger.LogInformation("Safe3 {U}", user.Replace("\r", "").Replace("\n", "").Replace("\t", " "));
                _logger.LogInformation("SafeLineEnd {U}", user.ReplaceLineEndings("").Replace("\t", " "));
                return Ok();
            }
        }
        """);
}

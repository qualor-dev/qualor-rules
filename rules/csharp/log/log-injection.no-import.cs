// No `using Microsoft.Extensions.Logging;` in this file (relies on implicit global usings):
// typed ILogger / ILogger<T> receivers must still fire, while non-ILogger receivers named
// `_logger` / `Logger` must stay quiet.
using Microsoft.AspNetCore.Mvc;

public abstract class BaseLoggingController : ControllerBase
{
    protected readonly ILogger _logger = null!;
    protected ILogger Logger { get; } = null!;
}

public class ImplicitUsingController : ControllerBase
{
    private readonly ILogger<ImplicitUsingController> _logger;

    public ImplicitUsingController(ILogger<ImplicitUsingController> logger) => _logger = logger;

    public IActionResult Track(string user)
    {
        // ruleid: csharp.log-injection
        _logger.LogInformation("Implicit using {User}", user);
        // ruleid: csharp.log-injection
        _logger.LogInformation("ClassicCurrentPath {P}", System.Web.HttpContext.Current.Request.Path);
        return Ok();
    }
}

public class UntypedInheritedController : BaseLoggingController
{
    public IActionResult Track(string user)
    {
        // Known limit: inherited Logger without `using Microsoft.Extensions.Logging;` in file.
        // todoruleid: csharp.log-injection
        Logger.LogInformation("Untyped inherited {User}", user);
        return Ok();
    }
}

public class CustomLoggerLookalikeController : ControllerBase
{
    private readonly CustomNamedSink _logger = new();
    private CustomNamedSink Logger { get; } = new();

    public IActionResult Track(string user)
    {
        // ok: csharp.log-injection
        _logger.LogInformation(user);
        // ok: csharp.log-injection
        _logger.Log(user);
        // ok: csharp.log-injection
        Logger.LogWarning(user);
        return Ok();
    }
}

public class CustomNamedSink
{
    public void Log(string msg) { }
    public void LogInformation(string msg) { }
    public void LogWarning(string msg) { }
}

public class NullConditionalClassicLogController : ControllerBase
{
    private readonly ILogger<NullConditionalClassicLogController> _logger;

    public NullConditionalClassicLogController(ILogger<NullConditionalClassicLogController> logger) => _logger = logger;

    public IActionResult Track()
    {
        // ruleid: csharp.log-injection
        _logger.LogInformation("ClassicNullPath {P}", System.Web.HttpContext.Current?.Request?.Path);
        return Ok();
    }
}

// No `using System.Diagnostics;`: the qualified and the short names of Process.Start are
// tested apart (with the using, either pattern matches both).
using System.Runtime.InteropServices;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Primitives;

var app = WebApplication.Create(args);

// Minimal APIs: the program itself chosen by the request.
app.MapGet("/tools/run", (string tool) =>
{
    // ruleid: csharp.command-injection
    Process.Start(tool);
    return Results.Ok();
});

// ruleid: csharp.command-injection
app.MapGet("/tools/open", (string path) => Process.Start(path, "--readonly"));

// Request data in the command line of a shell.
app.MapGet("/ping", (string host) =>
{
    // ruleid: csharp.command-injection
    Process.Start("cmd.exe", "/c ping -n 1 " + host);
    // ruleid: csharp.command-injection
    Process.Start("/bin/sh", $"-c \"ping -c 1 {host}\"");
    // ruleid: csharp.command-injection
    System.Diagnostics.Process.Start("bash", string.Format("-lc \"nslookup {0}\"", host));
    // A fixed program given arguments: argument injection (CWE-88) is out of scope (Known limit).
    // ok: csharp.command-injection
    Process.Start("ping", "-c 1 " + host);
    // A shell running a fixed script: the request data is an argument of the script.
    // ok: csharp.command-injection
    Process.Start("bash", "/opt/tools/check.sh " + host);
    return Results.Ok();
});

app.MapPost("/scripts", async (HttpRequest request) =>
{
    var form = await request.ReadFormAsync();
    // ruleid: csharp.command-injection
    Process.Start("powershell.exe", "-NoProfile -Command " + form["script"]);
    // ruleid: csharp.command-injection
    Process.Start(@"C:\Program Files\PowerShell\7\pwsh.exe", "-c \"Get-Item " + form["item"] + "\"");
    // ruleid: csharp.command-injection
    Process.Start("pwsh", "-EncodedCommand " + form["encoded"]);
    // PowerShell's -File runs a script file; the later arguments are its parameters.
    // ok: csharp.command-injection
    Process.Start("pwsh", "-NoProfile -File ./report.ps1 -Name " + form["name"]);
    return Results.Ok();
});

// A command line held in a variable before it reaches the shell.
app.MapGet("/files/type", (string name) =>
{
    var line = "/c type " + name;
    // ruleid: csharp.command-injection
    Process.Start("cmd.exe", line);
    return Results.Ok();
});

// Argument vectors: only the script of a POSIX shell (after -c) is shell code; for cmd /c and
// PowerShell -Command every later element is.
app.MapGet("/lookup", ([FromQuery] string domain) =>
{
    // ruleid: csharp.command-injection
    Process.Start("/bin/bash", new[] { "-c", "dig " + domain });
    // ruleid: csharp.command-injection
    Process.Start("cmd", new List<string> { "/c", "nslookup", domain });
    // ruleid: csharp.command-injection
    Process.Start("pwsh", new string[] { "-NoProfile", "-Command", "Resolve-DnsName", domain });
    // The value after the script is a positional parameter ($0), not shell code.
    // ok: csharp.command-injection
    Process.Start("/bin/sh", new[] { "-c", "dig \"$0\"", domain });
    // A fixed non-shell program with an argument vector.
    // ok: csharp.command-injection
    Process.Start("dig", new[] { "+short", domain });
    // ok: csharp.command-injection
    Process.Start("git", new List<string> { "log", "--author", domain });
    return Results.Ok();
});

// A lambda given to another API is not a request handler.
Retry.Run("cleanup", (string script) =>
{
    // ok: csharp.command-injection
    Process.Start("/bin/sh", "-c " + script);
});

app.Run();

public record Job(string Command, string Name);
public record Archive(string Folder);
public enum Shell { Bash, Pwsh }

[ApiController]
[Route("api/[controller]")]
public class ToolsController : ControllerBase
{
    private static readonly HashSet<string> Commands = new() { "uptime", "df -h" };

    private readonly JobScheduler _jobs;

    public ToolsController(JobScheduler jobs) => _jobs = jobs;

    // ProcessStartInfo: the program, and the command line of a shell.
    [HttpPost("start")]
    public IActionResult Start([FromBody] Job job)
    {
        // ruleid: csharp.command-injection
        var info = new ProcessStartInfo(job.Name);
        // ruleid: csharp.command-injection
        var info2 = new ProcessStartInfo("/bin/sh", "-c '" + job.Command + "'");
        var info3 = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            // ruleid: csharp.command-injection
            Arguments = "/c " + job.Command,
            UseShellExecute = false,
        };
        var info4 = new ProcessStartInfo()
        {
            // ruleid: csharp.command-injection
            Arguments = $"-c \"{job.Command}\"",
            RedirectStandardOutput = true,
            FileName = "/usr/bin/bash",
        };
        var info5 = new ProcessStartInfo
        {
            // ruleid: csharp.command-injection
            FileName = job.Name,
            UseShellExecute = true,
        };
        var info6 = new ProcessStartInfo
        {
            FileName = "/usr/bin/git",
            // ok: csharp.command-injection
            Arguments = "log --grep " + job.Command,
        };
        return Ok();
    }

    [HttpPost("run")]
    public IActionResult Run(string command, string program)
    {
        var psi = new ProcessStartInfo();
        // ruleid: csharp.command-injection
        psi.FileName = program;
        var shell = new ProcessStartInfo();
        shell.FileName = "/bin/bash";
        // ruleid: csharp.command-injection
        shell.Arguments = "-c \"" + command + "\"";
        // ok: csharp.command-injection
        Process.Start(shell);
        using var process = new Process();
        process.StartInfo.FileName = "cmd.exe";
        // ruleid: csharp.command-injection
        process.StartInfo.Arguments = "/C " + command;
        var later = new Process();
        // ruleid: csharp.command-injection
        later.StartInfo.Arguments = "/k " + command;
        later.StartInfo.FileName = "cmd";
        var proc = new Process();
        // ruleid: csharp.command-injection
        proc.StartInfo.FileName = program;
        ProcessStartInfo typed = new ProcessStartInfo();
        // ruleid: csharp.command-injection
        typed.FileName = program;
        // ruleid: csharp.command-injection
        var started = new ProcessStartInfo(program, "--help");
        // ok: csharp.command-injection
        Process.Start(started);
        // ruleid: csharp.command-injection
        Process.Start("C:\\Windows\\System32\\cmd.exe", new[] { "/c", "type", command });
        var assigned = new Process { StartInfo = new ProcessStartInfo("/bin/true") };
        // ok: csharp.command-injection
        assigned.Start();
        var git = new ProcessStartInfo("git");
        // ok: csharp.command-injection
        git.Arguments = "show " + command;
        // A ProcessStartInfo given to Process.Start is checked where its parts are set.
        // ok: csharp.command-injection
        Process.Start(typed);
        // ok: csharp.command-injection
        Process.Start(git);
        // ok: csharp.command-injection
        Process.Start(new ProcessStartInfo("git") { Arguments = "log " + command });
        var gitProcess = new Process();
        gitProcess.StartInfo.FileName = "git";
        gitProcess.StartInfo.Arguments = "log " + command;
        // ok: csharp.command-injection
        Process.Start(gitProcess.StartInfo);
        Launch(new ProcessStartInfo("git") { Arguments = "log " + command });
        // Shells created by a constructor or an initializer, then given Arguments.
        var bourne = new ProcessStartInfo("/bin/sh");
        // ruleid: csharp.command-injection
        bourne.Arguments = "-c \"" + command + "\"";
        var windowsShell = new ProcessStartInfo { FileName = "cmd.exe", CreateNoWindow = true };
        // ruleid: csharp.command-injection
        windowsShell.Arguments = "/c " + command;
        ProcessStartInfo field;
        field = new ProcessStartInfo("bash");
        // ruleid: csharp.command-injection
        field.Arguments = "-c \"" + command + "\"";
        ProcessStartInfo other;
        other = new ProcessStartInfo();
        // ruleid: csharp.command-injection
        other.FileName = program;
        return Ok();
    }

    private static void Launch(ProcessStartInfo info)
    {
        // ok: csharp.command-injection
        Process.Start(info);
    }

    // Argument vectors given to ProcessStartInfo, and arrays and lists in every form.
    [HttpGet("vectors")]
    public IActionResult Vectors(string command)
    {
        // ruleid: csharp.command-injection
        Process.Start("sh", new string[] { "-c", command });
        // ruleid: csharp.command-injection
        Process.Start("bash", new List<string> { "-ec", command });
        // ruleid: csharp.command-injection
        var a = new ProcessStartInfo("/bin/sh", new[] { "-c", command });
        // ruleid: csharp.command-injection
        var b = new ProcessStartInfo("zsh", new string[] { "-c", command });
        // ruleid: csharp.command-injection
        var c = new ProcessStartInfo("bash", new List<string> { "-c", command });
        // ruleid: csharp.command-injection
        var d = new ProcessStartInfo("cmd.exe", new[] { "/c", "echo", command });
        // ruleid: csharp.command-injection
        var e = new ProcessStartInfo("pwsh", new string[] { "-Command", "Get-Item", command });
        // ruleid: csharp.command-injection
        var f = new ProcessStartInfo("powershell", new List<string> { "-c", "Write-Output", command });
        // ruleid: csharp.command-injection
        var g = new ProcessStartInfo("pwsh", new[] { "-NoProfile", "-cwa", command, "arg" });
        // ok: csharp.command-injection
        var h = new ProcessStartInfo("pwsh", new[] { "-NoProfile", "-cwa", "Write-Output $args", command });
        // ok: csharp.command-injection
        var i = new ProcessStartInfo("git", new List<string> { "-c", "user.name=" + command, "log" });
        var git = new ProcessStartInfo("git");
        git.ArgumentList.Add("-c");
        // ok: csharp.command-injection
        git.ArgumentList.Add("user.name=" + command);
        var windows = OperatingSystem.IsWindows();
        var j = new ProcessStartInfo
        {
            // ruleid: csharp.command-injection
            Arguments = windows ? "/c echo " + command : "-c \"echo " + command + "\"",
            FileName = windows ? "cmd.exe" : "/bin/sh",
        };
        ProcessStartInfo k;
        k = new ProcessStartInfo("/bin/bash");
        k.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        k.ArgumentList.Add(command);
        // A constructor with an initializer.
        // ruleid: csharp.command-injection
        var l = new ProcessStartInfo("cmd.exe") { Arguments = "/c " + command };
        var m = new ProcessStartInfo("bash") { RedirectStandardOutput = true };
        // ruleid: csharp.command-injection
        m.Arguments = "-c \"" + command + "\"";
        var n = new ProcessStartInfo("sh") { UseShellExecute = false };
        n.ArgumentList.Add("-c");
        n.ArgumentList.Add(
            // ruleid: csharp.command-injection
            command);
        // ArgumentList written as a collection initializer.
        // ruleid: csharp.command-injection
        var p1 = new ProcessStartInfo("/bin/sh") { ArgumentList = { "-c", command } };
        // ruleid: csharp.command-injection
        var p2 = new ProcessStartInfo { FileName = "bash", ArgumentList = { "-c", command } };
        // ruleid: csharp.command-injection
        var p3 = new ProcessStartInfo { ArgumentList = { "-lc", command }, FileName = "/bin/zsh" };
        // ruleid: csharp.command-injection
        var p4 = new ProcessStartInfo("cmd.exe") { ArgumentList = { "/c", "type", command } };
        // ruleid: csharp.command-injection
        var p5 = new ProcessStartInfo { FileName = "pwsh", ArgumentList = { "-Command", "Get-Item", command } };
        // ruleid: csharp.command-injection
        var p6 = new ProcessStartInfo { ArgumentList = { "/k", "dir", command }, FileName = "cmd" };
        // ok: csharp.command-injection
        var p7 = new ProcessStartInfo("/bin/sh") { ArgumentList = { "-c", "grep -- \"$0\" /var/log/app", command } };
        // ok: csharp.command-injection
        var p8 = new ProcessStartInfo("git") { ArgumentList = { "-c", "user.name=" + command } };
        var o = new ProcessStartInfo("git") { Arguments = "log " + command };
        // ok: csharp.command-injection
        Process.Start(o);
        ProcessStartInfo q;
        q = new ProcessStartInfo("git") { Arguments = "log " + command };
        // ok: csharp.command-injection
        Process.Start(q);
        // ruleid: csharp.command-injection
        System.Diagnostics.Process.Start(command);
        // ruleid: csharp.command-injection
        System.Diagnostics.Process.Start(command, "--version");
        return Ok();
    }

    // A shell chosen by the operating system.
    [HttpGet("du")]
    public IActionResult DiskUsage(string folder)
    {
        var windows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
        var psi = new ProcessStartInfo
        {
            FileName = windows ? "cmd.exe" : "/bin/sh",
            // ruleid: csharp.command-injection
            Arguments = windows ? "/c dir " + folder : "-c \"du -sh " + folder + "\"",
        };
        return Ok();
    }

    // ArgumentList: escaped arguments, but a shell still runs its script.
    [HttpGet("grep")]
    public IActionResult Grep(string pattern)
    {
        var sh = new ProcessStartInfo("/bin/sh");
        sh.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        sh.ArgumentList.Add("grep -r " + pattern + " /var/log/app");
        var cmd = new ProcessStartInfo { FileName = "cmd.exe" };
        cmd.ArgumentList.Add("/c");
        cmd.ArgumentList.Add("findstr");
        // ruleid: csharp.command-injection
        cmd.ArgumentList.Add(pattern);
        var ps = new ProcessStartInfo();
        ps.FileName = "powershell";
        ps.ArgumentList.Add("-Command");
        // ruleid: csharp.command-injection
        ps.ArgumentList.Add("Select-String -Pattern " + pattern);
        var posix = new ProcessStartInfo("bash");
        posix.ArgumentList.Add("-c");
        posix.ArgumentList.Add("grep -r -- \"$1\" /var/log/app");
        posix.ArgumentList.Add("bash");
        // ok: csharp.command-injection
        posix.ArgumentList.Add(pattern);
        var grep = new ProcessStartInfo("grep");
        grep.ArgumentList.Add("-r");
        // ok: csharp.command-injection
        grep.ArgumentList.Add(pattern);
        return Ok();
    }

    // The request object.
    [HttpGet("trace")]
    public IActionResult Trace()
    {
        var target = Request.Query["target"].ToString();
        // ruleid: csharp.command-injection
        Process.Start("sh", "-c \"traceroute " + target + "\"");
        // ruleid: csharp.command-injection
        Process.Start(Request.Headers["X-Tool"].ToString());
        // ruleid: csharp.command-injection
        Process.Start("cmd.exe", "/c tracert " + HttpContext.Request.Form["host"]);
        if (Request.Cookies.TryGetValue("tool", out var tool))
        {
            // ruleid: csharp.command-injection
            Process.Start(tool!);
        }
        return Ok();
    }

    // Conversions and allow-lists.
    [HttpGet("safe")]
    public IActionResult Safe(string count, string name, string command, Shell shell)
    {
        // ok: csharp.command-injection
        Process.Start("cmd.exe", "/c ping -n " + int.Parse(count) + " localhost");
        // ok: csharp.command-injection
        Process.Start("/bin/sh", "-c \"" + (Commands.Contains(command) ? command : "uptime") + "\"");
        // ok: csharp.command-injection
        Process.Start("/bin/sh", "-c \"echo " + shell + "\"");
        // ok: csharp.command-injection
        Process.Start("/usr/bin/uptime");
        if (!Commands.Contains(name))
        {
            return BadRequest();
        }
        // ok: csharp.command-injection
        Process.Start("/bin/sh", "-c \"" + name + "\"");
        return Ok();
    }

    // An allow-list guard: inside it the value is the one that failed the check.
    [HttpGet("checked")]
    public IActionResult Checked(string command)
    {
        if (!Commands.Contains(command))
        {
            // ruleid: csharp.command-injection
            Process.Start("/bin/sh", "-c \"logger rejected " + command + "\"");
            return BadRequest();
        }
        // ok: csharp.command-injection
        Process.Start("/bin/sh", "-c \"" + command + "\"");
        return Ok();
    }

    // Look-alikes: other APIs with a FileName, Arguments or Start member.
    [HttpPost("lookalikes")]
    public IActionResult LookAlikes(string name, string args)
    {
        var header = new ContentDispositionHeaderValue("attachment")
        {
            // ok: csharp.command-injection
            FileName = name,
        };
        var download = new DownloadOptions();
        // ok: csharp.command-injection
        download.FileName = name;
        // ok: csharp.command-injection
        _jobs.Start(name);
        // ok: csharp.command-injection
        _jobs.Start("cmd.exe", "/c " + args);
        var options = new TaskOptions { FileName = "cmd.exe", Arguments = "/c " + args };
        // ok: csharp.command-injection
        options.Arguments = "/c " + args;
        // ok: csharp.command-injection
        var running = Process.GetProcessesByName(name);
        return Ok();
    }

    // Known limits.
    private const string Bash = "/bin/bash";

    [HttpGet("limits")]
    public IActionResult Limits(string command, string script)
    {
        // A shell named through a constant or a local variable holding a literal.
        // ruleid: csharp.command-injection
        Process.Start(Bash, "-c \"" + command + "\"");
        var cmdExe = "cmd.exe";
        // ruleid: csharp.command-injection
        Process.Start(cmdExe, "/c " + command);
        // A shell chosen by a ternary in place, outside an initializer.
        var windows = OperatingSystem.IsWindows();
        // ruleid: csharp.command-injection
        Process.Start(windows ? "cmd.exe" : "/bin/sh", windows ? "/c " + command : "-c \"" + command + "\"");
        // An argument vector held in a variable is taken as a whole: request data anywhere in it
        // is reported, also as a positional parameter after the script.
        var argv = new List<string> { "-c", command };
        // ruleid: csharp.command-injection
        Process.Start("/bin/sh", argv);
        var positional = new List<string> { "-c", "echo \"$0\"", script };
        // todook: csharp.command-injection
        Process.Start("/bin/sh", positional);
        // A POSIX shell's arguments string: data after the script is taken for shell code.
        // todook: csharp.command-injection
        Process.Start("/bin/sh", "-c 'echo \"$0\"' " + script);
        return Ok();
    }

    // The shared source block's limits.
    [HttpGet("tried")]
    public IActionResult Tried()
    {
        // A helper written as an expression-bodied method that reads the request, or a property
        // getter.
        // todoruleid: csharp.command-injection
        Process.Start(ToolOf(Request));
        // An expression-bodied helper that passes its argument on is followed here.
        var raw = Request.Query["cmd"].ToString();
        // ruleid: csharp.command-injection
        Process.Start("cmd.exe", Wrap(raw));
        // todoruleid: csharp.command-injection
        Process.Start(Tool);
        // todoruleid: csharp.command-injection
        Process.Start(Channel);
        return Ok();
    }

    // An enum declared after its use (Shell above is declared before).
    [HttpGet("prio")]
    public IActionResult Prio(Level level)
    {
        // todook: csharp.command-injection
        Process.Start("/bin/sh", "-c \"renice " + level + "\"");
        return Ok();
    }

    // An equality guard, a static Enumerable.Contains check, and a value assigned again after a
    // guard.
    [HttpGet("guards")]
    public IActionResult Guards(string command, string other)
    {
        if (command != "uptime" && command != "df -h")
        {
            return BadRequest();
        }
        // todook: csharp.command-injection
        Process.Start("/bin/sh", "-c \"" + command + "\"");
        var chosen = Enumerable.Contains(Commands, other) ? other : "uptime";
        // todook: csharp.command-injection
        Process.Start("/bin/sh", "-c \"" + chosen + "\"");
        if (!Commands.Contains(other)) return BadRequest();
        other = Request.Query["again"].ToString();
        // todoruleid: csharp.command-injection
        Process.Start("/bin/sh", "-c \"" + other + "\"");
        return Ok();
    }

    [NonAction]
    public void Exec(string command)
    {
        // ok: csharp.command-injection
        Process.Start("/bin/sh", "-c \"" + command + "\"");
    }

    private static string ToolOf(HttpRequest request) => request.Query["tool"].ToString();

    private static string Wrap(string command) => "/c " + command;

    private string Tool => Request.Headers["X-Tool"].ToString();

    private string Channel
    {
        get { return Request.Query["channel"].ToString(); }
    }
}

// A Minimal API DTO bound from the body without [FromBody].
public static class JobEndpoints
{
    public static IEndpointRouteBuilder MapJobEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapPost("/jobs", (Job job) =>
        {
            // todoruleid: csharp.command-injection
            Process.Start("/bin/sh", "-c \"" + job.Command + "\"");
            return Results.Ok();
        });
        routes.MapPost("/jobs/run", RunJob);
        routes.MapGet("/jobs/other", OtherHandlers.Run);
        return routes;
    }

    public static IResult RunJob(string command)
    {
        // ruleid: csharp.command-injection
        Process.Start("/bin/sh", "-c \"" + command + "\"");
        return Results.Ok();
    }
}

public static class OtherHandlers
{
    public static IResult Run(string command)
    {
        // ruleid: csharp.command-injection
        Process.Start("/bin/sh", "-c \"" + command + "\"");
        return Results.Ok();
    }

    public static IResult Unmapped(string command)
    {
        // ok: csharp.command-injection
        Process.Start("/bin/sh", "-c \"" + command + "\"");
        return Results.Ok();
    }
}

// A controller whose base class is named otherwise.
public abstract class AppBase : ControllerBase
{
}

public class BackupController : AppBase
{
    public IActionResult Run(string folder)
    {
        // todoruleid: csharp.command-injection
        Process.Start("/bin/sh", "-c \"tar czf /tmp/b.tgz " + folder + "\"");
        return Ok();
    }
}

// Razor Pages: [BindProperty] properties and handler parameters.
public class ConsoleModel : PageModel
{
    [BindProperty]
    public string Command { get; set; } = "";

    public void OnPost()
    {
        // ruleid: csharp.command-injection
        Process.Start("cmd.exe", "/c " + Command);
    }

    public void OnGetRun(string program)
    {
        // ruleid: csharp.command-injection
        Process.Start(new ProcessStartInfo(program) { UseShellExecute = false });
    }
}

// A plain service: its parameters are not request data.
public class BuildService
{
    public void Build(string target)
    {
        // ok: csharp.command-injection
        Process.Start("/bin/sh", "-c \"make " + target + "\"");
    }
}

public enum Level { Low, High }

[ApiController]
[Route("api/null-conditional")]
public class NullConditionalCommandController : ControllerBase
{
    [HttpGet("read")]
    public async Task<IActionResult> Read([FromServices] IHttpContextAccessor accessor)
    {
        // ruleid: csharp.command-injection
        Process.Start("sh", "-c \"echo " + HttpContext?.Request.Query["q"] + "\"");
        // ruleid: csharp.command-injection
        Process.Start("cmd.exe", "/c " + accessor.HttpContext?.Request.Headers["X-Cmd"]);
        // ruleid: csharp.command-injection
        Process.Start("cmd.exe", "/c " + accessor.HttpContext?.Request?.Form["f"]);
        // ruleid: csharp.command-injection
        Process.Start("sh", "-c \"echo " + HttpContext.Request?.Cookies["c"] + "\"");
        // ruleid: csharp.command-injection
        Process.Start("sh", "-c \"echo " + Request?.RouteValues["slug"] + "\"");
        using var reader = new StreamReader(HttpContext?.Request.Body!);
        // ruleid: csharp.command-injection
        Process.Start(await reader.ReadToEndAsync());
        // ok: csharp.command-injection
        Process.Start("sh", "-c \"echo " + HttpContext?.Request.Method + "\"");
        return Ok();
    }

    // OpenGrep 1.30 stops later taint on the non-throwing path after `?? throw` (Known limit).
    [HttpGet("null-coalescing-throw")]
    public IActionResult NullCoalescingThrow(string q, string? required)
    {
        var checkedValue = required ?? throw new ArgumentNullException(nameof(required));
        // todoruleid: csharp.command-injection
        Process.Start("sh", "-c \"echo " + q + "\"");
        return Ok(checkedValue);
    }
}

[ApiController]
[Route("api/shell-var")]
public class ShellNameVariableController : ControllerBase
{
    private readonly string? _configuredShell = null;
    private readonly string _mode = "ping";

    // Uninitialized variable assigned in if/else blocks, then set on StartInfo.FileName.
    [HttpGet("if-else-blocks")]
    public IActionResult IfElseBlocks(string host)
    {
        string shell;
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            shell = "cmd.exe";
        }
        else
        {
            shell = "/bin/bash";
        }
        var proc = new Process();
        proc.StartInfo.FileName = shell;
        // ruleid: csharp.command-injection
        proc.StartInfo.Arguments = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
            ? "/c ping -n 1 " + host
            : "-c \"ping -c 1 " + host + "\"";
        return Ok();
    }

    // Empty-initialized variable assigned in braceless if/else where only one branch is a shell.
    [HttpGet("one-branch-shell")]
    public IActionResult OneBranchShell(string host, bool direct)
    {
        string shell = "";
        if (direct)
            shell = "ping.exe";
        else
            shell = "/bin/sh";
        var psi = new ProcessStartInfo();
        psi.FileName = shell;
        // ruleid: csharp.command-injection
        psi.Arguments = "-c \"ping -c 1 " + host + "\"";

        var reversed = new Process();
        // ruleid: csharp.command-injection
        reversed.StartInfo.Arguments = "-c \"echo " + host + "\"";
        reversed.StartInfo.FileName = shell;
        return Ok();
    }

    // Nullable variable assigned in else-if branch.
    [HttpGet("else-if")]
    public IActionResult ElseIfBranch(string host, int platform)
    {
        string? shell = null;
        if (platform == 1)
            shell = "ping.exe";
        else if (platform == 2)
            shell = "/bin/bash";
        else
            shell = "/usr/bin/ping";
        // ruleid: csharp.command-injection
        Process.Start(shell, "-c \"ping -c 1 " + host + "\"");
        // ruleid: csharp.command-injection
        System.Diagnostics.Process.Start(shell, "-c \"echo " + host + "\"");
        return Ok();
    }

    // Variable initialized to a shell and conditionally reassigned to a non-shell.
    [HttpGet("init-shell")]
    public IActionResult InitShellOverwritten(string host, bool direct)
    {
        string typedShell = "cmd.exe";
        if (direct)
        {
            typedShell = "ping.exe";
        }
        // ruleid: csharp.command-injection
        var psi1 = new ProcessStartInfo(typedShell, "/c ping -n 1 " + host);

        var varShell = "cmd.exe";
        if (direct)
        {
            varShell = "ping.exe";
        }
        // ruleid: csharp.command-injection
        var psi2 = new ProcessStartInfo(varShell) { Arguments = "/c ping -n 1 " + host };
        return Ok(psi1.FileName + psi2.FileName);
    }

    // Variable assigned in switch statement across ProcessStartInfo and nested StartInfo forms.
    [HttpGet("switch-stmt")]
    public IActionResult SwitchStatementShell(string host, int osKind)
    {
        string shell;
        switch (osKind)
        {
            case 1:
                shell = "cmd.exe";
                break;
            default:
                shell = "/bin/sh";
                break;
        }
        var psi1 = new ProcessStartInfo
        {
            FileName = shell,
            // ruleid: csharp.command-injection
            Arguments = "/c " + host,
        };
        var psi2 = new ProcessStartInfo
        {
            // ruleid: csharp.command-injection
            Arguments = "-c \"" + host + "\"",
            FileName = shell,
        };
        var p1 = new Process
        {
            StartInfo =
            {
                FileName = shell,
                // ruleid: csharp.command-injection
                Arguments = "/c " + host,
            },
        };
        var p2 = new Process
        {
            StartInfo =
            {
                // ruleid: csharp.command-injection
                Arguments = "-c \"" + host + "\"",
                FileName = shell,
            },
        };
        var psi3 = new ProcessStartInfo(shell);
        // ruleid: csharp.command-injection
        psi3.Arguments = "/c " + host;
        ProcessStartInfo psi4;
        psi4 = new ProcessStartInfo(shell);
        // ruleid: csharp.command-injection
        psi4.Arguments = "/c " + host;
        var psi5 = new ProcessStartInfo { FileName = shell };
        // ruleid: csharp.command-injection
        psi5.Arguments = "-c \"" + host + "\"";
        return Ok(psi1.FileName + psi2.FileName + p1.StartInfo.FileName + p2.StartInfo.FileName + psi3.FileName + psi4.FileName + psi5.FileName);
    }

    // Ternary and null-coalescing shell names (in place and in locals), including one-branch shells.
    [HttpGet("ternary")]
    public IActionResult TernaryAndCoalesce(string host, bool win)
    {
        // ruleid: csharp.command-injection
        Process.Start(win ? "cmd.exe" : "ping.exe", "/c " + host);
        // ruleid: csharp.command-injection
        System.Diagnostics.Process.Start(win ? "ping.exe" : "/bin/sh", "-c \"" + host + "\"");
        // ruleid: csharp.command-injection
        var t1 = new ProcessStartInfo(win ? "cmd.exe" : "ping.exe", "/c " + host);
        // ruleid: csharp.command-injection
        var t2 = new ProcessStartInfo(win ? "ping.exe" : "/bin/sh") { Arguments = "-c \"" + host + "\"" };
        var t3 = new ProcessStartInfo
        {
            FileName = win ? "cmd.exe" : "ping.exe",
            // ruleid: csharp.command-injection
            Arguments = "/c " + host,
        };
        var t4 = new ProcessStartInfo
        {
            // ruleid: csharp.command-injection
            Arguments = "-c \"" + host + "\"",
            FileName = win ? "ping.exe" : "/bin/sh",
        };
        // ruleid: csharp.command-injection
        Process.Start(_configuredShell ?? "/bin/sh", "-c \"" + host + "\"");

        var p5 = new Process();
        p5.StartInfo.FileName = win ? "cmd.exe" : "ping.exe";
        // ruleid: csharp.command-injection
        p5.StartInfo.Arguments = "/c " + host;

        var vTrue = win ? "cmd.exe" : "ping.exe";
        // ruleid: csharp.command-injection
        Process.Start(vTrue, "/c " + host);
        var vFalse = win ? "ping.exe" : "/bin/sh";
        // ruleid: csharp.command-injection
        Process.Start(vFalse, "-c \"" + host + "\"");
        string sTrue = win ? "cmd.exe" : "ping.exe";
        // ruleid: csharp.command-injection
        Process.Start(sTrue, "/c " + host);
        string sFalse = win ? "ping.exe" : "/bin/sh";
        // ruleid: csharp.command-injection
        Process.Start(sFalse, "-c \"" + host + "\"");
        string aTrue;
        aTrue = win ? "cmd.exe" : "ping.exe";
        // ruleid: csharp.command-injection
        Process.Start(aTrue, "/c " + host);
        string aFalse;
        aFalse = win ? "ping.exe" : "/bin/sh";
        // ruleid: csharp.command-injection
        Process.Start(aFalse, "-c \"" + host + "\"");
        var vCoal = _configuredShell ?? "/bin/sh";
        // ruleid: csharp.command-injection
        Process.Start(vCoal, "-c \"" + host + "\"");
        string sCoal = _configuredShell ?? "cmd.exe";
        // ruleid: csharp.command-injection
        Process.Start(sCoal, "/c " + host);
        string aCoal;
        aCoal = _configuredShell ?? "cmd.exe";
        // ruleid: csharp.command-injection
        Process.Start(aCoal, "/c " + host);
        return Ok(t1.FileName + t2.FileName + t3.FileName + t4.FileName);
    }

    // Branched shell variables with argument vectors and ArgumentList.
    [HttpGet("vectors-var")]
    public IActionResult VectorsWithShellVar(string command, bool useBash, bool usePwsh)
    {
        string posix;
        if (useBash) posix = "/bin/bash";
        else posix = "/bin/sh";

        // ruleid: csharp.command-injection
        Process.Start(posix, new[] { "-c", command });
        // ruleid: csharp.command-injection
        Process.Start(posix, new string[] { "-c", command });
        // ruleid: csharp.command-injection
        Process.Start(posix, new List<string> { "-c", command });
        // ruleid: csharp.command-injection
        var v1 = new ProcessStartInfo(posix, new[] { "-c", command });
        // ruleid: csharp.command-injection
        var v2 = new ProcessStartInfo(posix, new string[] { "-c", command });
        // ruleid: csharp.command-injection
        var v3 = new ProcessStartInfo(posix, new List<string> { "-c", command });
        // ruleid: csharp.command-injection
        var v4 = new ProcessStartInfo(posix) { ArgumentList = { "-c", command } };
        // ruleid: csharp.command-injection
        var v5 = new ProcessStartInfo { FileName = posix, ArgumentList = { "-c", command } };
        // ruleid: csharp.command-injection
        var v6 = new ProcessStartInfo { ArgumentList = { "-c", command }, FileName = posix };

        var a1 = new ProcessStartInfo(posix);
        a1.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        a1.ArgumentList.Add(command);
        ProcessStartInfo a2;
        a2 = new ProcessStartInfo(posix);
        a2.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        a2.ArgumentList.Add(command);
        var a3 = new ProcessStartInfo { FileName = posix };
        a3.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        a3.ArgumentList.Add(command);
        var a4 = new ProcessStartInfo();
        a4.FileName = posix;
        a4.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        a4.ArgumentList.Add(command);
        var p4 = new Process();
        p4.StartInfo.FileName = posix;
        p4.StartInfo.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        p4.StartInfo.ArgumentList.Add(command);

        string winShell;
        if (usePwsh) winShell = "pwsh";
        else winShell = "cmd.exe";

        // ruleid: csharp.command-injection
        Process.Start(winShell, new[] { "/c", "echo", command });
        // ruleid: csharp.command-injection
        Process.Start(winShell, new string[] { "/c", "echo", command });
        // ruleid: csharp.command-injection
        Process.Start(winShell, new List<string> { "/c", "echo", command });
        // ruleid: csharp.command-injection
        var w1 = new ProcessStartInfo(winShell, new[] { "/c", "echo", command });
        // ruleid: csharp.command-injection
        var w2 = new ProcessStartInfo(winShell, new string[] { "/c", "echo", command });
        // ruleid: csharp.command-injection
        var w3 = new ProcessStartInfo(winShell, new List<string> { "/c", "echo", command });
        // ruleid: csharp.command-injection
        var w4 = new ProcessStartInfo(winShell) { ArgumentList = { "/c", "echo", command } };
        // ruleid: csharp.command-injection
        var w5 = new ProcessStartInfo { FileName = winShell, ArgumentList = { "/c", "echo", command } };
        // ruleid: csharp.command-injection
        var w6 = new ProcessStartInfo { ArgumentList = { "/c", "echo", command }, FileName = winShell };
        var w7 = new ProcessStartInfo { FileName = winShell };
        w7.ArgumentList.Add("/c");
        w7.ArgumentList.Add("echo");
        // ruleid: csharp.command-injection
        w7.ArgumentList.Add(command);

        // Safe positional parameter after script with a branched POSIX shell variable.
        // ok: csharp.command-injection
        Process.Start(posix, new[] { "-c", "dig \"$0\"", command });
        var safePosix = new ProcessStartInfo(posix);
        safePosix.ArgumentList.Add("-c");
        safePosix.ArgumentList.Add("dig \"$0\"");
        // ok: csharp.command-injection
        safePosix.ArgumentList.Add(command);

        return Ok(v1.FileName + v2.FileName + v3.FileName + v4.FileName + v5.FileName + v6.FileName + w1.FileName + w2.FileName + w3.FileName + w4.FileName + w5.FileName + w6.FileName);
    }

    // Safe branched non-shell variables (reusing the same variable name `shell` in a sibling method).
    [HttpGet("safe-branched")]
    public IActionResult SafeBranchedNonShells(string host, bool win)
    {
        string shell;
        if (win)
        {
            shell = "ping.exe";
        }
        else
        {
            shell = "/usr/bin/ping";
        }
        var p1 = new Process();
        p1.StartInfo.FileName = shell;
        // ok: csharp.command-injection
        p1.StartInfo.Arguments = "-c 1 " + host;
        var psi1 = new ProcessStartInfo();
        psi1.FileName = shell;
        // ok: csharp.command-injection
        psi1.Arguments = "-c 1 " + host;
        // ok: csharp.command-injection
        Process.Start(shell, "-c 1 " + host);
        // ok: csharp.command-injection
        System.Diagnostics.Process.Start(shell, "-c 1 " + host);
        // ok: csharp.command-injection
        var psi2 = new ProcessStartInfo(shell, "-c 1 " + host);
        // ok: csharp.command-injection
        var psi3 = new ProcessStartInfo(shell) { Arguments = "-c 1 " + host };
        var psi4 = new ProcessStartInfo
        {
            FileName = shell,
            // ok: csharp.command-injection
            Arguments = "-c 1 " + host,
        };
        var psi5 = new ProcessStartInfo
        {
            // ok: csharp.command-injection
            Arguments = "-c 1 " + host,
            FileName = shell,
        };
        var p2 = new Process
        {
            StartInfo =
            {
                FileName = shell,
                // ok: csharp.command-injection
                Arguments = "-c 1 " + host,
            },
        };
        var p3 = new Process
        {
            StartInfo =
            {
                // ok: csharp.command-injection
                Arguments = "-c 1 " + host,
                FileName = shell,
            },
        };
        // ok: csharp.command-injection
        Process.Start(shell, new[] { "-c", host });
        // ok: csharp.command-injection
        Process.Start(shell, new string[] { "-c", host });
        // ok: csharp.command-injection
        Process.Start(shell, new List<string> { "-c", host });
        // ok: csharp.command-injection
        var av1 = new ProcessStartInfo(shell, new[] { "-c", host });
        // ok: csharp.command-injection
        var av2 = new ProcessStartInfo(shell, new string[] { "-c", host });
        // ok: csharp.command-injection
        var av3 = new ProcessStartInfo(shell, new List<string> { "-c", host });
        // ok: csharp.command-injection
        var av4 = new ProcessStartInfo(shell) { ArgumentList = { "-c", host } };
        // ok: csharp.command-injection
        var av5 = new ProcessStartInfo { FileName = shell, ArgumentList = { "-c", host } };
        // ok: csharp.command-injection
        var av6 = new ProcessStartInfo { ArgumentList = { "-c", host }, FileName = shell };
        var av7 = new ProcessStartInfo(shell);
        av7.ArgumentList.Add("-c");
        // ok: csharp.command-injection
        av7.ArgumentList.Add(host);

        // Ternary with a shell name only in the condition (in a local and in place), or two non-shells.
        var condOnly = _mode == "sh" ? "ping.exe" : "/usr/bin/ping";
        // ok: csharp.command-injection
        Process.Start(condOnly, "-c 1 " + host);
        // ok: csharp.command-injection
        Process.Start(_mode == "sh" ? "ping.exe" : "/usr/bin/ping", "-c 1 " + host);
        // ok: csharp.command-injection
        Process.Start(win ? "ping.exe" : "/usr/bin/ping", "-c 1 " + host);

        // Branched shell running a fixed script (no command switch), sanitized count, and look-alike.
        string realShell;
        if (win) realShell = "pwsh"; else realShell = "/bin/bash";
        // ok: csharp.command-injection
        Process.Start(realShell, "/opt/tools/check.sh " + host);
        // ok: csharp.command-injection
        Process.Start(realShell, "-c \"echo " + int.Parse(host) + "\"");
        var lookAlike = new TaskOptions { FileName = realShell, Arguments = "-c " + host };
        // ok: csharp.command-injection
        lookAlike.Arguments = "-c " + host;
        return Ok(psi2.FileName + psi3.FileName + psi4.FileName + psi5.FileName + p2.StartInfo.FileName + p3.StartInfo.FileName + av1.FileName + av2.FileName + av3.FileName + av4.FileName + av5.FileName + av6.FileName);
    }

    // Known limit: a shell name chosen by a switch expression is not recognised.
    [HttpGet("switch-expr-limit")]
    public IActionResult SwitchExpressionLimit(string host, int osKind)
    {
        var shell = osKind switch { 1 => "cmd.exe", _ => "/bin/sh" };
        // todoruleid: csharp.command-injection
        Process.Start(shell, "/c " + host);
        return Ok();
    }
}

public static class ShellNameVariableEndpoints
{
    public static IEndpointRouteBuilder MapShellVarEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapGet("/shell-var/ping", (string host) =>
        {
            string shell;
            if (OperatingSystem.IsWindows())
                shell = "cmd.exe";
            else
                shell = "/bin/bash";
            var proc = new Process();
            proc.StartInfo.FileName = shell;
            // ruleid: csharp.command-injection
            proc.StartInfo.Arguments = OperatingSystem.IsWindows() ? "/c ping -n 1 " + host : "-c \"ping -c 1 " + host + "\"";
            return Results.Ok();
        });
        return routes;
    }
}

public class ShellNameVariableService
{
    public void Run(string host, bool win)
    {
        string shell;
        if (win) shell = "cmd.exe"; else shell = "/bin/sh";
        var proc = new Process();
        proc.StartInfo.FileName = shell;
        // ok: csharp.command-injection
        proc.StartInfo.Arguments = "-c \"" + host + "\"";
    }
}

[ApiController]
[Route("api/shell-stdin")]
public class ShellStdinController : ControllerBase
{
    // Direct StandardInput Write* methods (plain, null-forgiving, null-conditional) and local StreamWriter forms.
    [HttpPost("write-forms")]
    public async Task<IActionResult> WriteForms([FromForm] string cmd)
    {
        var p1 = new Process();
        p1.StartInfo.FileName = "cmd.exe";
        p1.StartInfo.RedirectStandardInput = true;
        p1.Start();
        // ruleid: csharp.command-injection
        p1.StandardInput.Write(cmd);

        var p2 = new Process();
        p2.StartInfo.FileName = "sh";
        p2.StartInfo.RedirectStandardInput = true;
        p2.Start();
        // ruleid: csharp.command-injection
        p2.StandardInput.WriteLine("nslookup " + cmd);

        var p3 = new Process();
        p3.StartInfo.FileName = "bash";
        p3.StartInfo.RedirectStandardInput = true;
        p3.Start();
        // ruleid: csharp.command-injection
        await p3.StandardInput.WriteAsync(cmd);

        var p4 = new Process();
        p4.StartInfo.FileName = "pwsh";
        p4.StartInfo.RedirectStandardInput = true;
        p4.Start();
        // ruleid: csharp.command-injection
        await p4.StandardInput.WriteLineAsync(cmd);

        using var b1 = Process.Start("bash");
        // ruleid: csharp.command-injection
        b1!.StandardInput.Write(cmd);
        using var b2 = Process.Start("sh");
        // ruleid: csharp.command-injection
        b2!.StandardInput.WriteLine(cmd);
        using var b3 = Process.Start("cmd.exe");
        // ruleid: csharp.command-injection
        await b3!.StandardInput.WriteAsync(cmd);
        using var b4 = Process.Start("pwsh");
        // ruleid: csharp.command-injection
        await b4!.StandardInput.WriteLineAsync(cmd);

        using var q1 = Process.Start("bash");
        // ruleid: csharp.command-injection
        q1?.StandardInput.Write(cmd);
        using var q2 = Process.Start("sh");
        // ruleid: csharp.command-injection
        q2?.StandardInput.WriteLine(cmd);
        using var q3 = Process.Start("cmd.exe");
        // ruleid: csharp.command-injection
        _ = q3?.StandardInput.WriteAsync(cmd);
        using var q4 = Process.Start("pwsh");
        // ruleid: csharp.command-injection
        _ = q4?.StandardInput.WriteLineAsync(cmd);

        // Local StreamWriter variables bound to Process.StandardInput.
        var w1 = new Process();
        w1.StartInfo.FileName = "cmd";
        w1.StartInfo.RedirectStandardInput = true;
        w1.Start();
        var sw1 = w1.StandardInput;
        // ruleid: csharp.command-injection
        sw1.Write(cmd);

        var w2 = new Process();
        w2.StartInfo.FileName = "sh";
        w2.StartInfo.RedirectStandardInput = true;
        w2.Start();
        using var sw2 = w2.StandardInput;
        // ruleid: csharp.command-injection
        sw2.WriteLine(cmd);

        var w3 = new Process();
        w3.StartInfo.FileName = "bash";
        w3.StartInfo.RedirectStandardInput = true;
        w3.Start();
        StreamWriter sw3 = w3.StandardInput;
        // ruleid: csharp.command-injection
        await sw3.WriteAsync(cmd);

        var w4 = new Process();
        w4.StartInfo.FileName = "pwsh";
        w4.StartInfo.RedirectStandardInput = true;
        w4.Start();
        using (var sw4 = w4.StandardInput)
        {
            // ruleid: csharp.command-injection
            await sw4.WriteLineAsync(cmd);
        }

        var w5 = new Process();
        w5.StartInfo.FileName = "/bin/sh";
        w5.StartInfo.RedirectStandardInput = true;
        w5.Start();
        using (StreamWriter sw5 = w5.StandardInput)
        {
            // ruleid: csharp.command-injection
            sw5.WriteLine(cmd);
        }

        using var w6 = Process.Start("bash");
        using var sw6 = w6!.StandardInput;
        // ruleid: csharp.command-injection
        sw6.WriteLine(cmd);

        using var w7 = Process.Start("sh");
        using (var sw7 = w7!.StandardInput)
        {
            // ruleid: csharp.command-injection
            sw7.WriteLine(cmd);
        }

        return Ok();
    }

    // Process-creation shapes for shell stdin.
    [HttpPost("process-shapes")]
    public IActionResult ProcessShapes([FromBody] string line)
    {
        var p1 = new Process { StartInfo = new ProcessStartInfo { FileName = "bash", RedirectStandardInput = true } };
        p1.Start();
        // ruleid: csharp.command-injection
        p1.StandardInput.WriteLine(line);

        var p2 = new Process { StartInfo = new ProcessStartInfo("cmd.exe") { RedirectStandardInput = true } };
        p2.Start();
        // ruleid: csharp.command-injection
        p2.StandardInput.WriteLine(line);

        var p3 = new Process { StartInfo = { FileName = "/bin/sh", RedirectStandardInput = true } };
        p3.Start();
        // ruleid: csharp.command-injection
        p3.StandardInput.WriteLine(line);

        var psi4 = new ProcessStartInfo("pwsh") { RedirectStandardInput = true };
        var p4 = new Process();
        p4.StartInfo = psi4;
        p4.Start();
        // ruleid: csharp.command-injection
        p4.StandardInput.WriteLine(line);

        var psi5 = new ProcessStartInfo { FileName = "/usr/bin/bash", RedirectStandardInput = true };
        using var p5 = new Process { StartInfo = psi5 };
        p5.Start();
        // ruleid: csharp.command-injection
        p5.StandardInput.WriteLine(line);

        var psi6 = new ProcessStartInfo();
        psi6.FileName = "cmd";
        psi6.RedirectStandardInput = true;
        var p6 = Process.Start(psi6);
        // ruleid: csharp.command-injection
        p6!.StandardInput.WriteLine(line);

        ProcessStartInfo psi7;
        psi7 = new ProcessStartInfo("sh") { RedirectStandardInput = true };
        var p7 = Process.Start(psi7);
        // ruleid: csharp.command-injection
        p7!.StandardInput.WriteLine(line);

        using var p8 = Process.Start(new ProcessStartInfo("powershell.exe") { RedirectStandardInput = true });
        // ruleid: csharp.command-injection
        p8!.StandardInput.WriteLine(line);

        using var p9 = Process.Start(new ProcessStartInfo { FileName = "cmd.exe", RedirectStandardInput = true });
        // ruleid: csharp.command-injection
        p9!.StandardInput.WriteLine(line);

        Process? p10 = Process.Start("bash");
        // ruleid: csharp.command-injection
        p10!.StandardInput.WriteLine(line);

        Process? p11;
        p11 = Process.Start("sh");
        // ruleid: csharp.command-injection
        p11!.StandardInput.WriteLine(line);

        using (var p12 = Process.Start("bash"))
        {
            // ruleid: csharp.command-injection
            p12!.StandardInput.WriteLine(line);
        }

        using var p13 = System.Diagnostics.Process.Start("sh");
        // ruleid: csharp.command-injection
        p13!.StandardInput.WriteLine(line);

        using var p14 = Process.Start("bash", "-i");
        // ruleid: csharp.command-injection
        p14!.StandardInput.WriteLine(line);

        using var p15 = System.Diagnostics.Process.Start("bash", "--norc");
        // ruleid: csharp.command-injection
        p15!.StandardInput.WriteLine(line);

        // Ternary and branched shell variables feeding stdin (one per shell family).
        var psi16 = new ProcessStartInfo
        {
            FileName = RuntimeInformation.IsOSPlatform(OSPlatform.Windows) ? "cmd.exe" : "sort",
            RedirectStandardInput = true,
            UseShellExecute = false,
        };
        using var p16 = new Process { StartInfo = psi16 };
        p16.Start();
        // ruleid: csharp.command-injection
        p16.StandardInput.WriteLine("ping -c 1 " + line);

        var p16a = new Process();
        p16a.StartInfo.FileName = OperatingSystem.IsWindows() ? "cmd.exe" : "sort";
        p16a.Start();
        // ruleid: csharp.command-injection
        p16a.StandardInput.WriteLine(line);

        var p16b = new Process();
        p16b.StartInfo.FileName = OperatingSystem.IsWindows() ? "sort" : "pwsh";
        p16b.Start();
        // ruleid: csharp.command-injection
        p16b.StandardInput.WriteLine(line);

        var p16c = new Process();
        p16c.StartInfo.FileName = OperatingSystem.IsWindows() ? "sort" : "/bin/sh";
        p16c.Start();
        // ruleid: csharp.command-injection
        p16c.StandardInput.WriteLine(line);

        string cmdVar;
        if (OperatingSystem.IsWindows()) cmdVar = "cmd.exe";
        else cmdVar = "sort";
        var p17a = new Process();
        p17a.StartInfo.FileName = cmdVar;
        p17a.Start();
        // ruleid: csharp.command-injection
        p17a.StandardInput.WriteLine(line);

        string pwshVar;
        if (OperatingSystem.IsWindows()) pwshVar = "powershell";
        else pwshVar = "sort";
        var p17b = new Process();
        p17b.StartInfo.FileName = pwshVar;
        p17b.Start();
        // ruleid: csharp.command-injection
        p17b.StandardInput.WriteLine(line);

        string shVar;
        if (OperatingSystem.IsWindows()) shVar = "sort";
        else shVar = "sh";
        var p17c = new Process();
        p17c.StartInfo.FileName = shVar;
        p17c.Start();
        // ruleid: csharp.command-injection
        p17c.StandardInput.WriteLine(line);

        return Ok();
    }

    // Shell argument semantics: arguments that still leave the shell reading commands from stdin.
    [HttpPost("stdin-args-unsafe")]
    public IActionResult StdinArgsUnsafe([FromForm] string line)
    {
        var c1 = new Process();
        c1.StartInfo.FileName = "cmd";
        c1.StartInfo.Arguments = "/k title agent";
        c1.Start();
        // ruleid: csharp.command-injection
        c1.StandardInput.WriteLine(line);

        var c2 = new Process();
        c2.StartInfo.FileName = "cmd.exe";
        c2.StartInfo.Arguments = "";
        c2.Start();
        // ruleid: csharp.command-injection
        c2.StandardInput.WriteLine(line);

        var ps1 = new Process();
        ps1.StartInfo.FileName = "pwsh";
        ps1.StartInfo.Arguments = "-NoLogo -NoProfile -Command -";
        ps1.Start();
        // ruleid: csharp.command-injection
        ps1.StandardInput.WriteLine(line);

        var ps2 = new Process();
        ps2.StartInfo.FileName = "powershell";
        ps2.StartInfo.Arguments = "-ExecutionPolicy RemoteSigned -WindowStyle Hidden -File -";
        ps2.Start();
        // ruleid: csharp.command-injection
        ps2.StandardInput.WriteLine(line);

        var ps3 = new Process();
        ps3.StartInfo.FileName = "pwsh";
        ps3.StartInfo.Arguments = "-NoExit -Command Set-Location /srv";
        ps3.Start();
        // ruleid: csharp.command-injection
        ps3.StandardInput.WriteLine(line);

        var ps4 = new Process();
        ps4.StartInfo.FileName = "powershell.exe";
        ps4.StartInfo.Arguments = "-NoLogo -PSConsoleFile agent.psc1";
        ps4.Start();
        // ruleid: csharp.command-injection
        ps4.StandardInput.WriteLine(line);

        var ps5 = new Process();
        ps5.StartInfo.FileName = "powershell.exe";
        ps5.StartInfo.Arguments = "-EncodedArguments YQBnAGUAbgB0AA==";
        ps5.Start();
        // ruleid: csharp.command-injection
        ps5.StandardInput.WriteLine(line);

        var ps6 = new Process();
        ps6.StartInfo.FileName = "pwsh";
        ps6.StartInfo.Arguments = "-nop -execution RemoteSigned -windows Minimized";
        ps6.Start();
        // ruleid: csharp.command-injection
        ps6.StandardInput.WriteLine(line);

        var ps7 = new Process();
        ps7.StartInfo.FileName = "pwsh";
        ps7.StartInfo.Arguments = "-WorkingDirectory \"C:/Agent Jobs/build 7\" -NoProfile";
        ps7.Start();
        // ruleid: csharp.command-injection
        ps7.StandardInput.WriteLine(line);

        var ps8 = new Process();
        ps8.StartInfo.FileName = "powershell";
        ps8.StartInfo.Arguments = "/NoLogo /NoProfile /InputFormat Text";
        ps8.Start();
        // ruleid: csharp.command-injection
        ps8.StandardInput.WriteLine(line);

        var sh1 = new Process();
        sh1.StartInfo.FileName = "bash";
        sh1.StartInfo.Arguments = "-o errexit -s ready";
        sh1.Start();
        // ruleid: csharp.command-injection
        sh1.StandardInput.WriteLine(line);

        var sh2 = new Process();
        sh2.StartInfo.FileName = "/bin/bash";
        sh2.StartInfo.Arguments = "--norc -o pipefail";
        sh2.Start();
        // ruleid: csharp.command-injection
        sh2.StandardInput.WriteLine(line);

        var sh3 = new Process();
        sh3.StartInfo.FileName = "bash";
        sh3.StartInfo.Arguments = "--rcfile /etc/agent.rc";
        sh3.Start();
        // ruleid: csharp.command-injection
        sh3.StandardInput.WriteLine(line);

        var sh4 = new Process();
        sh4.StartInfo.FileName = "bash";
        sh4.StartInfo.Arguments = "--init-file /etc/init.sh";
        sh4.Start();
        // ruleid: csharp.command-injection
        sh4.StandardInput.WriteLine(line);

        var sh5 = new Process();
        sh5.StartInfo.FileName = @"D:\Tools\Git\bin\BASH.EXE";
        sh5.Start();
        // ruleid: csharp.command-injection
        sh5.StandardInput.WriteLine(line);

        return Ok();
    }

    // Safe stdin: shells running a fixed command/script, non-shell programs, constants, sanitized data, unrelated writers.
    [HttpPost("stdin-safe")]
    public IActionResult StdinSafe([FromForm] string line, string count, bool win)
    {
        // cmd /c executes one command and exits (does not read stdin as commands).
        var c1 = new Process();
        c1.StartInfo.FileName = "cmd.exe";
        c1.StartInfo.Arguments = "/c more > notes.txt";
        c1.Start();
        // ok: csharp.command-injection
        c1.StandardInput.WriteLine(line);

        var psiC2 = new ProcessStartInfo("cmd.exe", "/c dir") { RedirectStandardInput = true };
        var c2 = Process.Start(psiC2);
        // ok: csharp.command-injection
        c2!.StandardInput.WriteLine(line);

        var c3 = Process.Start("cmd.exe", "/C sort");
        // ok: csharp.command-injection
        c3!.StandardInput.WriteLine(line);

        var c4 = new Process { StartInfo = new ProcessStartInfo { FileName = "cmd", Arguments = "/c findstr foo", RedirectStandardInput = true } };
        c4.Start();
        // ok: csharp.command-injection
        c4.StandardInput.WriteLine(line);

        var c5 = new Process { StartInfo = { FileName = "cmd", Arguments = "/c more", RedirectStandardInput = true } };
        c5.Start();
        // ok: csharp.command-injection
        c5.StandardInput.WriteLine(line);

        var psiC6 = new ProcessStartInfo("cmd.exe") { RedirectStandardInput = true };
        psiC6.Arguments = "/c type nul";
        var c6 = new Process { StartInfo = psiC6 };
        c6.Start();
        // ok: csharp.command-injection
        c6.StandardInput.WriteLine(line);

        var c7 = new Process { StartInfo = new ProcessStartInfo("cmd.exe", "/c dir") { RedirectStandardInput = true } };
        c7.Start();
        // ok: csharp.command-injection
        c7.StandardInput.WriteLine(line);

        using var c8 = Process.Start(new ProcessStartInfo("cmd.exe", "/c dir") { RedirectStandardInput = true });
        // ok: csharp.command-injection
        c8!.StandardInput.WriteLine(line);

        using var c9 = Process.Start(new ProcessStartInfo("cmd.exe") { Arguments = "/c dir", RedirectStandardInput = true });
        // ok: csharp.command-injection
        c9!.StandardInput.WriteLine(line);

        var psiC10 = new ProcessStartInfo("cmd.exe") { RedirectStandardInput = true };
        var c10 = new Process { StartInfo = psiC10 };
        c10.StartInfo.Arguments = "/c dir";
        c10.Start();
        // ok: csharp.command-injection
        c10.StandardInput.WriteLine(line);

        string safeCmdVar;
        if (win) safeCmdVar = "cmd.exe"; else safeCmdVar = "sort";
        var c11 = new Process();
        c11.StartInfo.FileName = safeCmdVar;
        c11.StartInfo.Arguments = "/c dir";
        c11.Start();
        // ok: csharp.command-injection
        c11.StandardInput.WriteLine(line);

        // PowerShell with fixed -Command / -File / -EncodedCommand / script file (no -NoExit).
        var ps1 = new Process();
        ps1.StartInfo.FileName = "pwsh";
        ps1.StartInfo.Arguments = "-NonInteractive -Command Out-File notes.txt";
        ps1.Start();
        // ok: csharp.command-injection
        ps1.StandardInput.WriteLine(line);

        var ps2 = new Process();
        ps2.StartInfo.FileName = "powershell.exe";
        ps2.StartInfo.Arguments = "/NoProfile /Command Get-ChildItem";
        ps2.Start();
        // ok: csharp.command-injection
        ps2.StandardInput.WriteLine(line);

        var ps3 = new Process();
        ps3.StartInfo.FileName = "powershell";
        ps3.StartInfo.Arguments = "-ExecutionPolicy Bypass ./collect.ps1";
        ps3.Start();
        // ok: csharp.command-injection
        ps3.StandardInput.WriteLine(line);

        var ps4 = new Process();
        ps4.StartInfo.FileName = "pwsh";
        ps4.StartInfo.Arguments = "-NoProfile \"C:/Agent Jobs/collect.ps1\"";
        ps4.Start();
        // ok: csharp.command-injection
        ps4.StandardInput.WriteLine(line);

        var ps5 = new Process();
        ps5.StartInfo.FileName = "pwsh";
        ps5.StartInfo.Arguments = "/opt/agent/collect.ps1 -Verbose";
        ps5.Start();
        // ok: csharp.command-injection
        ps5.StandardInput.WriteLine(line);

        var ps6 = new Process();
        ps6.StartInfo.FileName = "pwsh";
        ps6.StartInfo.Arguments = "-EncodedCommand SQBFAFgA";
        ps6.Start();
        // ok: csharp.command-injection
        ps6.StandardInput.WriteLine(line);

        var ps7 = new Process();
        ps7.StartInfo.FileName = "pwsh";
        ps7.StartInfo.Arguments = "-NoProfile -File ./report.ps1";
        ps7.Start();
        // ok: csharp.command-injection
        ps7.StandardInput.WriteLine(line);

        var psiPs8 = new ProcessStartInfo("pwsh", "-Command Get-Date") { RedirectStandardInput = true };
        var ps8 = Process.Start(psiPs8);
        // ok: csharp.command-injection
        ps8!.StandardInput.WriteLine(line);

        var psiPs9 = new ProcessStartInfo("pwsh") { RedirectStandardInput = true };
        var ps9 = new Process { StartInfo = psiPs9 };
        ps9.StartInfo.Arguments = "-Command Get-Date";
        ps9.Start();
        // ok: csharp.command-injection
        ps9.StandardInput.WriteLine(line);

        string safePwshVar;
        if (win) safePwshVar = "pwsh"; else safePwshVar = "sort";
        var ps10 = new Process();
        ps10.StartInfo.FileName = safePwshVar;
        ps10.StartInfo.Arguments = "-Command Get-Date";
        ps10.Start();
        // ok: csharp.command-injection
        ps10.StandardInput.WriteLine(line);

        // sh/bash with -c (including bundled) or script operand (no -s).
        var sh1 = Process.Start("bash", "-c \"gzip > /var/archive/note.gz\"");
        // ok: csharp.command-injection
        sh1!.StandardInput.WriteLine(line);

        var sh2 = new Process();
        sh2.StartInfo.FileName = "bash";
        sh2.StartInfo.Arguments = "-eu -c 'tee -a /var/log/agent.log'";
        sh2.Start();
        // ok: csharp.command-injection
        sh2.StandardInput.WriteLine(line);

        var sh3 = new Process();
        sh3.StartInfo.FileName = @"C:\Program Files\Git\usr\bin\sh.exe";
        sh3.StartInfo.Arguments = "-ec \"cat > out.txt\"";
        sh3.Start();
        // ok: csharp.command-injection
        sh3.StandardInput.WriteLine(line);

        var sh4 = new Process();
        sh4.StartInfo.FileName = "sh";
        sh4.StartInfo.Arguments = "-x ./collect.sh";
        sh4.Start();
        // ok: csharp.command-injection
        sh4.StandardInput.WriteLine(line);

        var sh5 = new Process();
        sh5.StartInfo.FileName = "bash";
        sh5.StartInfo.Arguments = "-o errexit /opt/agent/run.sh";
        sh5.Start();
        // ok: csharp.command-injection
        sh5.StandardInput.WriteLine(line);

        var psiSh6 = new ProcessStartInfo("bash") { Arguments = "-c \"cat > out.txt\"", RedirectStandardInput = true };
        var sh6 = new Process { StartInfo = psiSh6 };
        sh6.Start();
        // ok: csharp.command-injection
        sh6.StandardInput.WriteLine(line);

        var psiSh7 = new ProcessStartInfo("bash") { RedirectStandardInput = true };
        var sh7 = new Process { StartInfo = psiSh7 };
        sh7.StartInfo.Arguments = "-c \"cat > out.txt\"";
        sh7.Start();
        // ok: csharp.command-injection
        sh7.StandardInput.WriteLine(line);

        string safeShVar;
        if (win) safeShVar = "sort"; else safeShVar = "bash";
        var sh8 = new Process();
        sh8.StartInfo.FileName = safeShVar;
        sh8.StartInfo.Arguments = "-c \"cat > out.txt\"";
        sh8.Start();
        // ok: csharp.command-injection
        sh8.StandardInput.WriteLine(line);

        // Non-shell ProcessStartInfo whose other property happens to hold a shell-like string.
        using var nsSub = Process.Start(new ProcessStartInfo("git") { WorkingDirectory = "/bin/sh", RedirectStandardInput = true });
        // ok: csharp.command-injection
        nsSub!.StandardInput.WriteLine(line);

        // Non-shell programs read stdin as data, never as commands.
        var ns1 = new Process();
        ns1.StartInfo.FileName = "grep";
        ns1.StartInfo.Arguments = "error";
        ns1.StartInfo.RedirectStandardInput = true;
        ns1.Start();
        // ok: csharp.command-injection
        ns1.StandardInput.WriteLine(line);

        var psiNs2 = new ProcessStartInfo("sort") { RedirectStandardInput = true };
        var ns2 = new Process { StartInfo = psiNs2 };
        ns2.Start();
        // ok: csharp.command-injection
        ns2.StandardInput.WriteLine(line);

        using var ns3 = Process.Start("cat");
        // ok: csharp.command-injection
        ns3!.StandardInput.WriteLine(line);

        var ns4 = new Process();
        ns4.StartInfo.FileName = "git";
        ns4.StartInfo.Arguments = "hash-object --stdin";
        ns4.Start();
        using var swNs4 = ns4.StandardInput;
        // ok: csharp.command-injection
        swNs4.WriteLine(line);

        string tool;
        if (win) tool = "sort.exe"; else tool = "/usr/bin/sort";
        var ns5 = new Process();
        ns5.StartInfo.FileName = tool;
        ns5.Start();
        // ok: csharp.command-injection
        ns5.StandardInput.WriteLine(line);

        // Constant and sanitized input to a shell's stdin.
        var safeSh = new Process();
        safeSh.StartInfo.FileName = "bash";
        safeSh.Start();
        // ok: csharp.command-injection
        safeSh.StandardInput.WriteLine("exit");
        // ok: csharp.command-injection
        safeSh.StandardInput.WriteLine("echo " + int.Parse(count));

        // Unrelated StreamWriter (not Process.StandardInput).
        using var plainWriter = new StreamWriter(Stream.Null);
        // ok: csharp.command-injection
        plainWriter.WriteLine(line);

        // Known limit: safe shell Arguments held in a variable are not evaluated by OpenGrep's
        // stdin-suppression regex (the Roslyn engine resolves the constant and stays quiet).
        var safeArgs = "/c more > notes.txt";
        var varArgsProc = new Process();
        varArgsProc.StartInfo.FileName = "cmd.exe";
        varArgsProc.StartInfo.Arguments = safeArgs;
        varArgsProc.Start();
        // todook: csharp.command-injection
        varArgsProc.StandardInput.WriteLine(line);

        return Ok();
    }
}

public static class ShellStdinEndpoints
{
    public static IEndpointRouteBuilder MapShellStdinEndpoints(this IEndpointRouteBuilder routes)
    {
        routes.MapPost("/shell-stdin/exec", async (string host) =>
        {
            var info = new ProcessStartInfo("sh") { RedirectStandardInput = true, UseShellExecute = false };
            using var proc = new Process { StartInfo = info };
            proc.Start();
            // ruleid: csharp.command-injection
            await proc.StandardInput.WriteLineAsync("nslookup " + host);
            return Results.Ok();
        });
        return routes;
    }
}

public class ShellStdinService
{
    public void Feed(string line)
    {
        var proc = new Process();
        proc.StartInfo.FileName = "bash";
        proc.Start();
        // ok: csharp.command-injection
        proc.StandardInput.WriteLine(line);
    }
}

public sealed class ShellChoiceConfig
{
    public bool IsWin { get; init; }
    public int[]? Flags { get; init; }
}

[ApiController]
[Route("api/shell-fixes")]
public class ShellReviewFixesController : ControllerBase
{
    private const string CmdConst = "cmd.exe";
    private const string PwshConst = "pwsh";
    private const string ShConst = "/bin/sh";
    private readonly string? _configured;
    private readonly Dictionary<string, string> _tools = new();

    public ShellReviewFixesController(string? configured = null) => _configured = configured;

    private static string GetMode(string a) => a;
    private static string ChooseTool(string mode, string fallback) => "ping.exe";
    private static string GetFallback(string candidate) => "ping.exe";

    // Finding 1: nested calls/indexers containing shell ternaries stay safe; top-level ?. and ?? match.
    [HttpGet("nested-ternary")]
    public IActionResult NestedTernary(string host, string a, bool win, bool mac, [FromServices] ShellChoiceConfig? cfg)
    {
        // ok: csharp.command-injection
        Process.Start(ChooseTool(GetMode(a), win ? "cmd.exe" : "ping.exe"), "-c 1 " + host);
        // ok: csharp.command-injection
        Process.Start(_tools[win ? "cmd.exe" : "ping.exe"], "-c 1 " + host);
        // ok: csharp.command-injection
        Process.Start(GetFallback(_configured ?? "/bin/sh"), "-c 1 " + host);
        // ok: csharp.command-injection
        Process.Start(win ? ChooseTool(a, mac ? "cmd.exe" : "ping.exe") : "dig", "-c 1 " + host);

        var nestedVar = ChooseTool(GetMode(a), win ? "cmd.exe" : "ping.exe");
        // ok: csharp.command-injection
        Process.Start(nestedVar, "-c 1 " + host);
        var idxVar = _tools[win ? "cmd.exe" : "ping.exe"];
        // ok: csharp.command-injection
        Process.Start(idxVar, "-c 1 " + host);

        var pNested = new Process();
        pNested.StartInfo.FileName = ChooseTool(GetMode(a), win ? "cmd.exe" : "sort");
        pNested.Start();
        // ok: csharp.command-injection
        pNested.StandardInput.WriteLine(host);

        // ruleid: csharp.command-injection
        Process.Start(cfg?.IsWin == true ? "cmd.exe" : "ping.exe", "/c " + host);
        // ruleid: csharp.command-injection
        Process.Start(cfg?.Flags?[0] == 1 ? @"C:\Windows\System32\cmd.exe" : "ping.exe", "/c " + host);

        var pCoalCmd = new Process();
        pCoalCmd.StartInfo.FileName = _configured ?? "cmd.exe";
        pCoalCmd.Start();
        // ruleid: csharp.command-injection
        pCoalCmd.StandardInput.WriteLine(host);

        var pCoalPwsh = new Process();
        pCoalPwsh.StartInfo.FileName = _configured ?? "pwsh";
        pCoalPwsh.Start();
        // ruleid: csharp.command-injection
        pCoalPwsh.StandardInput.WriteLine(host);

        var pCoalSh = new Process();
        pCoalSh.StartInfo.FileName = _configured ?? "/bin/sh";
        pCoalSh.Start();
        // ruleid: csharp.command-injection
        pCoalSh.StandardInput.WriteLine(host);

        return Ok();
    }

    // Finding 2: use-before-reassignment and unconditional non-shell overwrite stay safe;
    // shell assignments after a bare non-shell assignment and all branch shapes still report.
    [HttpPost("order-and-overwrite")]
    public IActionResult OrderAndOverwrite([FromForm] string host, bool win, bool mac, int kind)
    {
        var tool1 = "ping.exe";
        // ok: csharp.command-injection
        Process.Start(tool1, "-c 1 " + host);
        tool1 = "/bin/sh";

        var tool2 = "sort";
        var pBefore = new Process();
        pBefore.StartInfo.FileName = tool2;
        pBefore.Start();
        // ok: csharp.command-injection
        pBefore.StandardInput.WriteLine(host);
        tool2 = "cmd.exe";
        var pAfter = new Process();
        pAfter.StartInfo.FileName = tool2;
        pAfter.Start();
        // ruleid: csharp.command-injection
        pAfter.StandardInput.WriteLine(host);

        string o1;
        if (win) o1 = "cmd.exe";
        else o1 = "/bin/sh";
        o1 = "ping.exe";
        // ok: csharp.command-injection
        Process.Start(o1, "-c 1 " + host);

        string o2 = "ping.exe";
        if (win) o2 = "cmd.exe";
        o2 = "ping.exe";
        var psiO2 = new ProcessStartInfo(o2);
        // ok: csharp.command-injection
        psiO2.Arguments = "/c " + host;

        string o3 = "ping.exe";
        if (win) o3 = "/bin/sh";
        o3 = "ping.exe";
        // ok: csharp.command-injection
        Process.Start(o3, new[] { "-c", host });

        string o4 = "ping.exe";
        if (win) o4 = "cmd.exe";
        o4 = "ping.exe";
        // ok: csharp.command-injection
        Process.Start(o4, new[] { "/c", host });

        string o5 = "ping.exe";
        if (win) o5 = "/bin/sh";
        o5 = "ping.exe";
        var lpsiO5 = new ProcessStartInfo(o5);
        lpsiO5.ArgumentList.Add("-c");
        // ok: csharp.command-injection
        lpsiO5.ArgumentList.Add(host);

        string o6 = "sort";
        if (win) o6 = "cmd.exe";
        o6 = "sort";
        var pO6 = new Process();
        pO6.StartInfo.FileName = o6;
        pO6.Start();
        // ok: csharp.command-injection
        pO6.StandardInput.WriteLine(host);

        string o7 = "sort";
        if (win) o7 = "cmd.exe";
        o7 = "sort";
        var psiO7 = new ProcessStartInfo(o7) { RedirectStandardInput = true };
        var pO7 = new Process { StartInfo = psiO7 };
        pO7.Start();
        // ok: csharp.command-injection
        pO7.StandardInput.WriteLine(host);

        string o8 = "sort";
        if (win) o8 = "pwsh";
        o8 = "sort";
        var pO8 = new Process();
        pO8.StartInfo.FileName = o8;
        pO8.Start();
        // ok: csharp.command-injection
        pO8.StandardInput.WriteLine(host);

        string o9 = "sort";
        if (win) o9 = "pwsh";
        o9 = "sort";
        var psiO9 = new ProcessStartInfo(o9) { RedirectStandardInput = true };
        var pO9 = new Process { StartInfo = psiO9 };
        pO9.Start();
        // ok: csharp.command-injection
        pO9.StandardInput.WriteLine(host);

        string o10 = "sort";
        if (win) o10 = "bash";
        o10 = "sort";
        var pO10 = new Process();
        pO10.StartInfo.FileName = o10;
        pO10.Start();
        // ok: csharp.command-injection
        pO10.StandardInput.WriteLine(host);

        string o11 = "sort";
        if (win) o11 = "bash";
        o11 = "sort";
        var psiO11 = new ProcessStartInfo(o11) { RedirectStandardInput = true };
        var pO11 = new Process { StartInfo = psiO11 };
        pO11.Start();
        // ok: csharp.command-injection
        pO11.StandardInput.WriteLine(host);

        // Bare non-shell assignment followed by shell assignment/branch still reports.
        string r1;
        r1 = "ping.exe";
        r1 = "cmd.exe";
        // ruleid: csharp.command-injection
        Process.Start(r1, "/c " + host);

        string r2;
        r2 = "ping.exe";
        if (win) r2 = "cmd.exe";
        // ruleid: csharp.command-injection
        Process.Start(r2, "/c " + host);

        string r3;
        r3 = "ping.exe";
        if (win) { var _ = 1; r3 = "cmd.exe"; }
        // ruleid: csharp.command-injection
        Process.Start(r3, "/c " + host);

        string r4;
        r4 = "ping.exe";
        if (win) r4 = "dig";
        else r4 = "/bin/sh";
        // ruleid: csharp.command-injection
        Process.Start(r4, "-c \"" + host + "\"");

        string r5;
        r5 = "ping.exe";
        if (win) { r5 = "dig"; }
        else { var _ = 2; r5 = "/bin/sh"; }
        // ruleid: csharp.command-injection
        Process.Start(r5, "-c \"" + host + "\"");

        // Braced multi-statement else-if, depth-2 else after else-if, and single-arm switch case/default.
        string b1;
        if (win) { b1 = "ping.exe"; }
        else if (mac) { var _ = 3; b1 = "/bin/zsh"; }
        else { b1 = "dig"; }
        // ruleid: csharp.command-injection
        Process.Start(b1, "-c \"" + host + "\"");

        string b2;
        if (win) b2 = "ping.exe";
        else if (mac) b2 = "dig";
        else b2 = "/bin/sh";
        // ruleid: csharp.command-injection
        Process.Start(b2, "-c \"" + host + "\"");

        string b3;
        if (win) { b3 = "ping.exe"; }
        else if (mac) { b3 = "dig"; }
        else { var _ = 4; b3 = "/bin/sh"; }
        // ruleid: csharp.command-injection
        Process.Start(b3, "-c \"" + host + "\"");

        string swCase;
        switch (kind)
        {
            case 1: swCase = "cmd.exe"; break;
            default: swCase = "ping.exe"; break;
        }
        // ruleid: csharp.command-injection
        Process.Start(swCase, "/c " + host);

        string swDef;
        switch (kind)
        {
            case 1: swDef = "ping.exe"; break;
            default: swDef = "/bin/sh"; break;
        }
        // ruleid: csharp.command-injection
        Process.Start(swDef, "-c \"" + host + "\"");

        return Ok(tool1);
    }

    // Findings 3 & 4: split ProcessStartInfo declaration+assignment and verbatim "" safe args.
    [HttpPost("split-psi-and-verbatim")]
    public IActionResult SplitPsiAndVerbatim([FromForm] string line, string host)
    {
        ProcessStartInfo s1;
        s1 = new ProcessStartInfo("cmd.exe", "/c dir") { RedirectStandardInput = true };
        using var sp1 = Process.Start(s1);
        // ok: csharp.command-injection
        sp1!.StandardInput.WriteLine(line);

        ProcessStartInfo s2;
        s2 = new ProcessStartInfo("pwsh", "-Command Get-Date") { RedirectStandardInput = true };
        using var sp2 = Process.Start(s2);
        // ok: csharp.command-injection
        sp2!.StandardInput.WriteLine(line);

        ProcessStartInfo s3;
        s3 = new ProcessStartInfo("bash", "-c \"cat > out.txt\"") { RedirectStandardInput = true };
        using var sp3 = Process.Start(s3);
        // ok: csharp.command-injection
        sp3!.StandardInput.WriteLine(line);

        ProcessStartInfo s4;
        s4 = new ProcessStartInfo { FileName = "cmd.exe", Arguments = "/c dir", RedirectStandardInput = true };
        using var sp4 = Process.Start(s4);
        // ok: csharp.command-injection
        sp4!.StandardInput.WriteLine(line);

        ProcessStartInfo s5;
        s5 = new ProcessStartInfo { FileName = "cmd.exe" };
        // ruleid: csharp.command-injection
        s5.Arguments = "/c " + host;

        ProcessStartInfo s6;
        s6 = new ProcessStartInfo { FileName = "/bin/sh" };
        s6.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        s6.ArgumentList.Add(host);

        ProcessStartInfo s7;
        s7 = new ProcessStartInfo { FileName = "cmd.exe", RedirectStandardInput = true };
        using var sp7 = Process.Start(s7);
        // ruleid: csharp.command-injection
        sp7!.StandardInput.WriteLine(line);

        // Verbatim strings with doubled quotes "" in shell-stdin safe args.
        var vCmd = new Process();
        vCmd.StartInfo.FileName = "cmd.exe";
        vCmd.StartInfo.Arguments = @"/c ""echo hi""";
        vCmd.Start();
        // ok: csharp.command-injection
        vCmd.StandardInput.WriteLine(line);

        var vPwsh1 = new Process();
        vPwsh1.StartInfo.FileName = "pwsh";
        vPwsh1.StartInfo.Arguments = @"-Command ""Get-Date""";
        vPwsh1.Start();
        // ok: csharp.command-injection
        vPwsh1.StandardInput.WriteLine(line);

        var vPwsh2 = new Process();
        vPwsh2.StartInfo.FileName = "pwsh";
        vPwsh2.StartInfo.Arguments = @"-NoProfile -File ""C:\Agent Jobs\run.ps1""";
        vPwsh2.Start();
        // ok: csharp.command-injection
        vPwsh2.StandardInput.WriteLine(line);

        var vSh1 = new Process();
        vSh1.StartInfo.FileName = "bash";
        vSh1.StartInfo.Arguments = @"-c ""cat > out.txt""";
        vSh1.Start();
        // ok: csharp.command-injection
        vSh1.StandardInput.WriteLine(line);

        var vSh2 = new Process();
        vSh2.StartInfo.FileName = "sh";
        vSh2.StartInfo.Arguments = @"-x ""/opt/my script.sh""";
        vSh2.Start();
        // ok: csharp.command-injection
        vSh2.StandardInput.WriteLine(line);

        // PowerShell -co is ambiguous (not -Command), and verbatim -WorkingDirectory without script still reads stdin.
        var pCo = new Process();
        pCo.StartInfo.FileName = "pwsh";
        pCo.StartInfo.Arguments = "-co -NoProfile";
        pCo.Start();
        // ruleid: csharp.command-injection
        pCo.StandardInput.WriteLine(line);

        var pWdVerb = new Process();
        pWdVerb.StartInfo.FileName = "pwsh";
        pWdVerb.StartInfo.Arguments = @"-WorkingDirectory ""C:\Agent Jobs"" -NoProfile";
        pWdVerb.Start();
        // ruleid: csharp.command-injection
        pWdVerb.StandardInput.WriteLine(line);

        return Ok();
    }

    // Finding 5: ArgumentList ternary/coalesce, argv ternary/coalesce/local, extra stdin shapes, and const shells.
    [HttpPost("parity-shapes")]
    public IActionResult ParityShapes([FromForm] string line, string host, bool win)
    {
        var al1 = new ProcessStartInfo(win ? "cmd.exe" : "/bin/sh");
        al1.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        al1.ArgumentList.Add(host);

        var al2 = new ProcessStartInfo();
        al2.FileName = _configured ?? "/bin/sh";
        al2.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        al2.ArgumentList.Add(host);

        // ruleid: csharp.command-injection
        Process.Start(win ? "/bin/sh" : "ping.exe", new[] { "-c", host });
        // ruleid: csharp.command-injection
        Process.Start(_configured ?? "/bin/sh", new[] { "-c", host });
        var pv = win ? "/bin/sh" : "ping.exe";
        // ruleid: csharp.command-injection
        Process.Start(pv, new[] { "-c", host });

        // ruleid: csharp.command-injection
        Process.Start(win ? "cmd.exe" : "ping.exe", new[] { "/c", host });
        // ruleid: csharp.command-injection
        Process.Start(_configured ?? "pwsh", new[] { "-Command", host });
        var cv = win ? "cmd.exe" : "ping.exe";
        // ruleid: csharp.command-injection
        Process.Start(cv, new[] { "/c", host });

        // Extra stdin process-creation shapes and their safe-args counterparts.
        Process? rp1;
        rp1 = Process.Start("bash", "-s");
        // ruleid: csharp.command-injection
        rp1!.StandardInput.WriteLine(line);

        Process? rp2;
        rp2 = Process.Start(new ProcessStartInfo("bash") { RedirectStandardInput = true });
        // ruleid: csharp.command-injection
        rp2!.StandardInput.WriteLine(line);

        Process? rp3;
        rp3 = Process.Start(new ProcessStartInfo { FileName = "bash", RedirectStandardInput = true });
        // ruleid: csharp.command-injection
        rp3!.StandardInput.WriteLine(line);

        var rp4 = new Process();
        rp4.StartInfo = new ProcessStartInfo("bash") { RedirectStandardInput = true };
        rp4.Start();
        // ruleid: csharp.command-injection
        rp4.StandardInput.WriteLine(line);

        var rp5 = new Process();
        rp5.StartInfo = new ProcessStartInfo { FileName = "bash", RedirectStandardInput = true };
        rp5.Start();
        // ruleid: csharp.command-injection
        rp5.StandardInput.WriteLine(line);

        var psiUsing = new ProcessStartInfo("bash") { RedirectStandardInput = true };
        using (var pu = Process.Start(psiUsing))
        {
            // ruleid: csharp.command-injection
            pu!.StandardInput.WriteLine(line);
        }

        Process? spSafe1;
        spSafe1 = Process.Start("cmd.exe", "/c dir");
        // ok: csharp.command-injection
        spSafe1!.StandardInput.WriteLine(line);

        Process? spSafe2;
        spSafe2 = Process.Start(new ProcessStartInfo("cmd.exe", "/c dir") { RedirectStandardInput = true });
        // ok: csharp.command-injection
        spSafe2!.StandardInput.WriteLine(line);

        Process? spSafe3;
        spSafe3 = Process.Start(new ProcessStartInfo { FileName = "cmd.exe", Arguments = "/c dir", RedirectStandardInput = true });
        // ok: csharp.command-injection
        spSafe3!.StandardInput.WriteLine(line);

        var spSafe4 = new Process();
        spSafe4.StartInfo = new ProcessStartInfo("cmd.exe", "/c dir") { RedirectStandardInput = true };
        spSafe4.Start();
        // ok: csharp.command-injection
        spSafe4.StandardInput.WriteLine(line);

        var spSafe5 = new Process();
        spSafe5.StartInfo = new ProcessStartInfo { FileName = "cmd.exe", Arguments = "/c dir", RedirectStandardInput = true };
        spSafe5.Start();
        // ok: csharp.command-injection
        spSafe5.StandardInput.WriteLine(line);

        // stdin-psi-shell ternary and branched locals for cmd, pwsh, sh.
        string bCmd;
        if (win) bCmd = "cmd.exe"; else bCmd = "sort";
        var psiBCmd = new ProcessStartInfo(bCmd) { RedirectStandardInput = true };
        using var pBCmd = Process.Start(psiBCmd);
        // ruleid: csharp.command-injection
        pBCmd!.StandardInput.WriteLine(line);

        var psiTPwsh = new ProcessStartInfo(win ? "pwsh" : "sort") { RedirectStandardInput = true };
        using var pTPwsh = Process.Start(psiTPwsh);
        // ruleid: csharp.command-injection
        pTPwsh!.StandardInput.WriteLine(line);

        string bPwsh;
        if (win) bPwsh = "pwsh"; else bPwsh = "sort";
        var psiBPwsh = new ProcessStartInfo(bPwsh) { RedirectStandardInput = true };
        using var pBPwsh = Process.Start(psiBPwsh);
        // ruleid: csharp.command-injection
        pBPwsh!.StandardInput.WriteLine(line);

        var psiTSh = new ProcessStartInfo(win ? "sort" : "/bin/sh") { RedirectStandardInput = true };
        using var pTSh = Process.Start(psiTSh);
        // ruleid: csharp.command-injection
        pTSh!.StandardInput.WriteLine(line);

        string bSh;
        if (win) bSh = "sort"; else bSh = "/bin/sh";
        var psiBSh = new ProcessStartInfo(bSh) { RedirectStandardInput = true };
        using var pBSh = Process.Start(psiBSh);
        // ruleid: csharp.command-injection
        pBSh!.StandardInput.WriteLine(line);

        // Class-level const shell names across psi-bind, argv, ArgumentList, and stdin.
        var psiConst = new ProcessStartInfo(ShConst);
        // ruleid: csharp.command-injection
        psiConst.Arguments = "-c \"" + host + "\"";

        // ruleid: csharp.command-injection
        Process.Start(ShConst, new[] { "-c", host });
        // ruleid: csharp.command-injection
        Process.Start(CmdConst, new[] { "/c", host });

        var lpsiConst = new ProcessStartInfo(ShConst);
        lpsiConst.ArgumentList.Add("-c");
        // ruleid: csharp.command-injection
        lpsiConst.ArgumentList.Add(host);

        var pCmdConst = new Process();
        pCmdConst.StartInfo.FileName = CmdConst;
        pCmdConst.Start();
        // ruleid: csharp.command-injection
        pCmdConst.StandardInput.WriteLine(line);

        var psiCmdConst = new ProcessStartInfo(CmdConst) { RedirectStandardInput = true };
        using var pPsiCmdConst = Process.Start(psiCmdConst);
        // ruleid: csharp.command-injection
        pPsiCmdConst!.StandardInput.WriteLine(line);

        var pPwshConst = new Process();
        pPwshConst.StartInfo.FileName = PwshConst;
        pPwshConst.Start();
        // ruleid: csharp.command-injection
        pPwshConst.StandardInput.WriteLine(line);

        var psiPwshConst = new ProcessStartInfo(PwshConst) { RedirectStandardInput = true };
        using var pPsiPwshConst = Process.Start(psiPwshConst);
        // ruleid: csharp.command-injection
        pPsiPwshConst!.StandardInput.WriteLine(line);

        var pShConst = new Process();
        pShConst.StartInfo.FileName = ShConst;
        pShConst.Start();
        // ruleid: csharp.command-injection
        pShConst.StandardInput.WriteLine(line);

        var psiShConst = new ProcessStartInfo(ShConst) { RedirectStandardInput = true };
        using var pPsiShConst = Process.Start(psiShConst);
        // ruleid: csharp.command-injection
        pPsiShConst!.StandardInput.WriteLine(line);

        // Split Process declaration + Process.Start(psi) assignment for StandardInput.
        var splitLinkPsi = new ProcessStartInfo("cmd.exe") { RedirectStandardInput = true };
        Process? splitLinkProc;
        splitLinkProc = Process.Start(splitLinkPsi);
        // ruleid: csharp.command-injection
        splitLinkProc!.StandardInput.WriteLine(line);

        var splitLinkSafePsi = new ProcessStartInfo("cmd.exe", "/c dir") { RedirectStandardInput = true };
        Process? splitLinkSafeProc;
        splitLinkSafeProc = Process.Start(splitLinkSafePsi);
        // ok: csharp.command-injection
        splitLinkSafeProc!.StandardInput.WriteLine(line);

        // Verbatim string with trailing backslash inside a ternary condition.
        var rootDir = @"C:\";
        // ruleid: csharp.command-injection
        Process.Start(rootDir == @"C:\" ? "cmd.exe" : "ping.exe", "/c " + host);

        return Ok();
    }
}

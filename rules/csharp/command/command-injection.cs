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

        // Ternary with a shell name only in the condition, or two non-shells.
        var condOnly = _mode == "sh" ? "ping.exe" : "/usr/bin/ping";
        // ok: csharp.command-injection
        Process.Start(condOnly, "-c 1 " + host);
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

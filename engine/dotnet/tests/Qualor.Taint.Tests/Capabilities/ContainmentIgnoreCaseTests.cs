using Qualor.Taint.Tests.Intraprocedural;

namespace Qualor.Taint.Tests.Capabilities;

/// BACKLOG.md `csharp.path-traversal#containment-ignore-case`: case-insensitive containment (`StartsWith(...,
/// StringComparison.OrdinalIgnoreCase)`) on a case-sensitive filesystem lets `/APP/uploads/secret` match `/app/uploads/`.
/// Only `StringComparison.Ordinal` (and unparameterized `StartsWith(prefix)`) counts cross-platform; `OrdinalIgnoreCase`
/// counts only when gated on Windows (`OperatingSystem.IsWindows()`, `RuntimeInformation.IsOSPlatform(OSPlatform.Windows)`,
/// `Path.DirectorySeparatorChar == '\\'`), or when chosen via `OperatingSystem.IsWindows() ? OrdinalIgnoreCase : Ordinal`.
/// Culture-based comparisons (`CurrentCulture*`, `InvariantCulture*`, 3-arg `CultureInfo`) never count.
public sealed class ContainmentIgnoreCaseTests
{
    private static void ExpectPath(string code) =>
        Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, "csharp.path-traversal"));

    private static void ExpectZipSlip(string code) =>
        Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, "csharp.zip-slip"));

    [Fact]
    public void Unguarded_OrdinalIgnoreCase_containment_stays_reported_for_file_directory_and_root_arm() => ExpectPath("""
        public class ContainmentController : ControllerBase
        {
            private const string Root = "/app/uploads";
            public void FileSink(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (!full.StartsWith(Root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return;
                System.IO.File.ReadAllText(full); /*sink*/
            }
            public void DirSink(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (!full.StartsWith(Root + "/", StringComparison.OrdinalIgnoreCase)) return;
                Directory.CreateDirectory(full); /*sink*/
            }
            public void SourcePathAlsoReports(string rel)
            {
                var full = Path.GetFullPath(rel);
                if (!full.StartsWith(Root + "/", StringComparison.OrdinalIgnoreCase)) return;
                System.IO.File.Delete(rel); /*sink*/
            }
            public void RootArmJoinedOr(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (full.Equals(Root, StringComparison.Ordinal) || full.StartsWith(Root + "/", StringComparison.OrdinalIgnoreCase))
                    System.IO.File.ReadAllText(full); /*sink*/
            }
            public void PosixGuardWithIgnoreCase(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (OperatingSystem.IsLinux() && full.StartsWith(Root + "/", StringComparison.OrdinalIgnoreCase))
                    System.IO.File.ReadAllText(full); /*sink*/
            }
            public void NegatedWindowsWithIgnoreCase(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (!OperatingSystem.IsWindows() && full.StartsWith(Root + "/", StringComparison.OrdinalIgnoreCase))
                    System.IO.File.ReadAllText(full); /*sink*/
            }
        }
        """);

    [Fact]
    public void Culture_comparisons_never_clean_containment_even_on_Windows() => ExpectPath("""
        using System.Globalization;
        public class ContainmentController : ControllerBase
        {
            private const string Root = "C:\\app\\uploads";
            public void CurrentCulture(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (OperatingSystem.IsWindows() && full.StartsWith(Root + "\\", StringComparison.CurrentCulture))
                    System.IO.File.ReadAllText(full); /*sink*/
            }
            public void InvariantCultureIgnoreCase(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (OperatingSystem.IsWindows() && full.StartsWith(Root + "\\", StringComparison.InvariantCultureIgnoreCase))
                    System.IO.File.ReadAllText(full); /*sink*/
            }
            public void ThreeArgCulture(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (OperatingSystem.IsWindows() && full.StartsWith(Root + "\\", true, CultureInfo.InvariantCulture))
                    System.IO.File.ReadAllText(full); /*sink*/
            }
        }
        """);

    [Fact]
    public void Ordinal_and_Windows_gated_OrdinalIgnoreCase_clean_containment() => ExpectPath("""
        using System.Runtime.InteropServices;
        public class ContainmentController : ControllerBase
        {
            private const string Root = "/app/uploads";
            public void OrdinalComparison(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (!full.StartsWith(Root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return;
                System.IO.File.ReadAllText(full);
                Directory.CreateDirectory(full);
            }
            public void OperatingSystemWindows(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (OperatingSystem.IsWindows())
                {
                    if (!full.StartsWith(Root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)) return;
                    System.IO.File.ReadAllText(full);
                }
            }
            public void RuntimeInfoWindows(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && full.StartsWith(Root + "\\", StringComparison.OrdinalIgnoreCase))
                    System.IO.File.ReadAllText(full);
            }
            public void DirSeparatorEqualsBackslash(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (Path.DirectorySeparatorChar == '\\' && full.StartsWith(Root + "\\", StringComparison.OrdinalIgnoreCase))
                    System.IO.File.ReadAllText(full);
            }
            public void ConditionalComparison(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
                if (!full.StartsWith(Root + Path.DirectorySeparatorChar, comparison)) return;
                System.IO.File.ReadAllText(full);
            }
            public void InlineConditionalComparison(string rel)
            {
                var full = Path.GetFullPath(Path.Combine(Root, rel));
                if (!full.StartsWith(Root + Path.DirectorySeparatorChar, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)) return;
                System.IO.File.ReadAllText(full);
            }
        }
        """);

    [Fact]
    public void Helper_guard_summary_and_zip_slip_reject_unguarded_OrdinalIgnoreCase() => ExpectZipSlip("""
        using System.IO.Compression;
        public static class PathChecksHelper
        {
            public static bool WeakBelow(string root, string candidate)
            {
                var full = Path.GetFullPath(candidate);
                return full.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
            }
            public static bool StrictBelow(string root, string candidate)
            {
                var full = Path.GetFullPath(candidate);
                return full.StartsWith(Path.GetFullPath(root) + Path.DirectorySeparatorChar, StringComparison.Ordinal);
            }
        }
        public class Extractor
        {
            public void Run(ZipArchiveEntry entry, string destDir)
            {
                var dest = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
                if (PathChecksHelper.WeakBelow(destDir, dest))
                    entry.ExtractToFile(dest); /*sink*/
                if (PathChecksHelper.StrictBelow(destDir, dest))
                    entry.ExtractToFile(dest);
            }
        }
        """);
}

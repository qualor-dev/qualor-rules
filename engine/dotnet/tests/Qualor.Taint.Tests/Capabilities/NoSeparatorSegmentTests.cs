using Qualor.Taint.Tests.Intraprocedural;

namespace Qualor.Taint.Tests.Capabilities;

/// BACKLOG.md `csharp.path-traversal#no-separator-segment`: a check of `'/'` and `'\\'` alone admits Windows
/// drive-relative `C:name` (which `Path.Combine` treats as rooted) unless `':'`, `Path.VolumeSeparatorChar`,
/// `Path.GetInvalidFileNameChars()`, or `Path.IsPathRooted` is also checked (or the code is POSIX-guarded or placed
/// after a non-drive literal prefix). Directory sinks also require `"."` and `".."` rejection.
public sealed class NoSeparatorSegmentTests
{
    private static void ExpectPath(string code) =>
        Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, "csharp.path-traversal"));

    private static void ExpectZipSlip(string code) =>
        Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, "csharp.zip-slip"));

    [Fact]
    public void Separator_checks_without_volume_guard_report_on_file_and_directory_sinks() => ExpectPath("""
        public class SegmentController : ControllerBase
        {
            private const string Root = "/srv/subtitles";
            public void SeparatorsOnly(string name)
            {
                if (name.Contains('/') || name.Contains('\\')) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name)); /*sink*/
            }
            public void DirFieldsOnly(string name)
            {
                if (name.Contains(Path.DirectorySeparatorChar) || name.Contains(Path.AltDirectorySeparatorChar)) return;
                System.IO.File.WriteAllText(Path.Combine(Root, name), ""); /*sink*/
            }
            public void IndexOfAnyWithoutColon(string name)
            {
                if (name.IndexOfAny(new[] { '/', '\\' }) >= 0) throw new ArgumentException();
                System.IO.File.Delete(Path.Combine(Root, name)); /*sink*/
            }
            public void IsPathFullyQualifiedDoesNotRejectDriveRelative(string name)
            {
                if (name.Contains('/') || name.Contains('\\') || Path.IsPathFullyQualified(name)) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name)); /*sink*/
            }
            public void DotDotRejectedWithoutVolumeStillReports(string name)
            {
                if (name.Contains('/') || name.Contains('\\') || name is "." or "..") return;
                Directory.CreateDirectory(Path.Combine(Root, name)); /*sink*/
            }
            public void VolumeOnlyWithoutSeparatorsStillReports(string name)
            {
                if (name.Contains(':')) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name)); /*sink*/
            }
            public void VolumeSeparatorCharAloneWithoutAltSlashStillReports(string name)
            {
                if (name.IndexOfAny(new[] { Path.DirectorySeparatorChar, Path.VolumeSeparatorChar }) >= 0) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name)); /*sink*/
            }
            public void SingleLetterPrefixStillAllowsDriveColon(string name)
            {
                if (name.Contains('/') || name.Contains('\\')) return;
                System.IO.File.ReadAllText(Path.Combine(Root, "C" + name)); /*sink*/
            }
        }
        """);

    [Fact]
    public void Checking_volume_separator_or_IsPathRooted_or_GetInvalidFileNameChars_cleans_file_sinks() => ExpectPath("""
        public class SegmentController : ControllerBase
        {
            private const string Root = "/srv/subtitles";
            public void LiteralColon(string name)
            {
                if (name.Contains('/') || name.Contains('\\') || name.Contains(':')) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name));
            }
            public void VolumeSeparatorField(string name)
            {
                if (name.IndexOfAny(new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar, Path.VolumeSeparatorChar }) >= 0) return;
                System.IO.File.WriteAllText(Path.Combine(Root, name), "");
            }
            public void IsPathRootedGuard(string name)
            {
                if (Path.IsPathRooted(name) || name.Contains('/') || name.Contains('\\')) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name));
            }
            public void InvalidFileNameChars(string name)
            {
                if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name));
                Directory.CreateDirectory(Path.Combine(Root, name)); /*sink*/
            }
            public void InvalidFileNameCharsWithDotDotRejected(string name)
            {
                if (name.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || name is "." or "..") return;
                Directory.CreateDirectory(Path.Combine(Root, name));
            }
            public void MultiCharPrefixPreventsDriveRelative(string name)
            {
                if (name.Contains('/') || name.Contains('\\')) return;
                System.IO.File.ReadAllText(Path.Combine(Root, "movie." + name));
            }
        }
        """);

    [Fact]
    public void Non_Windows_platform_guard_accepts_separator_check_without_volume_separator() => ExpectPath("""
        using System.Runtime.InteropServices;
        public class SegmentController : ControllerBase
        {
            private const string Root = "/srv/subtitles";
            public void PosixGuard(string name)
            {
                if (!OperatingSystem.IsWindows())
                {
                    if (name.Contains('/') || name.Contains('\\')) return;
                    System.IO.File.ReadAllText(Path.Combine(Root, name));
                }
                if (OperatingSystem.IsLinux())
                {
                    if (name.Contains('/')) return;
                    System.IO.File.ReadAllText(Path.Combine(Root, name));
                }
                if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
                {
                    if (name.Contains('/')) return;
                    System.IO.File.ReadAllText(Path.Combine(Root, name));
                }
            }
            public void WindowsGuardStillRequiresVolume(string name)
            {
                if (OperatingSystem.IsWindows())
                {
                    if (name.Contains('/') || name.Contains('\\')) return;
                    System.IO.File.ReadAllText(Path.Combine(Root, name)); /*sink*/
                }
            }
            public void WindowsConditionalVolumeCheck(string name)
            {
                if (name.Contains('/') || name.Contains('\\')) return;
                if (OperatingSystem.IsWindows() && name.Contains(':')) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name));
            }
        }
        """);

    [Fact]
    public void Helper_guard_summary_and_zip_slip_preserve_volume_separator_requirement() => ExpectPath("""
        public class SegmentController : ControllerBase
        {
            private const string Root = "/srv/subtitles";
            private static bool HasNoSlashOrBackslash(string s) => !s.Contains('/') && !s.Contains('\\');
            private static bool HasNoPathControls(string s) => !s.Contains('/') && !s.Contains('\\') && !s.Contains(':');
            public void WeakHelper(string name)
            {
                if (!HasNoSlashOrBackslash(name)) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name)); /*sink*/
            }
            public void StrongHelper(string name)
            {
                if (!HasNoPathControls(name)) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name));
            }
            public void LambdaMutatingNameInvalidatesSeparatorGuard(string name)
            {
                Action overwrite = () => name = "C:evil";
                if (name.Contains('/') || name.Contains('\\') || name.Contains(':')) return;
                overwrite();
                System.IO.File.ReadAllText(Path.Combine(Root, name)); /*sink*/
            }
        }
        """);

    [Fact]
    public void Zip_slip_separator_guard_also_requires_volume_separator_or_IsPathRooted() => ExpectZipSlip("""
        using System.IO.Compression;
        public class Extractor
        {
            public void Run(ZipArchiveEntry entry, string destDir)
            {
                var name = entry.FullName;
                if (name.Contains('/') || name.Contains('\\')) return;
                entry.ExtractToFile(Path.Combine(destDir, name)); /*sink*/
            }
            public void Safe(ZipArchiveEntry entry, string destDir)
            {
                var name = entry.FullName;
                if (name.Contains('/') || name.Contains('\\') || name.Contains(':')) return;
                entry.ExtractToFile(Path.Combine(destDir, name));
            }
        }
        """);
}

using Qualor.Taint.Tests.Intraprocedural;

namespace Qualor.Taint.Tests.Capabilities;

/// BACKLOG.md `csharp.path-traversal#dotdot-segment`: `Path.GetFileName` (and `GetFileNameWithoutExtension`, fixed-point
/// `x == Path.GetFileName(x)`, and no-separator checks) accepts lone `"."` and `".."`, which reach the folder itself or
/// its parent when combined with a root for a directory sink. Rejecting both `"."` and `".."` cleans directory sinks too.
public sealed class DotDotSegmentTests
{
    private static void ExpectPath(string code) =>
        Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, "csharp.path-traversal"));

    private static void ExpectZipSlip(string code) =>
        Assert.Equal(Snippet.Marked(code), Snippet.Findings(code, "csharp.zip-slip"));

    [Fact]
    public void File_name_sanitizers_clean_file_sinks_but_leave_dot_and_dotdot_for_directory_sinks() => ExpectPath("""
        public class FolderController : ControllerBase
        {
            private const string Root = "/srv/files";
            public void Run(string name)
            {
                var file = Path.GetFileName(name);
                System.IO.File.ReadAllText(Path.Combine(Root, file));
                var stem = Path.GetFileNameWithoutExtension(name);
                System.IO.File.Delete(Path.Combine(Root, stem));

                Directory.CreateDirectory(Path.Combine(Root, Path.GetFileName(name))); /*sink*/
                Directory.Delete(Path.Combine(Root, Path.GetFileName(name)), true); /*sink*/
                Directory.GetFiles(Path.Combine(Root, Path.GetFileName(name))); /*sink*/
                Directory.GetDirectories(Path.Combine(Root, Path.GetFileName(name))); /*sink*/
                Directory.EnumerateFiles(Path.Combine(Root, Path.GetFileName(name))); /*sink*/
                Directory.Move("/srv/inbox", Path.Combine(Root, Path.GetFileName(name))); /*sink*/
                _ = new DirectoryInfo(Path.Combine(Root, Path.GetFileNameWithoutExtension(name))); /*sink*/
                Directory.CreateDirectory(Path.Combine(Root, Path.GetFileName(name.AsSpan()).ToString())); /*sink*/

                // GetExtension returns "" or ".ext", never "." or "..".
                Directory.CreateDirectory(Path.Combine(Root, Path.GetExtension(name)));
            }
        }
        """);

    [Fact]
    public void Fixed_point_equal_to_GetFileName_stays_reported_for_directory_sinks_unless_dot_and_dotdot_are_rejected() => ExpectPath("""
        public class FolderController : ControllerBase
        {
            private const string Root = "/srv/files";
            public void FileSink(string name)
            {
                if (name != Path.GetFileName(name)) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name));
            }
            public void DirWithoutDotReject(string name)
            {
                if (!string.Equals(name, Path.GetFileName(name), StringComparison.Ordinal)) return;
                Directory.Delete(Path.Combine(Root, name), true); /*sink*/
            }
            public void DirRejectsBoth(string name)
            {
                if (name != Path.GetFileName(name)) return;
                if (name is "." or "..") return;
                Directory.Delete(Path.Combine(Root, name), true);
            }
        }
        """);

    [Fact]
    public void Rejecting_both_dot_and_dotdot_cleans_directory_sinks_in_idiomatic_forms() => ExpectPath("""
        public class ItemDto { public string Name { get; set; } = ""; }
        public class FolderController : ControllerBase
        {
            private const string Root = "/srv/files";
            public void EqualsOperators(string name)
            {
                var seg = Path.GetFileName(name);
                if (seg == "." || seg == "..") return;
                Directory.CreateDirectory(Path.Combine(Root, seg));
            }
            public void SeparateThrows(string name)
            {
                var seg = Path.GetFileName(name);
                if (seg == ".") throw new ArgumentException();
                if (seg == "..") throw new ArgumentException();
                Directory.GetFiles(Path.Combine(Root, seg));
            }
            public void PositivePattern(string name)
            {
                var seg = Path.GetFileName(name);
                if (seg is not ("." or ".."))
                    Directory.Delete(Path.Combine(Root, seg), true);
            }
            public void AndNotPattern(string name)
            {
                var seg = Path.GetFileName(name);
                if (seg is not "." and not "..")
                    Directory.EnumerateDirectories(Path.Combine(Root, seg));
            }
            public void StringEqualsOrdinal(string name)
            {
                var seg = Path.GetFileName(name);
                if (string.Equals(seg, ".", StringComparison.Ordinal) || string.Equals(seg, "..", StringComparison.Ordinal)) return;
                Directory.CreateDirectory(Path.Combine(Root, seg));
            }
            public void NoDotChar(string name)
            {
                var seg = Path.GetFileName(name);
                if (seg.Contains('.')) return;
                Directory.CreateDirectory(Path.Combine(Root, seg));
            }
            public void BoolLocal(string name)
            {
                var seg = Path.GetFileName(name);
                var ok = seg != "." && seg != "..";
                if (!ok) return;
                Directory.CreateDirectory(Path.Combine(Root, seg));
            }
            public void MemberPath(ItemDto dto, string raw)
            {
                dto.Name = Path.GetFileName(raw);
                if (dto.Name is "." or "..") return;
                Directory.Delete(Path.Combine(Root, dto.Name), true);
            }
            public void SafeLiteralPrefix(string name)
            {
                var seg = Path.GetFileName(name);
                Directory.CreateDirectory(Path.Combine(Root, "item-" + seg));
            }
        }
        """);

    [Fact]
    public void Partial_dot_checks_reassignment_dot_prefix_or_missing_segment_guard_stay_found() => ExpectPath("""
        public class FolderController : ControllerBase
        {
            private const string Root = "/srv/files";
            public void OnlyDotDot(string name)
            {
                var seg = Path.GetFileName(name);
                if (seg == "..") return;
                Directory.Delete(Path.Combine(Root, seg), true); /*sink*/
            }
            public void OnlyDot(string name)
            {
                var seg = Path.GetFileName(name);
                if (seg == ".") return;
                Directory.Delete(Path.Combine(Root, seg), true); /*sink*/
            }
            public void NoSegmentGuard(string name)
            {
                if (name is "." or "..") return;
                Directory.CreateDirectory(Path.Combine(Root, name)); /*sink*/
            }
            public void Reassigned(string name, string other)
            {
                var seg = Path.GetFileName(name);
                if (seg is "." or "..") return;
                seg = Path.GetFileName(other);
                Directory.CreateDirectory(Path.Combine(Root, seg)); /*sink*/
            }
            public void DotLiteralPrefix(string name)
            {
                var seg = Path.GetFileName(name);
                Directory.CreateDirectory(Path.Combine(Root, "." + seg)); /*sink*/
            }
        }
        """);

    [Fact]
    public void Interprocedural_helpers_and_guard_summaries_preserve_the_dotdot_distinction() => ExpectPath("""
        public class FolderController : ControllerBase
        {
            private const string Root = "/srv/files";
            private static void RemoveDir(string segment) => Directory.Delete(Path.Combine(Root, segment), true); /*sink*/
            private static bool IsFileOnly(string name) => name == Path.GetFileName(name);
            private static bool IsSafeDir(string name) => name == Path.GetFileName(name) && name is not ("." or "..");

            public void UncheckedSegmentToHelper(string name)
            {
                RemoveDir(Path.GetFileName(name));
            }
            public void CheckedSegmentToHelper(string name)
            {
                var seg = Path.GetFileName(name);
                if (seg is "." or "..") return;
                RemoveDir(seg);
            }
            public void GuardSummaryFileOnly(string name)
            {
                if (!IsFileOnly(name)) return;
                System.IO.File.ReadAllText(Path.Combine(Root, name));
            }
            public void GuardSummaryDir(string name)
            {
                if (!IsSafeDir(name)) return;
                Directory.CreateDirectory(Path.Combine(Root, name));
            }
        }
        public class WeakCallerController : ControllerBase
        {
            private const string Root = "/srv/files";
            private static bool IsFileOnly(string name) => name == Path.GetFileName(name);
            public void WeakDirCheck(string name)
            {
                if (!IsFileOnly(name)) return;
                Directory.CreateDirectory(Path.Combine(Root, name)); /*sink*/
            }
            public void LambdaMutatingSegmentInvalidatesDotDotGuard(string raw)
            {
                var seg = Path.GetFileName(raw);
                Action overwrite = () => seg = "..";
                if (seg is "." or "..") return;
                overwrite();
                Directory.Delete(Path.Combine(Root, seg)); /*sink*/
            }
        }
        """);

    [Fact]
    public void Containment_numeric_validation_and_dot_free_regex_still_clean_directory_sinks() => ExpectPath("""
        using System.ComponentModel.DataAnnotations;
        public class FolderController : ControllerBase
        {
            private const string Root = "/srv/files";
            public IActionResult Safe(
                string path,
                [Range(1, 100)] string id,
                [RegularExpression("^[a-z0-9_-]+$")] string slug,
                [RegularExpression("^[a-z0-9._-]+$")] string dotted)
            {
                var full = Path.GetFullPath(Path.Combine(Root, path));
                if (!full.StartsWith(Root + Path.DirectorySeparatorChar, StringComparison.Ordinal)) return BadRequest();
                Directory.CreateDirectory(full);
                if (!ModelState.IsValid) return BadRequest();
                Directory.CreateDirectory(Path.Combine(Root, id));
                Directory.CreateDirectory(Path.Combine(Root, slug));
                System.IO.File.ReadAllText(Path.Combine(Root, dotted));
                Directory.CreateDirectory(Path.Combine(Root, dotted)); /*sink*/
                return Ok();
            }
        }
        """);

    [Fact]
    public void Zip_slip_directory_sinks_also_require_rejecting_dot_and_dotdot() => ExpectZipSlip("""
        using System.IO.Compression;
        public class Extractor
        {
            public void Run(ZipArchiveEntry entry, string destDir)
            {
                var seg = Path.GetFileName(entry.FullName);
                entry.ExtractToFile(Path.Combine(destDir, seg));
                Directory.CreateDirectory(Path.Combine(destDir, seg)); /*sink*/
                _ = new DirectoryInfo(Path.Combine(destDir, seg)); /*sink*/
                if (seg is "." or "..") return;
                Directory.CreateDirectory(Path.Combine(destDir, seg));
                _ = new DirectoryInfo(Path.Combine(destDir, seg));
            }
        }
        """);
}

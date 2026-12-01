using System.Text;
using Qualor.Taint.Tests.Intraprocedural;

namespace Qualor.Taint.Tests.Capabilities;

/// `own-sources-only: true` on `kind: taint` rules:
/// - units reading the rule's own `sources:` are implicit entry points (EntryPoints.Scan);
/// - shared HTTP request sources (`sources.yml`) never trigger the rule;
/// - taint from the rule's own `sources:` triggers only that rule (never overlapping rules like path-traversal);
/// - sanitizers (`Path.GetFileName`), containment guards (`Path.GetFullPath` + `StartsWith`), and separator checks clean it.
public sealed class OwnSourcesOnlyTests : TempDirs
{
    private const string ZipSlipRule = "csharp.zip-slip";
    private const string PathTraversalRule = "csharp.path-traversal";

    private const string ZipSlipYaml = """
        rule: csharp.zip-slip
        kind: taint
        own-sources-only: true
        sources:
          - property-get: System.IO.Compression.ZipArchiveEntry.FullName
        sinks:
          - method: System.IO.Compression.ZipFileExtensions.ExtractToFile
            args: [1]
          - method: System.IO.File.Create
            args: [0]
        sanitizers:
          - method: System.IO.Path.GetFileName
        guards:
          - method: System.String.StartsWith
            arg: this
            clean-when: true
            when:
              - assigned-from: System.IO.Path.GetFullPath
              - arg: 0
                text: '[^\\/:][\\/]$'
        """;

    private ModelSet LoadWithZipSlip()
    {
        var dir = TempDir();
        foreach (var f in Directory.GetFiles(ModelLoaderTests.ShippedModels(), "*.yml"))
            File.Copy(f, Path.Combine(dir, Path.GetFileName(f)));
        File.WriteAllText(Path.Combine(dir, "zip-slip.yml"), ZipSlipYaml, new UTF8Encoding(false));
        return ModelLoader.Load(dir);
    }

    private AnalysisResult Analyze(string code)
    {
        var result = new TaintEngine(LoadWithZipSlip(), Snippet.Options).Analyze(Snippet.Compile(code), CancellationToken.None);
        if (result.Stats.FailedMethods > 0) throw new InvalidOperationException("failed bodies: " + string.Join("; ", result.Stats.FirstErrors));
        return result;
    }

    private static IReadOnlyList<int> Lines(AnalysisResult result, string rule) =>
        result.Findings
            .Where(f => f.RuleId == rule && Path.GetFileName(f.Sink.SourceTree!.FilePath) == "Snippet.cs")
            .Select(f => f.Sink.GetLineSpan().StartLinePosition.Line + 1)
            .OrderBy(l => l)
            .ToList();

    [Fact]
    public void Non_controller_method_reading_own_source_is_an_entry_point_and_tracks_local_and_heap_flows()
    {
        const string code = """
            using System.IO.Compression;

            public class ZipExtractor
            {
                private string _pending = "";

                public void ExtractDirect(ZipArchive archive, string destDir)
                {
                    foreach (var entry in archive.Entries)
                    {
                        var dest = Path.Combine(destDir, entry.FullName);
                        entry.ExtractToFile(dest); /*sink*/
                    }
                }

                public void ExtractViaField(ZipArchive archive, string destDir)
                {
                    foreach (var entry in archive.Entries)
                    {
                        _pending = Path.Combine(destDir, entry.FullName);
                        WritePending(entry);
                    }
                }

                private void WritePending(ZipArchiveEntry entry)
                {
                    entry.ExtractToFile(_pending); /*sink*/
                }
            }
            """;

        var result = Analyze(code);

        Assert.True(result.Stats.EntryPoints > 0, "expected unit reading own-sources-only source to become an entry point");
        Assert.Equal(Snippet.Marked(code), Lines(result, ZipSlipRule));
        Assert.Empty(Lines(result, PathTraversalRule));
    }

    [Fact]
    public void Shared_http_sources_do_not_trigger_own_sources_only_rule_and_own_sources_do_not_trigger_path_traversal()
    {
        const string code = """
            using System.IO.Compression;

            public class FilesController : ControllerBase
            {
                [BindProperty]
                public string BoundPath { get; set; } = "";

                public void HttpSources(string paramPath, ZipArchiveEntry entry)
                {
                    System.IO.File.Create(paramPath); /*pt*/
                    System.IO.File.Create(Request.Query["f"].ToString()); /*pt*/
                    System.IO.File.Create(BoundPath); /*pt*/
                    entry.ExtractToFile(paramPath);
                    SaveShared(paramPath);
                }

                public async Task UpdateModelSource(UploadForm form)
                {
                    await TryUpdateModelAsync(form);
                    System.IO.File.Create(form.Target); /*pt*/
                }

                public void OwnSource(IFormFile file)
                {
                    using var archive = new ZipArchive(file.OpenReadStream());
                    foreach (var entry in archive.Entries)
                    {
                        var path = Path.Combine("/tmp/uploads", entry.FullName);
                        System.IO.File.Create(path); /*zs*/
                        SaveZip(path);
                    }
                }

                private static void SaveShared(string p) => System.IO.File.Create(p); /*pt*/
                private static void SaveZip(string p) => System.IO.File.Create(p); /*zs*/
            }

            public class UploadForm { public string Target { get; set; } = ""; }
            """;

        var result = Analyze(code);

        var expectedPt = code.Split('\n').Select((l, i) => (l, i)).Where(x => x.l.Contains("/*pt*/", StringComparison.Ordinal)).Select(x => x.i + 1).ToList();
        var expectedZs = code.Split('\n').Select((l, i) => (l, i)).Where(x => x.l.Contains("/*zs*/", StringComparison.Ordinal)).Select(x => x.i + 1).ToList();

        Assert.Equal(expectedPt, Lines(result, PathTraversalRule));
        Assert.Equal(expectedZs, Lines(result, ZipSlipRule));
    }

    [Fact]
    public void Joined_http_and_own_source_reports_each_rule_with_its_own_source()
    {
        const string code = """
            using System.IO.Compression;

            public class MixedController : ControllerBase
            {
                public void ExtractToUserDir(string userDir, ZipArchive archive)
                {
                    foreach (var entry in archive.Entries)
                    {
                        var path = Path.Combine(userDir, entry.FullName);
                        System.IO.File.Create(path); /*sink*/
                    }
                }
            }
            """;

        var result = Analyze(code);
        var sinkLine = Assert.Single(Snippet.Marked(code));

        var pt = Assert.Single(result.Findings, f => f.RuleId == PathTraversalRule);
        var zs = Assert.Single(result.Findings, f => f.RuleId == ZipSlipRule);
        Assert.Equal(sinkLine, pt.Sink.GetLineSpan().StartLinePosition.Line + 1);
        Assert.Equal(sinkLine, zs.Sink.GetLineSpan().StartLinePosition.Line + 1);
        Assert.Contains("userDir", pt.Path[0].Message);
        Assert.Contains("FullName", zs.Path[0].Message);
    }

    [Fact]
    public void Guards_sanitizers_and_separator_checks_clean_own_sources_only_taint()
    {
        const string code = """
            using System.IO.Compression;

            public class SafeExtractor
            {
                public void GuardEarlyThrow(ZipArchive archive, string destDir)
                {
                    var root = Path.GetFullPath(destDir);
                    var prefix = Path.EndsInDirectorySeparator(root) ? root : root + Path.DirectorySeparatorChar;
                    foreach (var entry in archive.Entries)
                    {
                        var full = Path.GetFullPath(Path.Combine(prefix, entry.FullName));
                        if (!full.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                            throw new IOException("zip slip");
                        entry.ExtractToFile(full);
                    }
                }

                public void GuardThenBranch(ZipArchive archive, string destDir)
                {
                    var prefix = Path.GetFullPath(destDir) + Path.DirectorySeparatorChar;
                    foreach (var entry in archive.Entries)
                    {
                        var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
                        if (full.StartsWith(prefix, StringComparison.Ordinal))
                        {
                            entry.ExtractToFile(full);
                        }
                    }
                }

                public void MissingTrailingSeparatorStillReports(ZipArchive archive, string destDir)
                {
                    var root = Path.GetFullPath(destDir);
                    foreach (var entry in archive.Entries)
                    {
                        var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
                        if (!full.StartsWith(root, StringComparison.Ordinal))
                            throw new IOException("missing separator");
                        entry.ExtractToFile(full); /*sink*/
                    }
                }

                public void SanitizedWithGetFileName(ZipArchive archive, string destDir)
                {
                    foreach (var entry in archive.Entries)
                    {
                        var safe = Path.Combine(destDir, Path.GetFileName(entry.FullName));
                        entry.ExtractToFile(safe);
                    }
                }

                public void CheckedForSeparators(ZipArchive archive, string destDir)
                {
                    foreach (var entry in archive.Entries)
                    {
                        var name = entry.FullName;
                        if (name.Contains('/') || name.Contains('\\')) continue;
                        entry.ExtractToFile(Path.Combine(destDir, name));
                    }
                }
            }
            """;

        var result = Analyze(code);

        Assert.Equal(Snippet.Marked(code), Lines(result, ZipSlipRule));
    }

    [Fact]
    public void Method_own_source_also_creates_entry_point_and_stays_isolated()
    {
        var dir = TempDir();
        foreach (var f in Directory.GetFiles(ModelLoaderTests.ShippedModels(), "*.yml"))
            File.Copy(f, Path.Combine(dir, Path.GetFileName(f)));
        File.WriteAllText(Path.Combine(dir, "zip-slip.yml"), """
            rule: csharp.zip-slip
            kind: taint
            own-sources-only: true
            sources:
              - method: System.Formats.Tar.TarReader.GetNextEntry
            sinks:
              - method: System.IO.File.Create
                args: [0]
            """, new UTF8Encoding(false));
        var models = ModelLoader.Load(dir);

        const string code = """
            using System.Formats.Tar;

            public class TarExtractor
            {
                private string _path = "";

                public void Extract(TarReader reader, string dest)
                {
                    var entry = reader.GetNextEntry();
                    if (entry != null)
                    {
                        _path = Path.Combine(dest, entry.Name);
                        Flush();
                    }
                }

                private void Flush() => File.Create(_path); /*sink*/
            }
            """;

        var result = new TaintEngine(models, Snippet.Options).Analyze(Snippet.Compile(code), CancellationToken.None);
        Assert.True(result.Stats.EntryPoints > 0);
        Assert.Equal(Snippet.Marked(code), Lines(result, ZipSlipRule));
        Assert.Empty(Lines(result, PathTraversalRule));
    }
}

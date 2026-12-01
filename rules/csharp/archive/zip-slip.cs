// No `using System.IO;`: short (`File`, `Path`, `Directory`, `FileStream`) and qualified
// (`System.IO.*`) forms are tested apart so files relying on implicit global usings are covered.
using System;
using System.IO.Compression;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

public class VulnerableZipExtraction
{
    public void TypedForeachExtractToFile(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var destPath = Path.Combine(destDir, entry.FullName);
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(destPath);
        }
    }

    public void TypedForeachOverwrite(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(Path.Combine(destDir, entry.FullName), overwrite: true);
        }
    }

    public void VarForeachOnZipArchiveParam(ZipArchive archive, string destDir)
    {
        foreach (var entry in archive.Entries)
        {
            var destPath = Path.Combine(destDir, entry.FullName);
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(destPath);
        }
    }

    public void OpenReadUsingVar(string zipPath, string destDir)
    {
        using var archive = ZipFile.OpenRead(zipPath);
        foreach (var entry in archive.Entries)
        {
            var destPath = Path.Join(destDir, entry.FullName);
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(destPath);
        }
    }

    public void OpenUsingBlock(string zipPath, string destDir)
    {
        using (var archive = ZipFile.Open(zipPath, ZipArchiveMode.Read))
        {
            foreach (var entry in archive.Entries)
            {
                // ruleid: csharp.zip-slip
                entry.ExtractToFile(destDir + "/" + entry.FullName);
            }
        }
    }

    public void NewZipArchiveUsingVar(Stream stream, string destDir)
    {
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        foreach (var entry in archive.Entries)
        {
            // ruleid: csharp.zip-slip
            entry.ExtractToFile($"{destDir}/{entry.FullName}");
        }
    }

    public void StaticExtensionCall(ZipArchiveEntry entry, string destDir)
    {
        var destPath = Path.Combine(destDir, entry.FullName);
        // ruleid: csharp.zip-slip
        ZipFileExtensions.ExtractToFile(entry, destPath, true);
    }

    public async Task FileAndDirectoryWriteSinks(ZipArchive archive, string destDir, byte[] data)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var destPath = Path.Combine(destDir, entry.FullName);
            // ruleid: csharp.zip-slip
            using var created = File.Create(destPath);
            // ruleid: csharp.zip-slip
            using var openedWrite = File.OpenWrite(destPath);
            // ruleid: csharp.zip-slip
            using var openedMode = File.Open(destPath, FileMode.Create);
            // ruleid: csharp.zip-slip
            File.WriteAllBytes(destPath, data);
            // ruleid: csharp.zip-slip
            await File.WriteAllBytesAsync(destPath, data);
            // ruleid: csharp.zip-slip
            File.WriteAllText(destPath, "content");
            // ruleid: csharp.zip-slip
            using var fs = new FileStream(destPath, FileMode.Create);
            // ruleid: csharp.zip-slip
            Directory.CreateDirectory(destPath);
            // ruleid: csharp.zip-slip
            using var qualifiedFile = System.IO.File.Create(destPath);
            // ruleid: csharp.zip-slip
            using var qualifiedStream = new System.IO.FileStream(destPath, FileMode.Create);
            // ruleid: csharp.zip-slip
            System.IO.Directory.CreateDirectory(destPath);
        }
    }

    public void MissingTrailingSeparatorStillVulnerable(ZipArchive archive, string destDir)
    {
        var root = Path.GetFullPath(destDir);
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith(root, StringComparison.Ordinal))
            {
                throw new IOException("Traversal");
            }
            // Prefix without trailing separator admits sibling folder (e.g. /tmp/dest-evil).
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(full);
        }
    }

    public void GuardWithoutGetFullPath(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var joined = Path.Combine(destDir, entry.FullName);
            if (!joined.StartsWith(destDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                throw new IOException("Traversal");
            }
            // Without Path.GetFullPath, "dest/../evil" still starts with "dest/".
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(joined);
        }
    }

    public void UseInsideRejectingBranch(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!full.StartsWith(destDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                // ruleid: csharp.zip-slip
                File.WriteAllText(full, "rejected");
                throw new IOException("Traversal");
            }
        }

        var root = Path.GetFullPath(destDir);
        var prefix = root + Path.DirectorySeparatorChar;
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith(prefix, StringComparison.Ordinal))
            {
                // ruleid: csharp.zip-slip
                File.WriteAllText(full, "rejected");
                throw new IOException("Traversal");
            }
        }
    }

    public void UseInElseBranchOfPositiveCheck(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (full.StartsWith(destDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                Console.WriteLine("safe");
            }
            else
            {
                // ruleid: csharp.zip-slip
                entry.ExtractToFile(full);
            }
        }
    }

    public void GuardThatDoesNotExit(ZipArchive archive, string destDir, bool strict)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!full.StartsWith(destDir + "/", StringComparison.Ordinal))
            {
                Console.WriteLine(full);
            }
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        // An && condition does not guarantee containment when the other condition is false.
        var root = Path.GetFullPath(destDir);
        var prefix = root + Path.DirectorySeparatorChar;
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (strict && !full.StartsWith(prefix, StringComparison.Ordinal))
            {
                continue;
            }
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(full);
        }
    }
}

public class SafeZipExtraction
{
    public void BuiltInExtractToDirectory(string zipPath, string destDir, ZipArchive archive)
    {
        // ZipFile.ExtractToDirectory and ZipArchive.ExtractToDirectory already prevent zip slip.
        // ok: csharp.zip-slip
        ZipFile.ExtractToDirectory(zipPath, destDir);
        // ok: csharp.zip-slip
        ZipFile.ExtractToDirectory(zipPath, destDir, overwriteFiles: true);
        // ok: csharp.zip-slip
        archive.ExtractToDirectory(destDir);
        // ok: csharp.zip-slip
        archive.ExtractToDirectory(destDir, overwriteFiles: true);
    }

    public void SanitizedWithGetFileName(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var fileName = Path.GetFileName(entry.FullName);
            // ok: csharp.zip-slip
            entry.ExtractToFile(Path.Combine(destDir, fileName));
            var stem = Path.GetFileNameWithoutExtension(entry.FullName);
            // ok: csharp.zip-slip
            using var fs = File.Create(Path.Combine(destDir, stem + ".bin"));
            // ok: csharp.zip-slip
            using var ext = File.Create(Path.Combine(destDir, "item" + Path.GetExtension(entry.FullName)));
            // ok: csharp.zip-slip
            using var qName = File.Create(Path.Combine(destDir, System.IO.Path.GetFileName(entry.FullName)));
            // ok: csharp.zip-slip
            using var qStem = File.Create(Path.Combine(destDir, System.IO.Path.GetFileNameWithoutExtension(entry.FullName) + ".dat"));
            // ok: csharp.zip-slip
            using var qExt = File.Create(Path.Combine(destDir, "item" + System.IO.Path.GetExtension(entry.FullName)));
            // ok: csharp.zip-slip
            using var rand = File.Create(Path.Combine(destDir, Path.GetRandomFileName()));
        }
    }

    public void GuardedWithEarlyThrowAndContinue(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!full.StartsWith(destDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                throw new IOException("Entry is outside the target directory.");
            }
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!full.StartsWith(destDir + "/", StringComparison.Ordinal)) continue;
            // ok: csharp.zip-slip
            File.Create(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!full.StartsWith(destDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                Console.WriteLine("skip");
                throw new IOException("Entry is outside the target directory.");
            }
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine("/var/app/extract", entry.FullName));
            if (!full.StartsWith("/var/app/extract/", StringComparison.Ordinal)) return;
            // ok: csharp.zip-slip
            using var stream = new FileStream(full, FileMode.Create);
        }
    }

    public void GuardedWithPositiveIfBranch(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (full.StartsWith(destDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                // ok: csharp.zip-slip
                entry.ExtractToFile(full);
            }
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine("/var/app/extract", entry.FullName));
            if (full.StartsWith("/var/app/extract/", StringComparison.Ordinal))
            {
                // ok: csharp.zip-slip
                entry.ExtractToFile(full);
            }
        }
    }

    public void GuardedWithPrefixLocal(ZipArchive archive, string destDir, bool skipHidden)
    {
        var root = Path.GetFullPath(destDir);
        var prefix = root + Path.DirectorySeparatorChar;
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith(prefix, StringComparison.Ordinal))
            {
                throw new IOException("Entry is outside the target directory.");
            }
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith(prefix, StringComparison.Ordinal))
            {
                Console.WriteLine("skip");
                throw new IOException("Entry is outside the target directory.");
            }
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith(prefix, StringComparison.Ordinal)) continue;
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (skipHidden || !full.StartsWith(prefix, StringComparison.Ordinal)) continue;
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith(prefix, StringComparison.Ordinal) || entry.FullName.EndsWith('/')) continue;
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (skipHidden || !full.StartsWith(prefix, StringComparison.Ordinal) || entry.FullName.EndsWith('/'))
            {
                continue;
            }
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }
    }

    public void NonArchiveFullNameLookAlikes(FileInfo fileInfo, DirectoryInfo dirInfo, CustomItem item)
    {
        // ok: csharp.zip-slip
        File.WriteAllText(fileInfo.FullName, "ok");
        // ok: csharp.zip-slip
        Directory.CreateDirectory(dirInfo.FullName);
        // ok: csharp.zip-slip
        File.WriteAllText(item.FullName, "ok");
    }

    public void HarmlessUses(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var candidate = Path.Combine(destDir, entry.FullName);
            // ok: csharp.zip-slip
            var exists = File.Exists(candidate);
            Console.WriteLine($"{entry.FullName}: {exists}");
        }
    }
}

public class UploadsController : ControllerBase
{
    [HttpPost("write")]
    public IActionResult Write(string fileName)
    {
        // HTTP request parameters belong to csharp.path-traversal, not csharp.zip-slip.
        // ok: csharp.zip-slip
        using var fs = System.IO.File.Create(Path.Combine("/tmp/uploads", fileName));
        return Ok();
    }
}

public class ZipSlipLimits
{
    private string _pending = "";

    private static string BuildPath(ZipArchiveEntry e, string destDir) => Path.Combine(destDir, e.FullName);

    public void ExpressionBodiedHelper(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            // Expression-bodied helper returning tainted entry path: missed by OpenGrep, found by Roslyn.
            // todoruleid: csharp.zip-slip
            entry.ExtractToFile(BuildPath(entry, destDir));
        }
    }

    public void CrossMethodViaField(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            _pending = Path.Combine(destDir, entry.FullName);
            WritePending(entry);
        }
    }

    private void WritePending(ZipArchiveEntry entry)
    {
        // Field flow across methods: missed by OpenGrep, found by Roslyn.
        // todoruleid: csharp.zip-slip
        entry.ExtractToFile(_pending);
    }

    public void SeparatorCheckGuard(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var name = entry.FullName;
            if (name.Contains('/') || name.Contains('\\')) continue;
            // Separator check guard: OpenGrep does not model it, Roslyn keeps it quiet.
            // todook: csharp.zip-slip
            entry.ExtractToFile(Path.Combine(destDir, name));
        }
    }

    public void InterpolatedSeparatorGuard(ZipArchive archive, string destDir)
    {
        var root = Path.GetFullPath(destDir);
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith($"{root}{Path.DirectorySeparatorChar}", StringComparison.Ordinal))
                throw new IOException("Traversal");
            // Interpolated prefix separator: OpenGrep does not model it, Roslyn keeps it quiet.
            // todook: csharp.zip-slip
            entry.ExtractToFile(full);
        }
    }

    public void RecomputedPathAfterInlineCheck(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            if (Path.GetFullPath(Path.Combine(destDir, entry.FullName)).StartsWith(destDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            {
                // Inline GetFullPath check on a path built again at the sink: reported by both engines.
                // todook: csharp.zip-slip
                entry.ExtractToFile(Path.Combine(destDir, entry.FullName));
            }
        }
    }
}

public class CustomItem
{
    public string FullName { get; set; } = "";
}

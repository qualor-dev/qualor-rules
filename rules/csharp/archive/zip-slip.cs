// No `using System.IO;`: short (`File`, `Path`, `Directory`, `FileStream`) and qualified
// (`System.IO.*`) forms are tested apart so files relying on implicit global usings are covered.
using System;
using System.IO.Compression;
using System.Linq;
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

    public void AdditionalArchiveSourceShapes(ZipArchive typedArchive, string zipPath, string destDir)
    {
        using (var a1 = ZipFile.OpenRead(zipPath))
        {
            foreach (var entry in a1.Entries)
            {
                // ruleid: csharp.zip-slip
                entry.ExtractToFile(Path.Combine(destDir, entry.FullName));
            }
        }

        using var a2 = ZipFile.Open(zipPath, ZipArchiveMode.Read);
        foreach (var entry in a2.Entries.Where(e => !e.FullName.EndsWith('/')))
        {
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(Path.Combine(destDir, entry.FullName));
        }

        var a3 = ZipFile.OpenRead(zipPath);
        try
        {
            var first = a3.Entries[0];
            // ruleid: csharp.zip-slip
            first.ExtractToFile(Path.Combine(destDir, first.FullName));

            var byName = a3.GetEntry("payload.txt");
            if (byName != null)
            {
                // ruleid: csharp.zip-slip
                byName.ExtractToFile(Path.Combine(destDir, byName.FullName));
            }

            // ruleid: csharp.zip-slip
            File.Create(Path.Combine(destDir, a3.Entries[0].FullName));

            if (a3.GetEntry("direct.txt") != null)
            {
                // ruleid: csharp.zip-slip
                File.Create(Path.Combine(destDir, a3.GetEntry("direct.txt")!.FullName));
                // ruleid: csharp.zip-slip
                File.Create(Path.Combine(destDir, a3.GetEntry("direct.txt").FullName));
            }
        }
        finally
        {
            a3.Dispose();
        }

        foreach (var entry in typedArchive.Entries.Where(e => e.Length > 0))
        {
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(Path.Combine(destDir, entry.FullName));
        }

        var indexed = typedArchive.Entries[0];
        // ruleid: csharp.zip-slip
        indexed.ExtractToFile(Path.Combine(destDir, indexed.FullName));

        var named = typedArchive.GetEntry("item.txt");
        if (named != null)
        {
            // ruleid: csharp.zip-slip
            named.ExtractToFile(Path.Combine(destDir, named.FullName));
        }

        // ruleid: csharp.zip-slip
        File.Create(Path.Combine(destDir, typedArchive.Entries[0].FullName));

        if (typedArchive.GetEntry("other.txt") != null)
        {
            // ruleid: csharp.zip-slip
            File.Create(Path.Combine(destDir, typedArchive.GetEntry("other.txt")!.FullName));
            // ruleid: csharp.zip-slip
            File.Create(Path.Combine(destDir, typedArchive.GetEntry("other.txt").FullName));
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
            // ruleid: csharp.zip-slip
            using var writer = new StreamWriter(destPath);
            // ruleid: csharp.zip-slip
            using var qWriter = new System.IO.StreamWriter(destPath);
            // ruleid: csharp.zip-slip
            var fileInfo = new FileInfo(destPath);
            // ruleid: csharp.zip-slip
            var qFileInfo = new System.IO.FileInfo(destPath);
            // ruleid: csharp.zip-slip
            var dirInfo = new DirectoryInfo(destPath);
            // ruleid: csharp.zip-slip
            var qDirInfo = new System.IO.DirectoryInfo(destPath);
            _ = (fileInfo, qFileInfo, dirInfo, qDirInfo);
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

    public void RootOnlyPrefixesAndPostGuardReassignment(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine("/", entry.FullName));
            if (!full.StartsWith("/", StringComparison.Ordinal)) throw new IOException("Traversal");
            // Root-only "/" admits every Unix path.
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine("C:\\", entry.FullName));
            if (!full.StartsWith("C:\\", StringComparison.Ordinal)) throw new IOException("Traversal");
            // Drive root "C:\" admits every path on the drive.
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        var root = Path.GetFullPath(destDir);
        var prefix = root + Path.DirectorySeparatorChar;
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith(prefix, StringComparison.Ordinal)) throw new IOException("Traversal");
            full = Path.Combine(root, entry.FullName);
            // Reassigned after the guard: no longer checked.
            // ruleid: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (full.StartsWith(prefix, StringComparison.Ordinal))
            {
                full = Path.Combine(root, entry.FullName);
                // Reassigned inside the positive branch: no longer checked.
                // ruleid: csharp.zip-slip
                entry.ExtractToFile(full);
            }
        }

        // Checking EndsWith for a non-separator does not guarantee a trailing directory separator.
        var badPrefix = Path.GetFullPath(destDir);
        if (!badPrefix.EndsWith(".zip", StringComparison.Ordinal))
        {
            badPrefix += Path.DirectorySeparatorChar;
        }
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(badPrefix, entry.FullName));
            if (!full.StartsWith(badPrefix, StringComparison.Ordinal)) throw new IOException("Traversal");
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

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith(prefix, StringComparison.Ordinal)) return;
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith(prefix, StringComparison.Ordinal))
            {
                Console.WriteLine("skip");
                continue;
            }
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (!full.StartsWith(prefix, StringComparison.Ordinal))
            {
                Console.WriteLine("abort");
                return;
            }
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var target = Path.GetFullPath(Path.Combine(root, entry.FullName));
            if (target.StartsWith(prefix, StringComparison.Ordinal))
            {
                // ok: csharp.zip-slip
                entry.ExtractToFile(target);
            }
        }
    }

    public void GuardedWithConditionalSeparatorAppend(ZipArchive archive, string extractPath)
    {
        // Canonical Microsoft ExtractToFile containment pattern (parameter + EndsWith(ToString) + +=).
        extractPath = Path.GetFullPath(extractPath);
        if (!extractPath.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal))
            extractPath += Path.DirectorySeparatorChar;
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(extractPath, entry.FullName));
            if (!full.StartsWith(extractPath, StringComparison.Ordinal))
                throw new IOException("Entry is outside the target directory.");
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        // Local with EndsWith(char) + simple addition and positive branch.
        var dest1 = Path.GetFullPath(extractPath);
        if (!dest1.EndsWith(Path.DirectorySeparatorChar))
            dest1 = dest1 + Path.DirectorySeparatorChar;
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            string full;
            full = Path.GetFullPath(Path.Combine(dest1, entry.FullName));
            if (full.StartsWith(dest1, StringComparison.Ordinal))
            {
                // ok: csharp.zip-slip
                entry.ExtractToFile(full);
            }
        }

        // Path.EndsInDirectorySeparator with += and simple addition.
        var dest2 = Path.GetFullPath(extractPath);
        if (!Path.EndsInDirectorySeparator(dest2))
            dest2 += Path.DirectorySeparatorChar;
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(dest2, entry.FullName));
            if (!full.StartsWith(dest2, StringComparison.Ordinal)) continue;
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        var dest3 = Path.GetFullPath(extractPath);
        if (!Path.EndsInDirectorySeparator(dest3))
            dest3 = dest3 + Path.AltDirectorySeparatorChar;
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(dest3, entry.FullName));
            if (!full.StartsWith(dest3, StringComparison.Ordinal)) return;
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }
    }

    public void GuardedWithAlternateSeparators(ZipArchive archive, string destDir)
    {
        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!full.StartsWith(destDir + Path.AltDirectorySeparatorChar, StringComparison.Ordinal)) continue;
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!full.StartsWith(destDir + Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal)) continue;
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!full.StartsWith(destDir + '/', StringComparison.Ordinal)) continue;
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!full.StartsWith(destDir + '\\', StringComparison.Ordinal)) continue;
            // ok: csharp.zip-slip
            entry.ExtractToFile(full);
        }

        foreach (ZipArchiveEntry entry in archive.Entries)
        {
            var full = Path.GetFullPath(Path.Combine(destDir, entry.FullName));
            if (!full.StartsWith(destDir + "\\", StringComparison.Ordinal)) continue;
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
            // StreamWriter(Stream) overload using the entry stream directly is not a path sink.
            // ok: csharp.zip-slip
            using var sw = new StreamWriter(entry.Open());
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

const fs = require('node:fs');
const fsp = require('node:fs/promises');
const { writeFileSync: _unusedWfs, mkdirSync, renameSync } = require('node:fs');
const path = require('node:path');
const { basename: pathBasename, sep } = require('node:path');
const tar = require('tar');
const AdmZip = require('adm-zip');
const unzipper = require('unzipper');
const JSZip = require('jszip');
const yauzl = require('yauzl');
const customArchive = require('./custom-archive');
const customFs = require('./custom-fs');

// --- node-tar ---

function unsafeTarPreservePaths(archive, dest) {
  // ruleid: js.zip-slip
  tar.x({ file: archive, cwd: dest, preservePaths: true });
  // ruleid: js.zip-slip
  tar.extract({ file: archive, cwd: dest, preservePaths: true });
  // ruleid: js.zip-slip
  tar.x({ file: archive, cwd: dest, P: true });
  // ruleid: js.zip-slip
  tar.extract({ file: archive, cwd: dest, P: true });
  // ruleid: js.zip-slip
  require('tar').x({ file: archive, cwd: dest, preservePaths: true });
  // ruleid: js.zip-slip
  require('tar').extract({ file: archive, cwd: dest, preservePaths: true });

  const opts = { file: archive, cwd: dest, preservePaths: true };
  // ruleid: js.zip-slip
  tar.x(opts);

  const opts2 = { file: archive, cwd: dest };
  opts2.preservePaths = true;
  // ruleid: js.zip-slip
  tar.extract(opts2);

  const opts3 = { file: archive, cwd: dest };
  opts3.P = true;
  // ruleid: js.zip-slip
  tar.x(opts3);

  const shared = { preservePaths: true };
  // ruleid: js.zip-slip
  tar.x({ file: archive, cwd: dest, ...shared });

  // ruleid: js.zip-slip
  const u1 = new tar.Unpack({ cwd: dest, preservePaths: true });
  // ruleid: js.zip-slip
  const u2 = new tar.UnpackSync({ cwd: dest, P: true });
  return [u1, u2];
}

function unsafeTarManual(archive, dest) {
  tar.t({
    file: archive,
    onentry(entry) {
      // ruleid: js.zip-slip
      entry.pipe(fs.createWriteStream(path.join(dest, entry.path)));
    },
  });

  tar.list({
    file: archive,
    onReadEntry: (entry) => {
      const outPath = path.resolve(dest, entry.path);
      // ruleid: js.zip-slip
      fs.writeFileSync(outPath, 'data');
    },
  });

  fs.createReadStream(archive)
    .pipe(new tar.Parse())
    .on('entry', (entry) => {
      // ruleid: js.zip-slip
      entry.pipe(fs.createWriteStream(path.join(dest, entry.path)));
    });

  const parser = new tar.Parse();
  parser.on('entry', (entry) => {
    if (entry.type === 'SymbolicLink') {
      // ruleid: js.zip-slip
      fs.symlinkSync(entry.linkpath, path.join(dest, 'safe-link'));
    }
  });
}

function safeTar(archive, dest, nonArchiveEntry) {
  // Default node-tar extraction sanitizes paths (strips leading /, rejects .. and escaping links).
  // ok: js.zip-slip
  tar.x({ file: archive, cwd: dest });
  // ok: js.zip-slip
  tar.extract({ file: archive, cwd: dest, preservePaths: false });
  // ok: js.zip-slip
  tar.extract({ file: archive, cwd: dest, P: false });
  // Creating a tarball with preservePaths is not extraction.
  // ok: js.zip-slip
  tar.c({ file: archive, preservePaths: true }, ['src']);
  // ok: js.zip-slip
  tar.create({ file: archive, preservePaths: true }, ['src']);
  // Look-alike library.
  // ok: js.zip-slip
  customArchive.extract({ file: archive, cwd: dest, preservePaths: true });
  // Unrelated object with a `.path` property outside a tar/unzipper parser callback.
  // ok: js.zip-slip
  fs.writeFileSync(path.join(dest, nonArchiveEntry.path), 'ok');
}

// --- adm-zip ---

async function unsafeAdmZip(archive, dest, tmpSrc) {
  const zip = new AdmZip(archive);
  for (const entry of zip.getEntries()) {
    // ruleid: js.zip-slip
    fs.writeFileSync(path.join(dest, entry.entryName), entry.getData());
    // ruleid: js.zip-slip
    await fs.promises.writeFile(path.join(dest, entry.entryName), entry.getData());
    // ruleid: js.zip-slip
    require('node:fs').writeFileSync(path.join(dest, entry.entryName), entry.getData());
    // ruleid: js.zip-slip
    await require('node:fs').promises.writeFile(path.join(dest, entry.entryName), entry.getData());
    // ruleid: js.zip-slip
    await fs.promises.copyFile(tmpSrc, path.join(dest, entry.entryName));
    // ruleid: js.zip-slip
    require('node:fs').renameSync(tmpSrc, path.join(dest, entry.entryName));
    // ruleid: js.zip-slip
    await require('node:fs').promises.rename(tmpSrc, path.join(dest, entry.entryName));
  }

  zip.getEntries().forEach((entry) => {
    const dirPath = path.resolve(dest, entry.entryName);
    // ruleid: js.zip-slip
    mkdirSync(dirPath, { recursive: true });
  });

  const entries = zip.getEntries();
  for (const entry of entries) {
    // ruleid: js.zip-slip
    const fd = fs.openSync(path.join(dest, entry.entryName), 'w');
    fs.closeSync(fd);
  }
}

function safeAdmZip(archive, dest, tmpSrc, cb) {
  const zip = new AdmZip(archive);
  // Built-in adm-zip extraction methods sanitize paths by default.
  // ok: js.zip-slip
  zip.extractAllTo(dest, true);
  // ok: js.zip-slip
  zip.extractAllToAsync(dest, true, true, cb);
  const first = zip.getEntries()[0];
  // ok: js.zip-slip
  zip.extractEntryTo(first, dest, true, true);

  // Looking up a fixed literal entry name has that fixed name.
  const fixed = zip.getEntry('manifest.json');
  if (fixed) {
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, fixed.entryName), fixed.getData());
  }

  // Writing entry contents to a fixed safe filename is safe (only the path is a sink).
  for (const entry of zip.getEntries()) {
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, 'fixed-output.bin'), entry.getData());
    // Look-alike fs object is not Node.js fs.
    // ok: js.zip-slip
    customFs.writeFileSync(path.join(dest, entry.entryName), entry.getData());
    // ok: js.zip-slip
    customFs.copyFileSync(tmpSrc, path.join(dest, entry.entryName));
  }

  // Look-alike object not created from AdmZip.
  for (const item of customArchive.getEntries()) {
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, item.entryName), 'ok');
  }
}

// --- unzipper ---

async function unsafeUnzipper(archive, buf, dest) {
  fs.createReadStream(archive)
    .pipe(unzipper.Parse())
    .on('entry', (entry) => {
      // ruleid: js.zip-slip
      entry.pipe(fs.createWriteStream(path.join(dest, entry.path)));
    });

  const parser = unzipper.Parse();
  parser.on('entry', (entry) => {
    // ruleid: js.zip-slip
    entry.pipe(fs.createWriteStream(path.join(dest, entry.path)));
  });

  const dir = await unzipper.Open.file(archive);
  for (const file of dir.files) {
    const content = await file.buffer();
    // ruleid: js.zip-slip
    await fsp.writeFile(path.join(dest, file.path), content);
  }

  const memDir = await unzipper.Open.buffer(buf);
  memDir.files.forEach((file) => {
    // ruleid: js.zip-slip
    file.stream().pipe(fs.createWriteStream(path.resolve(dest, file.path)));
  });
}

async function safeUnzipper(archive, dest, customDir) {
  // Built-in unzipper extraction methods sanitize paths by default.
  // ok: js.zip-slip
  fs.createReadStream(archive).pipe(unzipper.Extract({ path: dest }));
  const dir = await unzipper.Open.file(archive);
  // ok: js.zip-slip
  await dir.extract({ path: dest });

  // Non-unzipper object with `.files`.
  for (const file of customDir.files) {
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, file.path), 'ok');
  }
}

// --- jszip ---

async function unsafeJsZip(buf, dest, tmpFile) {
  const zip = await JSZip.loadAsync(buf);
  zip.forEach((relativePath, zipEntry) => {
    if (!zipEntry.dir) {
      // ruleid: js.zip-slip
      fs.writeFileSync(path.join(dest, relativePath), 'data');
    }
  });

  zip.forEach((_rel, zipEntry) => {
    // ruleid: js.zip-slip
    fs.appendFileSync(path.join(dest, zipEntry.name), 'data');
  });

  for (const [name, file] of Object.entries(zip.files)) {
    const content = await file.async('nodebuffer');
    // ruleid: js.zip-slip
    fs.writeFileSync(path.join(dest, name), content);
  }

  for (const name of Object.keys(zip.files)) {
    // ruleid: js.zip-slip
    renameSync(tmpFile, path.join(dest, name));
  }
}

function safeNonJsZip(dest, customMap, customList) {
  for (const name of Object.keys(customMap.files)) {
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, name), 'ok');
  }
  for (const [name] of Object.entries(customMap.files)) {
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, name), 'ok');
  }
  customList.forEach((rel, entry) => {
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, rel), 'ok');
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, entry.name), 'ok');
  });
}

// --- yauzl ---

function unsafeYauzl(archive, buf, fd, dest, tmpSrc) {
  yauzl.open(archive, { decodeStrings: false }, (err, zipfile) => {
    if (err) throw err;
    zipfile.on('entry', (entry) => {
      const name = entry.fileName.toString('utf8');
      // ruleid: js.zip-slip
      fs.writeFileSync(path.join(dest, name), 'data');
    });
  });

  yauzl.fromBuffer(buf, { lazyEntries: true, decodeStrings: false }, (err, zipfile) => {
    if (err) throw err;
    zipfile.on('entry', (entry) => {
      // ruleid: js.zip-slip
      fs.createWriteStream(path.resolve(dest, entry.fileName.toString()));
    });
  });

  const yOpts = { decodeStrings: false };
  yauzl.fromFd(fd, yOpts, (err, zipfile) => {
    if (err) throw err;
    zipfile.on('entry', (entry) => {
      // ruleid: js.zip-slip
      fs.copyFileSync(tmpSrc, path.join(dest, String(entry.fileName)));
    });
  });
}

function safeYauzl(archive, buf, dest) {
  // Default yauzl (decodeStrings: true) calls validateFileName and rejects traversal / absolute paths.
  yauzl.open(archive, { lazyEntries: true }, (err, zipfile) => {
    if (err) throw err;
    zipfile.on('entry', (entry) => {
      // ok: js.zip-slip
      fs.writeFileSync(path.join(dest, entry.fileName), 'data');
    });
  });

  yauzl.fromBuffer(buf, (err, zipfile) => {
    if (err) throw err;
    zipfile.on('entry', (entry) => {
      // ok: js.zip-slip
      fs.writeFileSync(path.join(dest, entry.fileName), 'data');
    });
  });

  yauzl.open(archive, { decodeStrings: true }, (err, zipfile) => {
    if (err) throw err;
    zipfile.on('entry', (entry) => {
      // ok: js.zip-slip
      fs.writeFileSync(path.join(dest, entry.fileName), 'data');
    });
  });

  // Explicit yauzl.validateFileName() check when decodeStrings is false.
  yauzl.open(archive, { decodeStrings: false }, (err, zipfile) => {
    if (err) throw err;
    zipfile.on('entry', (entry) => {
      const name = entry.fileName.toString('utf8');
      if (yauzl.validateFileName(name)) {
        return;
      }
      // ok: js.zip-slip
      fs.writeFileSync(path.join(dest, name), 'data');
    });
  });

  yauzl.open(archive, { decodeStrings: false }, (err, zipfile) => {
    if (err) throw err;
    zipfile.on('entry', (entry) => {
      const name = entry.fileName.toString('utf8');
      if (yauzl.validateFileName(name) !== null) {
        return;
      }
      // ok: js.zip-slip
      fs.writeFileSync(path.join(dest, name), 'data');
    });
  });
}

// --- Sanitizers and broken guards ---

function safeSanitizedExtraction(archive, dest, log) {
  const zip = new AdmZip(archive);
  const root = path.resolve(dest);
  const { basename } = require('node:path');

  for (const entry of zip.getEntries()) {
    // Keeping only the basename removes all directory segments.
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, path.basename(entry.entryName)), entry.getData());
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, path.posix.basename(entry.entryName)), entry.getData());
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, path.win32.basename(entry.entryName)), entry.getData());
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, basename(entry.entryName)), entry.getData());
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, require('node:path').basename(entry.entryName)), entry.getData());
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, require('node:path').posix.basename(entry.entryName)), entry.getData());
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, require('node:path').win32.basename(entry.entryName)), entry.getData());

    // Early-exit containment guard with trailing separator.
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(root + path.sep)) {
      throw new Error('Zip Slip');
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(path.resolve(dest) + '/')) {
      log('blocked', entry.entryName);
      continue;
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(`${root}/`)) {
      continue;
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(`${root}${path.sep}`)) {
      continue;
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(`${root}${path.posix.sep}`)) {
      continue;
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(`${root}${sep}`)) {
      continue;
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(root + path.posix.sep)) {
      continue;
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (target.startsWith(root + path.sep)) {
      // ok: js.zip-slip
      fs.writeFileSync(target, entry.getData());
    }
  }

  // Safe then-branch with an else-branch (throw or autodrain).
  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (target.startsWith(root + path.sep)) {
      // ok: js.zip-slip
      fs.writeFileSync(target, entry.getData());
    } else {
      throw new Error('Zip Slip');
    }
  }

  fs.createReadStream(archive)
    .pipe(unzipper.Parse())
    .on('entry', (entry) => {
      const target = path.resolve(dest, entry.path);
      if (target.startsWith(root + path.sep)) {
        // ok: js.zip-slip
        entry.pipe(fs.createWriteStream(target));
      } else {
        entry.autodrain();
      }
    });

  // Root-inclusive containment guards (both operand orders).
  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (target !== root && !target.startsWith(root + path.sep)) {
      throw new Error('Zip Slip');
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(root + path.sep) && target !== root) {
      continue;
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    const rel = path.relative(root, target);
    if (rel.startsWith('..') || path.isAbsolute(rel)) {
      continue;
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  // Reversed || order and positive && forms of path.relative guard.
  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    const rel = path.relative(root, target);
    if (path.isAbsolute(rel) || rel.startsWith('..')) {
      continue;
    }
    // ok: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    const rel = path.relative(root, target);
    if (!rel.startsWith('..') && !path.isAbsolute(rel)) {
      // ok: js.zip-slip
      fs.writeFileSync(target, entry.getData());
    } else {
      throw new Error('Zip Slip');
    }
  }

  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    const rel = path.relative(root, target);
    if (!path.isAbsolute(rel) && !rel.startsWith('..')) {
      // ok: js.zip-slip
      fs.writeFileSync(target, entry.getData());
    }
  }
  return pathBasename('a');
}

function unsafeBrokenGuards(archive, dest, suffix) {
  const zip = new AdmZip(archive);
  const root = path.resolve(dest);

  for (const entry of zip.getEntries()) {
    // Missing trailing separator allows sibling-directory bypass (e.g. /dest-evil/x).
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(root)) {
      continue;
    }
    // ruleid: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    // Non-separator variable added with '+' does not prevent sibling bypass.
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(root + suffix)) {
      continue;
    }
    // ruleid: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    // Positive startsWith(root + suffix) with non-separator variable is still unsafe.
    const target = path.resolve(dest, entry.entryName);
    if (target.startsWith(root + suffix)) {
      // ruleid: js.zip-slip
      fs.writeFileSync(target, entry.getData());
    }
  }

  for (const entry of zip.getEntries()) {
    // Non-separator variable interpolated in template literal does not prevent sibling bypass.
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(`${root}${suffix}`)) {
      continue;
    }
    // ruleid: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    // Non-separator member expression in template literal does not prevent sibling bypass.
    const target = path.resolve(dest, entry.entryName);
    if (!target.startsWith(`${root}${suffix.value}`)) {
      continue;
    }
    // ruleid: js.zip-slip
    fs.writeFileSync(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    // Writing inside the else branch of a containment check is still unsafe.
    const target = path.resolve(dest, entry.entryName);
    const otherTarget = path.join(dest, entry.entryName);
    if (target.startsWith(root + path.sep)) {
      // Checking `target` does not sanitize a different unchecked path `otherTarget`.
      // ruleid: js.zip-slip
      fs.writeFileSync(otherTarget, entry.getData());
    } else {
      // ruleid: js.zip-slip
      fs.writeFileSync(target, entry.getData());
    }
  }

  for (const entry of zip.getEntries()) {
    // Writing inside the else branch of a path.relative check is still unsafe.
    const target = path.resolve(dest, entry.entryName);
    const rel = path.relative(root, target);
    if (!rel.startsWith('..') && !path.isAbsolute(rel)) {
      // safe branch omitted
    } else {
      // ruleid: js.zip-slip
      fs.writeFileSync(target, entry.getData());
    }
  }

  for (const entry of zip.getEntries()) {
    // Checking only ".." misses absolute entry names passed to path.resolve().
    if (entry.entryName.includes('..')) {
      continue;
    }
    // ruleid: js.zip-slip
    fs.writeFileSync(path.resolve(dest, entry.entryName), entry.getData());
  }
}

// --- Known limits ---

function isInsideDir(root, candidate) {
  return candidate.startsWith(path.resolve(root) + path.sep);
}

function knownLimits(archive, dest, externalTarOpts, fse) {
  const zip = new AdmZip(archive);
  for (const entry of zip.getEntries()) {
    const target = path.resolve(dest, entry.entryName);
    if (!isInsideDir(dest, target)) {
      continue;
    }
    // Path containment check inside a helper function is not recognised.
    // todook: js.zip-slip
    fs.writeFileSync(target, entry.getData());

    // Third-party fs wrappers (such as fs-extra) are not sinks.
    // todoruleid: js.zip-slip
    fse.outputFileSync(path.join(dest, entry.entryName), entry.getData());
  }

  // Tar options built in another function or module are not followed.
  // todoruleid: js.zip-slip
  tar.x(externalTarOpts);
}

module.exports = {
  unsafeTarPreservePaths,
  unsafeTarManual,
  safeTar,
  unsafeAdmZip,
  safeAdmZip,
  unsafeUnzipper,
  safeUnzipper,
  unsafeJsZip,
  safeNonJsZip,
  unsafeYauzl,
  safeYauzl,
  safeSanitizedExtraction,
  unsafeBrokenGuards,
  knownLimits,
};

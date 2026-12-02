import * as fs from 'node:fs';
import fsDefault from 'node:fs';
import { writeFile, copyFile } from 'node:fs/promises';
import path, { basename, isAbsolute, relative, resolve, sep } from 'node:path';
import * as pathNs from 'node:path';
import tarDefault, { extract, Parse } from 'tar';
import * as tarNs from 'tar';
import MyZip from 'adm-zip';
import unzipperMod from 'unzipper';
import JSZipMod from 'jszip';
import yauzlMod from 'yauzl';

export function unsafeTarEsm(archive: string, dest: string) {
  // ruleid: js.zip-slip
  tarDefault.x({ file: archive, cwd: dest, preservePaths: true });
  // ruleid: js.zip-slip
  tarDefault.extract({ file: archive, cwd: dest, preservePaths: true });
  // ruleid: js.zip-slip
  const u1 = new tarDefault.Unpack({ cwd: dest, preservePaths: true });
  // ruleid: js.zip-slip
  const u2 = new tarDefault.UnpackSync({ cwd: dest, preservePaths: true });
  // ruleid: js.zip-slip
  tarNs.extract({ file: archive, cwd: dest, P: true });
  // ruleid: js.zip-slip
  extract({ file: archive, cwd: dest, preservePaths: true });

  tarDefault.t({
    file: archive,
    onentry(entry: { path: string; pipe: (s: fs.WriteStream) => void }) {
      // ruleid: js.zip-slip
      entry.pipe(fs.createWriteStream(resolve(dest, entry.path)));
    },
  });

  fs.createReadStream(archive)
    .pipe(new tarDefault.Parse())
    .on('entry', (entry: { path: string; pipe: (s: fs.WriteStream) => void }) => {
      // ruleid: js.zip-slip
      entry.pipe(fs.createWriteStream(resolve(dest, entry.path)));
    });

  fs.createReadStream(archive)
    .pipe(new Parse())
    .on('entry', (entry: { path: string; pipe: (s: fs.WriteStream) => void }) => {
      // ruleid: js.zip-slip
      entry.pipe(fs.createWriteStream(resolve(dest, entry.path)));
    });
  return [u1, u2];
}

export async function unsafeAdmZipTyped(zip: MyZip, archive: string, dest: string, tmpSrc: string) {
  const localZip = new MyZip(archive);
  for (const entry of localZip.getEntries()) {
    // ruleid: js.zip-slip
    fs.writeFileSync(resolve(dest, entry.entryName), entry.getData());
  }
  for (const entry of zip.getEntries()) {
    // ruleid: js.zip-slip
    await writeFile(resolve(dest, entry.entryName), entry.getData());
    // ruleid: js.zip-slip
    fsDefault.writeFileSync(resolve(dest, entry.entryName), entry.getData());
    // ruleid: js.zip-slip
    fsDefault.copyFileSync(tmpSrc, resolve(dest, entry.entryName));
    // ruleid: js.zip-slip
    fs.copyFileSync(tmpSrc, resolve(dest, entry.entryName));
    // ruleid: js.zip-slip
    await copyFile(tmpSrc, resolve(dest, entry.entryName));
  }
}

export const unsafeAdmZipArrow = (zip: MyZip, dest: string) => {
  for (const entry of zip.getEntries()) {
    // ruleid: js.zip-slip
    fs.writeFileSync(resolve(dest, entry.entryName), entry.getData());
  }
};

export async function unsafeUnzipperEsm(archive: string, dest: string) {
  const zipStream = fs.createReadStream(archive).pipe(unzipperMod.Parse({ forceStream: true }));
  for await (const entry of zipStream) {
    // ruleid: js.zip-slip
    entry.pipe(fs.createWriteStream(path.join(dest, entry.path)));
  }

  const dir = await unzipperMod.Open.file(archive);
  for (const file of dir.files) {
    // ruleid: js.zip-slip
    await writeFile(resolve(dest, file.path), await file.buffer());
  }
}

export async function unsafeJsZipEsm(buf: Buffer, dest: string) {
  const zip = await JSZipMod.loadAsync(buf);
  zip.forEach((relPath: string, entry: JSZipMod.JSZipObject) => {
    if (!entry.dir) {
      // ruleid: js.zip-slip
      fs.writeFileSync(resolve(dest, relPath), 'content');
      // ruleid: js.zip-slip
      fs.writeFileSync(resolve(dest, entry.name), 'content');
    }
  });
  for (const name of Object.keys(zip.files)) {
    // ruleid: js.zip-slip
    fs.writeFileSync(resolve(dest, name), 'content');
  }
  for (const [name] of Object.entries(zip.files)) {
    // ruleid: js.zip-slip
    fs.writeFileSync(resolve(dest, name), 'content');
  }
}

export function unsafeYauzlReader(reader: yauzlMod.RandomAccessReader, size: number, dest: string, archive: string) {
  yauzlMod.fromRandomAccessReader(reader, size, { decodeStrings: false }, (err, zipfile) => {
    if (err || !zipfile) return;
    zipfile.on('entry', (entry) => {
      const target = resolve(dest, entry.fileName.toString('utf8'));
      // ruleid: js.zip-slip
      fs.writeFileSync(target, 'data');
    });
  });

  const opts = { decodeStrings: false };
  yauzlMod.open(archive, opts, (err, zipfile) => {
    if (err || !zipfile) return;
    zipfile.on('entry', (entry) => {
      // ruleid: js.zip-slip
      fs.writeFileSync(resolve(dest, entry.fileName.toString('utf8')), 'data');
    });
  });
}

export async function safeEsmExtraction(archive: string, zip: MyZip, dest: string, tmpSrc: string) {
  // ok: js.zip-slip
  tarDefault.extract({ file: archive, cwd: dest });
  // ok: js.zip-slip
  extract({ file: archive, cwd: dest });
  // ok: js.zip-slip
  zip.extractAllTo(dest, true);

  const root = resolve(dest);
  for (const entry of zip.getEntries()) {
    const safeName = basename(entry.entryName);
    // ok: js.zip-slip
    await writeFile(path.join(dest, safeName), entry.getData());
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, path.basename(entry.entryName)), entry.getData());
    // ok: js.zip-slip
    fs.writeFileSync(path.join(dest, pathNs.basename(entry.entryName)), entry.getData());

    const target = resolve(dest, entry.entryName);
    if (!target.startsWith(`${root}${sep}`)) {
      throw new Error('Path escapes destination');
    }
    // ok: js.zip-slip
    await writeFile(target, entry.getData());
  }

  for (const entry of zip.getEntries()) {
    const target = resolve(dest, entry.entryName);
    const rel = relative(root, target);
    if (rel.startsWith('..') || isAbsolute(rel)) {
      continue;
    }
    // ok: js.zip-slip
    await copyFile(tmpSrc, target);
  }

  for (const entry of zip.getEntries()) {
    const target = resolve(dest, entry.entryName);
    const rel = relative(root, target);
    if (!rel.startsWith('..') && !isAbsolute(rel)) {
      // ok: js.zip-slip
      await writeFile(target, entry.getData());
    }
  }

  for (const entry of zip.getEntries()) {
    const target = resolve(dest, entry.entryName);
    const rel = relative(root, target);
    if (!isAbsolute(rel) && !rel.startsWith('..')) {
      // ok: js.zip-slip
      await writeFile(target, entry.getData());
    }
  }

  yauzlMod.open(archive, { lazyEntries: true }, (err, zipfile) => {
    if (err || !zipfile) return;
    zipfile.on('entry', (entry) => {
      // ok: js.zip-slip
      fs.writeFileSync(path.join(dest, entry.fileName), 'data');
    });
  });
}

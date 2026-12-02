const { writeFileSync, copyFileSync, createReadStream, createWriteStream } = require('node:fs');
const { writeFile } = require('node:fs/promises');
const path = require('node:path');
const Zip = require('adm-zip');
const unzipper = require('unzipper');
const JSZip = require('jszip');
const tar = require('tar');

async function unsafeCjsDestructuredAndRenamed(archive, dest, tmpSrc, buf) {
  // Renamed adm-zip CJS import with standalone destructured fs and fs/promises.
  const zip = new Zip(archive);
  for (const entry of zip.getEntries()) {
    // ruleid: js.zip-slip
    writeFileSync(path.join(dest, entry.entryName), entry.getData());
    // ruleid: js.zip-slip
    await writeFile(path.resolve(dest, entry.entryName), entry.getData());
    // ruleid: js.zip-slip
    copyFileSync(tmpSrc, path.join(dest, entry.entryName));
  }

  // CJS unzipper for-await iteration.
  const zipStream = createReadStream(archive).pipe(unzipper.Parse({ forceStream: true }));
  for await (const entry of zipStream) {
    // ruleid: js.zip-slip
    entry.pipe(createWriteStream(path.join(dest, entry.path)));
  }

  // Direct new tar.Parse().on(...) and factory tar.Parse().on(...) without new.
  new tar.Parse().on('entry', (entry) => {
    // ruleid: js.zip-slip
    entry.pipe(createWriteStream(path.join(dest, entry.path)));
  });

  tar.Parse().on('entry', (entry) => {
    // ruleid: js.zip-slip
    entry.pipe(createWriteStream(path.join(dest, entry.path)));
  });

  createReadStream(archive)
    .pipe(tar.Parse())
    .on('entry', (entry) => {
      // ruleid: js.zip-slip
      entry.pipe(createWriteStream(path.join(dest, entry.path)));
    });

  // JSZip instance new JSZip().loadAsync(buf), two-step instance loadAsync, and .then() callback.
  const loaded = await new JSZip().loadAsync(buf);
  loaded.forEach((relPath, entry) => {
    if (!entry.dir) {
      // ruleid: js.zip-slip
      writeFileSync(path.join(dest, relPath), 'data');
      // ruleid: js.zip-slip
      writeFileSync(path.join(dest, entry.name), 'data');
    }
  });

  const inst = new JSZip();
  const loaded2 = await inst.loadAsync(buf);
  loaded2.forEach((relPath, entry) => {
    if (!entry.dir) {
      // ruleid: js.zip-slip
      writeFileSync(path.join(dest, relPath), 'data');
      // ruleid: js.zip-slip
      writeFileSync(path.join(dest, entry.name), 'data');
    }
  });

  await JSZip.loadAsync(buf).then((z) => {
    z.forEach((relPath, entry) => {
      // ruleid: js.zip-slip
      writeFileSync(path.join(dest, relPath), 'data');
      // ruleid: js.zip-slip
      writeFileSync(path.join(dest, entry.name), 'data');
    });
    for (const name of Object.keys(z.files)) {
      // ruleid: js.zip-slip
      writeFileSync(path.join(dest, name), 'data');
    }
  });
}

function safeCjsDestructured(archive, dest) {
  const zip = new Zip(archive);
  // ok: js.zip-slip
  zip.extractAllTo(dest, true);
  for (const entry of zip.getEntries()) {
    // ok: js.zip-slip
    writeFileSync(path.join(dest, path.basename(entry.entryName)), entry.getData());
  }
}

module.exports = { unsafeCjsDestructuredAndRenamed, safeCjsDestructured };

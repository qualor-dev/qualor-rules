// Standalone file with no CORS library imports: a local helper named `cors` must stay quiet.
function cors(options) {
  return options;
}

function safeLookalikeCorsHelper() {
  // ok: js.cors-credentials
  const a = cors({ credentials: true });
  // ok: js.cors-credentials
  const opts = { origin: '*', credentials: true };
  const b = cors(opts);
  return [a, b];
}

// A manual wildcard + credentials header pair still triggers without any CORS library import.
function unsafeManualHeaderWithoutImports(res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  // ruleid: js.cors-credentials
  res.setHeader('Access-Control-Allow-Credentials', 'true');
}

module.exports = { safeLookalikeCorsHelper, unsafeManualHeaderWithoutImports };

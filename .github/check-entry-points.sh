#!/usr/bin/env bash
#
# Check that both published builds load and agree on what they export.
#
# The package ships an ESM and a CommonJS build, and its `exports` map hands
# `import` one and `require` the other. A build that loads in one format and not
# the other, or exports a symbol from only one, type-checks and passes the test
# suite, which runs against the source; this is the only step that loads the
# files a consumer gets.
#
# Run from the repository root, after `npm run build`.
#
# Shared by ci.yml and release.yml so the two cannot drift apart.

set -euo pipefail

node -e 'import("./dist/index.js").then(m => {
  const cjs = require("./dist/index.cjs");
  const esm = Object.keys(m).sort(), req = Object.keys(cjs).sort();
  if (esm.length === 0) throw new Error("ESM build exports nothing");
  if (JSON.stringify(esm) !== JSON.stringify(req)) {
    throw new Error("ESM and CJS export different symbols");
  }
  console.log(`both builds export ${esm.length} symbols`);
})'

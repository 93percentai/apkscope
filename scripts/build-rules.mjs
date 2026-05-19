#!/usr/bin/env node
// Regenerate src/data/rules.ts from src/data/rules.yar.
import { readFileSync, writeFileSync } from "node:fs";

const src = readFileSync("./src/data/rules.yar", "utf8");
const body = src.replace(/`/g, "\\`").replace(/\$\{/g, "\\${");
writeFileSync(
  "./src/data/rules.ts",
  "// Auto-generated from rules.yar by scripts/build-rules.mjs. Do not edit by hand.\n" +
    "export default String.raw`" +
    body +
    "`;\n",
);
console.log("wrote src/data/rules.ts (" + src.length + " bytes)");

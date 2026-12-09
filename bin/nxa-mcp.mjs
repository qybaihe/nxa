#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const localBin = resolve(here, "..", "target", "release", "nxa");
const bin = existsSync(localBin) ? localBin : "nxa";

const res = spawnSync(bin, ["mcp", ...process.argv.slice(2)], { stdio: "inherit" });
process.exit(res.status ?? 1);

#!/usr/bin/env node
import { run } from "./cli.ts";

run(process.argv.slice(2), process.env).then(
  (code) => {
    if (code !== undefined) process.exitCode = code;
  },
  (error: unknown) => {
    // Messages only, never a stack: a stack can hold a connection string.
    process.stderr.write(`open-connect-server: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  },
);

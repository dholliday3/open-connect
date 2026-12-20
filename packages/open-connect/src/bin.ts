#!/usr/bin/env node
import { main } from "@dholliday3/open-connect-postgres/cli";

main(process.argv.slice(2)).then(
  (code) => {
    process.exitCode = code;
  },
  (error: unknown) => {
    // Messages only, never a stack: a stack can hold a connection string.
    process.stderr.write(`open-connect: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  },
);

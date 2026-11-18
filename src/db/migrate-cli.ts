import { parseEnv } from '../config/env.js';
import { runCli } from './migrate-command.js';
import { createPool } from './pool.js';

// Entry point for `pnpm migrate`: node dist/db/migrate-cli.js up | down <n> | status.
// The commands and their exit codes live in migrate-command.ts.

async function main(): Promise<void> {
  const pool = createPool(parseEnv(process.env));
  try {
    process.exitCode = await runCli(process.argv.slice(2), {
      pool,
      out: (line) => process.stdout.write(`${line}\n`),
      err: (line) => process.stderr.write(`${line}\n`),
    });
  } finally {
    await pool.end();
  }
}

await main();

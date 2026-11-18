import { copyFile, mkdir, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(fileURLToPath(import.meta.url), '..', '..');
const SRC_MIGRATIONS = join(ROOT, 'src', 'db', 'migrations');
const DIST_MIGRATIONS = join(ROOT, 'dist', 'db', 'migrations');

// tsc only emits .ts files, so the .sql migrations and their down/ scripts must be copied into
// dist. Cross-platform: avoids shell cp -r, which is not portable to Windows.
async function copySql(from, to) {
  const files = (await readdir(from)).filter((f) => f.endsWith('.sql'));
  await mkdir(to, { recursive: true });
  for (const file of files) {
    await copyFile(join(from, file), join(to, file));
  }
}

async function main() {
  await copySql(SRC_MIGRATIONS, DIST_MIGRATIONS);
  await copySql(join(SRC_MIGRATIONS, 'down'), join(DIST_MIGRATIONS, 'down'));
}

await main();

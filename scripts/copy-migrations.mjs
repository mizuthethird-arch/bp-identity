import { copyFile, mkdir, readdir } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(fileURLToPath(import.meta.url), '..', '..');
const SRC_MIGRATIONS = join(ROOT, 'src', 'db', 'migrations');
const DIST_MIGRATIONS = join(ROOT, 'dist', 'db', 'migrations');

// tsc only emits .ts files, so the .sql migrations must be copied into dist.
// Cross-platform: avoids shell cp -r, which is not portable to Windows.
async function main() {
  const files = (await readdir(SRC_MIGRATIONS)).filter((f) => f.endsWith('.sql'));
  await mkdir(DIST_MIGRATIONS, { recursive: true });
  for (const file of files) {
    await copyFile(join(SRC_MIGRATIONS, file), join(DIST_MIGRATIONS, file));
  }
}

await main();

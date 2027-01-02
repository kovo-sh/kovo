// The command line as a release publishes it: a copy of `packages/cli` whose package.json has the version, and the commit that
// scripts/release-cli-verify.sh stamps. The copy reads its own package.json, so a test runs the real reader of the stamp.
import { cpSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const ROOT = resolve(import.meta.dirname, '..', '..')

/** `load` imports a file of the copy, by its path in the repository; the helpers of the tests are there too. */
export function releasedPackage(t: TestContext, stamp: { version: string; releaseCommit: string }) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-released-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const dir of ['packages/cli', 'tests/helpers'])
    cpSync(join(ROOT, dir), join(root, dir), { recursive: true })
  for (const dir of ['src', 'node_modules']) symlinkSync(join(ROOT, dir), join(root, dir))
  const file = join(root, 'packages/cli/package.json')
  writeFileSync(file, JSON.stringify({ ...JSON.parse(readFileSync(file, 'utf8')), ...stamp }))
  return { load: (path: string): Promise<any> => import(pathToFileURL(join(root, path)).href) }
}

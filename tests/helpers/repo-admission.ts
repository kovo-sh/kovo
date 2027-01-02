/** The two operator manifests that `kovo scan --repo` reads before anything starts: no repo of a test is on either list. */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'

const MANIFESTS = {
  'frozen-blind-targets.json': { targets: ['example/sealed-app'] },
  'oss-corpus-manifest.json': { schema: 'kovo.oss-corpus-manifest/v1', repos: {} },
}

/** @param env the environment of the CLI process, with the `HOME` and the `KOVO_STATE_DIR` of the test */
export function admitTestRepos(env: NodeJS.ProcessEnv): void {
  for (const dir of [join(env['HOME']!, '.config', 'kovo'), env['KOVO_STATE_DIR']!]) {
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    for (const [name, doc] of Object.entries(MANIFESTS))
      writeFileSync(join(dir, name), JSON.stringify(doc), { mode: 0o600 })
  }
}

/**
 * A small app to scan, outside any git checkout. The scan also checks the `origin` remote of its repo, and refuses one
 * that is a local path, so a directory of this checkout would pass or fail by where the checkout was cloned from.
 */
export function makeTestRepo(t: TestContext): string {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-test-repo-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  writeFileSync(join(repo, 'index.js'), '// the source of a small app\n')
  return repo
}

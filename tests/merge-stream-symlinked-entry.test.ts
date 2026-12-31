/**
 * Every script merge-stream.sh starts must run its `main` when the checkout is reached through a symlink. Node gives the
 * module its real path and leaves `process.argv[1]` as typed, so an entry check that compares the two is false there: the
 * script does nothing and exits 0, which the merge reads as "passed".
 *
 * The scripts are read from merge-stream.sh and the shell files it sources, so a new one is covered without an edit here.
 * Each gets an option no script knows and must say something about it; a script that stays silent never ran.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { runNode } from './helpers/drainer-fixture.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const SCRIPTS = resolve(import.meta.dirname, '../scripts')
const timeout = 60_000 // Hang guard, never a speed budget.
/** Ignores options it does not know and prints nothing on the pinned Node: silence proves nothing about it. */
const SILENT_BY_DESIGN = 'lib/node-runtime-pin.mts'

/** The shell text without comment lines and inline `node -e` programs (their arguments are imported, not started). */
const shell = (rel: string): string =>
  readFileSync(join(SCRIPTS, rel), 'utf8')
    .replace(/^\s*#.*$/gm, '')
    .replace(/\bnode (?:--input-type=module )?-e '[^']*'(?:[^\n]*\\\n)*[^\n]*/g, '')

/** Paths under scripts/ of the files with extension `ext` that `rel` names behind a directory: `${DIR}/x`, `$(...)/x`. */
function named(rel: string, ext: string): string[] {
  const inLib = rel.startsWith('lib/')
  const re = new RegExp(String.raw`(\$\{\w+\}|\))/((?:[\w-]+/)*[\w-]+\.${ext})\b`, 'g')
  return [...shell(rel).matchAll(re)].map(([, dir = '', path = '']) => {
    if (dir === '${REPO_ROOT}') return path.replace(/^scripts\//, '')
    return inLib && dir !== '${SCRIPT_DIR}' ? `lib/${path}` : path
  })
}

const MAIN = 'merge-stream.sh'
const shellFiles = [MAIN, ...named(MAIN, 'sh').filter(f => f.startsWith('lib/'))]
const scripts = [...new Set(shellFiles.flatMap(f => named(f, 'm[tj]s')))].sort()

async function start(t: TestContext, script: string, dir: string) {
  const env = hermeticHostEnv(dir, {
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local', disabled: true }] }),
    KOVO_PRIORITIES_SYNC: '1',
  })
  const { code, stdout, stderr } = await runNode(t, [script, '--no-such-option'], env, dir)
  return { code, said: stdout + stderr }
}

test('the scripts are found in merge-stream.sh and in the shell files it sources', () => {
  for (const known of [
    'pool-scheduler.mjs',
    'lib/merge-docker-suite.mts',
    'lib/merge-rc-verdict.mts',
  ])
    assert.ok(scripts.includes(known), `${known} in ${scripts.join(', ')}`)
  for (const script of scripts) assert.ok(existsSync(join(SCRIPTS, script)), script)
})

describe('through a symlinked directory', { concurrency: 4 }, () => {
  for (const script of scripts.filter(s => s !== SILENT_BY_DESIGN))
    test(`${script} runs its main`, { timeout }, async t => {
      const dir = mkdtempSync(join(tmpdir(), 'symlinked-entry-'))
      t.after(() => rmSync(dir, { recursive: true, force: true }))
      symlinkSync(SCRIPTS, join(dir, 'scripts'))
      const linked = await start(t, join(dir, 'scripts', script), dir)
      assert.notEqual(linked.said, '', `exit ${linked.code} without a word: main did not run`)
      const direct = await start(t, join(SCRIPTS, script), dir)
      assert.equal(linked.code, direct.code, linked.said)
    })
})

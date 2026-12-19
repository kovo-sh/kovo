/**
 * Gate unit tracer (`scripts/lib/test-import-trace.mts` + `gate-unit-cache-tracer-hooks.mts`) over real traced unit
 * processes:
 *
 * - A failed resolve records what it probed: the literal path (`absent`) and its dir listing (extension / index
 *   variants), so planting the missing module after a recorded PASS is a miss, never a stale hit.
 * - The git sandbox check treats `GIT_DIR` / `GIT_WORK_TREE` in the child env and URL-form args exactly like an
 *   outside path arg: the git child is an untraced escape and the unit is uncacheable.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { twin as fixtureTwin } from './helpers/gate-unit-tracer-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-absent-gitdir-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

/** A synthetic checkout (`app-a`) holding the tracer and `unit.mjs` (`tests/helpers/gate-unit-tracer-fixture.ts`). */
const twin = (name: string, unit: string) => fixtureTwin(scratch, name, unit)

test('failed ESM resolve: planting the probed module after a recorded PASS is a miss', () => {
  const t = twin('absent-esm', `try { await import('./missing.mjs') } catch {}\n`)
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  assert.equal(t.run().would, 'hit')
  writeFileSync(join(t.root, 'missing.mjs'), 'export {}\n')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:missing.mjs' })
})

test('failed CJS resolve: planting an extension variant of the probed path is a miss', () => {
  const t = twin(
    'absent-cjs',
    `import { createRequire } from 'node:module'\n` +
      `try { createRequire(import.meta.url)('./lib/opt') } catch {}\n`,
  )
  mkdirSync(join(t.root, 'lib'))
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  assert.equal(t.run().would, 'hit')
  writeFileSync(join(t.root, 'lib', 'opt.js'), 'module.exports = 1\n')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:dir:lib' })
})

/** A unit that runs `git <args>` in its own temp dir with `env` merged over its own. */
const gitUnit = (args: string, env: string) =>
  `import { spawnSync } from 'node:child_process'\nimport { mkdtempSync } from 'node:fs'\n` +
  `import { tmpdir } from 'node:os'\nimport { join } from 'node:path'\n` +
  `const cwd = mkdtempSync(join(tmpdir(), 'unit-git-'))\n` +
  `spawnSync('git', ${args}, { cwd, stdio: 'ignore', env: { ...process.env, ${env} } })\n`

test('git sandbox: a GIT_DIR / GIT_WORK_TREE env child escapes like an outside path arg', () => {
  const sandboxed = twin('git-own', gitUnit(`['--version']`, ''))
  assert.deepEqual(sandboxed.run(), { would: 'miss', reason: 'no_entry' })
  const pathArg = twin('git-path-arg', gitUnit(`['-C', process.cwd(), 'status']`, ''))
  assert.deepEqual(pathArg.run(), { would: 'uncacheable', reason: 'untraced_child:git' })
  for (const env of [
    'GIT_DIR: join(process.cwd(), ".git")',
    'GIT_WORK_TREE: process.cwd()',
    'GIT_DIR: "../x"',
  ]) {
    const t = twin(`git-env-${env.slice(0, 7)}-${env.length}`, gitUnit(`['status']`, env))
    assert.deepEqual(t.run(), { would: 'uncacheable', reason: 'untraced_child:git' }, env)
  }
})

test('git sandbox: a URL-form remote arg escapes; a file: URL inside the own dir stays sandboxed', () => {
  const remote = twin('git-url', gitUnit(`['ls-remote', 'https://example.invalid/r.git']`, ''))
  assert.deepEqual(remote.run(), { would: 'uncacheable', reason: 'untraced_child:git' })
  const outside = twin('git-file-url', gitUnit(`['clone', 'file://' + process.cwd(), 'c']`, ''))
  assert.deepEqual(outside.run(), { would: 'uncacheable', reason: 'untraced_child:git' })
  const transport = twin('git-ext', gitUnit(`['ls-remote', 'ext::sh -c true']`, ''))
  assert.deepEqual(transport.run(), { would: 'uncacheable', reason: 'untraced_child:git' })
  const own = twin('git-own-url', gitUnit(`['clone', 'file://' + join(cwd, 'src'), 'c']`, ''))
  assert.deepEqual(own.run(), { would: 'miss', reason: 'no_entry' })
})

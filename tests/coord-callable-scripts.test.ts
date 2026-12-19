import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { isCoordCallableScript, listCoordCallableScripts } from '../scripts/lib/coord-callable.mts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CLI = join(REPO, 'scripts', 'lib', 'coord-callable.mts')

const ANNOTATED = [
  'scripts/kovo-dispatch.mjs',
  'scripts/fleet-snapshot.mts',
  'scripts/coord-backlog.mts',
  'scripts/merge-stream.sh',
  'scripts/parallel-pulse.sh',
  'scripts/pool-scheduler.mjs',
  'scripts/next-council-gate.mjs',
  'scripts/strategic-meta-pulse.mts',
  'scripts/delegate-probe.mts',
  'scripts/coord-backlog-drainer.mts',
]

const scratch = mkdtempSync(join(tmpdir(), 'coord-callable-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

function fixtureRepo(): string {
  const root = mkdtempSync(join(scratch, 'repo-'))
  mkdirSync(join(root, 'scripts', 'lib'), { recursive: true })
  writeFileSync(join(root, 'package.json'), '{}\n')
  writeFileSync(
    join(root, 'scripts', 'a.mts'),
    '#!/usr/bin/env node\n// @coord-callable: do a\nexport {}\n',
  )
  writeFileSync(join(root, 'scripts', 'b.sh'), '# @coord-callable\necho b\n')
  writeFileSync(join(root, 'scripts', 'late.mts'), '\n\n\n// @coord-callable: too late\n')
  writeFileSync(join(root, 'scripts', 'lib', 'plain.mts'), 'export {}\n')
  const outside = join(root, 'outside.mts')
  writeFileSync(outside, '// @coord-callable: escaped\n')
  symlinkSync(outside, join(root, 'scripts', 'escape.mts'))
  symlinkSync(join(root, 'scripts', 'a.mts'), join(root, 'scripts', 'inner-link.mts'))
  return root
}

describe('coord-callable header annotation', () => {
  test('every canonical coordinator CLI is annotated', () => {
    for (const path of ANNOTATED) {
      const verdict = isCoordCallableScript(path, REPO)
      assert.equal(verdict.ok, true, `${path}: ${JSON.stringify(verdict)}`)
      if (verdict.ok) assert.ok(verdict.reason.length > 0, path)
    }
    const listed = listCoordCallableScripts(REPO).map(s => s.path)
    for (const path of ANNOTATED) assert.ok(listed.includes(path), path)
  })

  test('unmarked scripts reject', () => {
    assert.deepEqual(isCoordCallableScript('scripts/proof-gt-replay.mts', REPO), {
      ok: false,
      code: 'unmarked',
    })
  })

  test('traversal, foreign absolute paths, missing files and escaping symlinks fail closed', () => {
    const root = fixtureRepo()
    assert.deepEqual(isCoordCallableScript('../package.json', root), {
      ok: false,
      code: 'outside_scripts',
    })
    assert.deepEqual(isCoordCallableScript('scripts/../package.json', root), {
      ok: false,
      code: 'outside_scripts',
    })
    assert.deepEqual(isCoordCallableScript('package.json', root), {
      ok: false,
      code: 'outside_scripts',
    })
    assert.deepEqual(isCoordCallableScript('scripts', root), { ok: false, code: 'outside_scripts' })
    assert.deepEqual(isCoordCallableScript(join(REPO, 'scripts', 'kovo-dispatch.mjs'), root), {
      ok: false,
      code: 'outside_scripts',
    })
    assert.deepEqual(isCoordCallableScript('scripts/nope.mts', root), {
      ok: false,
      code: 'missing_file',
    })
    assert.deepEqual(isCoordCallableScript('scripts/lib', root), {
      ok: false,
      code: 'missing_file',
    })
    assert.deepEqual(isCoordCallableScript('scripts/escape.mts', root), {
      ok: false,
      code: 'symlink_escape',
    })
    assert.deepEqual(isCoordCallableScript('scripts/late.mts', root), {
      ok: false,
      code: 'unmarked',
    })
    assert.deepEqual(isCoordCallableScript('scripts/lib/plain.mts', root), {
      ok: false,
      code: 'unmarked',
    })
    assert.deepEqual(isCoordCallableScript('scripts/a.mts', root), { ok: true, reason: 'do a' })
    assert.deepEqual(isCoordCallableScript(join(root, 'scripts', 'b.sh'), root), {
      ok: true,
      reason: '',
    })
    assert.deepEqual(isCoordCallableScript('scripts/inner-link.mts', root), {
      ok: true,
      reason: 'do a',
    })
    assert.deepEqual(
      listCoordCallableScripts(root).map(s => s.path),
      ['scripts/a.mts', 'scripts/b.sh', 'scripts/inner-link.mts'],
    )
  })

  test('real-process CLI: verdict exit codes and --list', () => {
    const root = fixtureRepo()
    const run = (...args: string[]) =>
      spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', timeout: 5000 })
    const ok = run('scripts/a.mts', '--repo', root)
    assert.equal(ok.status, 0, ok.stderr)
    assert.deepEqual(JSON.parse(ok.stdout), { ok: true, reason: 'do a' })
    const bad = run('scripts/escape.mts', '--repo', root)
    assert.equal(bad.status, 1, bad.stderr)
    assert.deepEqual(JSON.parse(bad.stdout), { ok: false, code: 'symlink_escape' })
    const list = run('--list', '--repo', root)
    assert.equal(list.status, 0, list.stderr)
    assert.deepEqual(
      JSON.parse(list.stdout).map((s: { path: string }) => s.path),
      ['scripts/a.mts', 'scripts/b.sh', 'scripts/inner-link.mts'],
    )
    assert.equal(run().status, 2)
  })
})

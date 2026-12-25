/**
 * Per-clause controls of the two lab fork custody rules (`scripts/static-invariants/lab-*.mts`): the shared runner test
 * only proves that each whole violating fixture fails, so every banned shape is planted alone here.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, test } from 'node:test'
import { createRepoContext, type RepoInvariant } from '../scripts/check-repo-invariants.mts'
import { invariant as custody } from '../scripts/static-invariants/lab-fork-custody-and-ingress.mts'
import { invariant as writer } from '../scripts/static-invariants/lab-run-record-single-writer.mts'

const scratch = mkdtempSync(join(tmpdir(), 'kovo-lab-static-guards-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

function check(rule: RepoInvariant, files: Readonly<Record<string, string>>): readonly string[] {
  const root = mkdtempSync(join(scratch, 't-'))
  for (const [rel, text] of Object.entries({ ...rule.fixtures.clean, ...files })) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return rule.check(createRepoContext(root))
}

const LAB_FILE = 'src/server/runtime/lab/planted.ts'

test('single writer: every call, by-value or renamed use outside the supervisor is flagged', () => {
  for (const src of [
    'writeLabRunRecord(dir, record)',
    'runner.removeLabRunRecord(dir, id)',
    "runner['removeLabRunRecord'](dir, id)",
    'const port = { persist: writeLabRunRecord }',
    "import { writeLabRunRecord as persist } from './x.ts'",
  ])
    assert.equal(check(writer, { [LAB_FILE]: src }).length, 1, src)
  for (const src of [
    "import { writeLabRunRecord } from './x.ts'",
    'type Write = typeof writeLabRunRecord',
    '// writeLabRunRecord(dir, record)',
  ])
    assert.deepEqual(check(writer, { [LAB_FILE]: src }), [], src)
})

test('fork custody: each banned shape is flagged alone', () => {
  for (const src of [
    "const argv = ['--publish', '80']",
    'const flag = `--publish=${port}`',
    'const flag = `${prefix} --publish ${port}`',
    'spawn(FORK_INGRESS_RELAY_SCRIPT)',
    'void unwatch()',
    'void collector.unwatch(ids).catch(log)',
    'collector.unwatch(ids)',
    'const off = () => void collector.unwatch(ids)',
    'rss.sample(run, () => measureForkSetRss(docker, own, signal))',
    'rss.sampleWithin(run, lifetime, s => measureForkSetRss(docker, own, other))',
    'await measureForkSetRss(docker, own, signal)',
    'const measure = measureForkSetRss',
  ])
    assert.equal(check(custody, { [LAB_FILE]: src }).length, 1, src)
  for (const src of [
    '// --publish, FORK_INGRESS_RELAY_SCRIPT',
    "const argv = ['pg_isready', '-p', String(port)]",
    'const answer = collector.unwatch(ids)',
    'const off = () => collector.unwatch(ids)',
    'rss.sampleWithin(run, lifetime, async s => { return measureForkSetRss(docker, own, s) })',
  ])
    assert.deepEqual(check(custody, { [LAB_FILE]: src }), [], src)
})

test('fork custody: the relay and rss clauses reach all of src, the unwatch clause only the lab', () => {
  const elsewhere = (src: string) => check(custody, { 'src/server/verify/planted.ts': src })
  assert.equal(elsewhere('spawn(FORK_INGRESS_RELAY_SCRIPT)').length, 1)
  assert.equal(elsewhere('measureForkSetRss(docker, own, signal)').length, 1)
  assert.deepEqual(elsewhere('idle.unwatch()'), [])
})

test('both rules fail closed when the watched declaration is renamed away', () => {
  const records = 'src/server/runtime/sandbox/container-supervisor-records.ts'
  assert.equal(check(writer, { [records]: 'export {}\n' }).length, 2)
  const memory = 'src/server/runtime/lab/lab-fork-memory.ts'
  assert.match(check(custody, { [memory]: 'export {}\n' }).join(), /no longer declares/)
})

/**
 * `check-bl-heuristic-ratchet` against its merge base: the allowance is the base tree scanned on the spot, never a
 * checked-in totals file. Real CLI over real git repos: growth, conserved moves, main vs HEAD~1, every "no base" case
 * (exit 2, never a pass), kernel coverage, and two branches that neither fail nor conflict with each other.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { blRepo, blRepoAt, regexes } from './helpers/bl-ratchet-fixture.ts'

const FACTORY = join(import.meta.dirname, '../scripts/bitter-lesson-factory.mts')
const A = 'src/server/core/a.ts'
const B = 'src/server/core/b.ts'
const APP = 'src/server/app/w.ts'
const KERNEL = 'src/server/kernel/oracles/k.ts'
const BASE = { [A]: regexes(3), [B]: regexes(2), [APP]: regexes(2), [KERNEL]: regexes(1) }

describe('growth over the merge base', () => {
  test('a new hit fails and names the file and delta; an unchanged tree passes', t => {
    const r = blRepo(t, BASE)
    r.commit({ 'docs/x.md': 'x\n' })
    const same = r.ratchet()
    assert.equal(same.status, 0, same.stderr)
    assert.match(same.stdout, /PASS bl-heuristic ratchet: regexHits 8\/8/)
    r.commit({ [B]: regexes(4) })
    const grown = r.ratchet()
    assert.equal(grown.status, 1, grown.stdout)
    assert.match(grown.stderr, /src\/server\/core\/: regexHits 5 -> 7 \(\+2\)/)
    assert.match(grown.stderr, /^ {2}src\/server\/core\/b\.ts: regexHits \+2, wordlistSets 0$/m)
    assert.doesNotMatch(grown.stderr, /core\/a\.ts/)
  })

  test('an uncommitted hit on a branch counts', t => {
    const r = blRepo(t, BASE)
    r.commit({ 'docs/x.md': 'x\n' })
    r.write({ 'src/server/core/new.ts': regexes(1) })
    assert.equal(r.ratchet().status, 1)
  })

  test('within one subdir a moved hit or a renamed file nets to zero; across subdirs it fails', t => {
    const r = blRepo(t, BASE)
    r.commit({ [A]: regexes(1), [B]: regexes(4) })
    assert.equal(r.ratchet().status, 0)
    r.commit({ [A]: null, 'src/server/core/renamed.ts': regexes(1) })
    assert.equal(r.ratchet().status, 0)
    r.commit({ [B]: regexes(3), [APP]: regexes(3) })
    const across = r.ratchet()
    assert.equal(across.status, 1, across.stdout)
    assert.match(across.stderr, /src\/server\/app\/: regexHits 2 -> 3 \(\+1\)/)
  })

  test('a kernel file with a new hit fails', t => {
    const r = blRepo(t, BASE)
    r.commit({ [KERNEL]: regexes(2) })
    const grown = r.ratchet()
    assert.equal(grown.status, 1, grown.stdout)
    assert.match(grown.stderr, /src\/server\/kernel\/oracles\/k\.ts: regexHits \+1/)
  })

  test('a deleted file leaves no allowance behind once the deletion is on main', t => {
    const r = blRepo(t, BASE)
    r.commit({ [A]: null })
    assert.equal(r.ratchet().status, 0)
    r.git('checkout', '-q', 'main')
    r.git('merge', '-q', '--ff-only', 'agents/x')
    r.fetchMain()
    r.git('checkout', '-qb', 'agents/y')
    r.commit({ [B]: regexes(3) }) // core 3 <= the 5 it held before the deletion landed
    const grown = r.ratchet()
    assert.equal(grown.status, 1, grown.stdout)
    assert.match(grown.stderr, /src\/server\/core\/: regexHits 2 -> 3/)
  })

  test('test files never count, on either side', t => {
    const r = blRepo(t, { ...BASE, 'src/server/core/a.test.ts': regexes(5) })
    r.commit({ [A]: regexes(4), 'src/server/core/__tests__/z.ts': regexes(9) })
    const grown = r.ratchet()
    assert.equal(grown.status, 1)
    assert.match(grown.stderr, /src\/server\/core\/: regexHits 5 -> 6/)
  })
})

describe('which base', () => {
  test('on main a new hit fails against HEAD~1, also when the gate names HEAD itself as the base', t => {
    const r = blRepo(t, BASE)
    r.git('checkout', '-q', 'main')
    const head = r.commit({ [A]: regexes(4) })
    r.fetchMain()
    const envs: Record<string, string>[] = [{}, { KOVO_GATE_BASE_REF: head }]
    for (const env of envs) {
      const grown = r.ratchet([], env)
      assert.equal(grown.status, 1, grown.stdout)
      assert.match(grown.stderr, /HEAD~1/)
      assert.match(grown.stderr, /core\/a\.ts: regexHits \+1/)
    }
  })

  test('on a merge commit of main the base is the first parent, so every merged hit counts', t => {
    const r = blRepo(t, BASE)
    r.commit({ [A]: regexes(4) })
    r.commit({ 'docs/x.md': 'x\n' })
    r.git('checkout', '-q', 'main')
    r.git('merge', '-q', '--no-ff', '-m', 'merge', 'agents/x')
    r.fetchMain()
    assert.equal(r.ratchet().status, 1)
  })

  test('KOVO_GATE_BASE_REF wins over origin/main', t => {
    const r = blRepo(t, BASE)
    const grown = r.commit({ [A]: regexes(4) })
    r.commit({ 'docs/x.md': 'x\n' })
    assert.equal(r.ratchet().status, 1)
    const pinned = r.ratchet([], { KOVO_GATE_BASE_REF: grown })
    assert.equal(pinned.status, 0, pinned.stderr)
  })

  test('changes that landed on main after the fork are never blamed on (or credited to) the branch', t => {
    const r = blRepo(t, BASE)
    r.git('checkout', '-q', 'main')
    r.commit({ [A]: regexes(0), [APP]: regexes(4) }) // main cuts core by 3 and grows app by 2
    r.fetchMain()
    r.git('checkout', '-q', 'agents/x')
    r.commit({ 'docs/x.md': 'x\n' })
    assert.equal(r.ratchet().status, 0)
    r.commit({ [APP]: regexes(3) })
    assert.equal(r.ratchet().status, 1)
  })
})

describe('no base is exit 2, never a pass', () => {
  const noBase = (r: { status: number | null; stdout: string; stderr: string }, why: RegExp) => {
    assert.equal(r.status, 2, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /cannot resolve the base tree/)
    assert.match(r.stderr, why)
    assert.doesNotMatch(r.stdout, /PASS/)
  }

  test('a shallow clone, even when its base commit is present', t => {
    const r = blRepo(t, BASE)
    r.commit({ 'docs/x.md': 'x\n' })
    r.commit({ 'docs/y.md': 'y\n' })
    const parent = mkdtempSync(join(tmpdir(), 'kovo-bl-shallow-'))
    t.after(() => rmSync(parent, { recursive: true, force: true }))
    const clone = (depth: string, name: string) => {
      const src = ['--depth', depth, '-b', 'agents/x', `file://${r.dir}`, name]
      const c = spawnSync('git', ['clone', '-q', ...src], { cwd: parent, encoding: 'utf8' })
      assert.equal(c.status, 0, c.stderr)
      return blRepoAt(join(parent, name))
    }
    noBase(clone('1', 'one').ratchet(), /shallow clone/)
    const two = clone('2', 'two')
    noBase(two.ratchet([], { KOVO_GATE_BASE_REF: two.git('rev-parse', 'HEAD~1') }), /shallow clone/)
  })

  test('no origin/main, an unknown KOVO_GATE_BASE_REF, unrelated histories, a root commit', t => {
    const r = blRepo(t, BASE)
    noBase(r.ratchet(), /has no parent/) // agents/x = main = the root commit
    r.commit({ 'docs/x.md': 'x\n' })
    noBase(r.ratchet([], { KOVO_GATE_BASE_REF: 'no-such-ref' }), /no-such-ref/)
    r.git('update-ref', '-d', 'refs/remotes/origin/main')
    noBase(r.ratchet(), /no merge base of HEAD and origin\/main/)
    r.git('checkout', '-q', '--orphan', 'other')
    r.commit({ 'docs/z.md': 'z\n' })
    noBase(r.ratchet([], { KOVO_GATE_BASE_REF: 'main' }), /no merge base of HEAD and main/)
  })

  test('a missing base blob, a base without the scan root, and a tree outside git', t => {
    const r = blRepo(t, BASE)
    const oid = r.git('rev-parse', `HEAD:${A}`)
    r.commit({ [A]: regexes(1) })
    rmSync(join(r.dir, '.git/objects', oid.slice(0, 2), oid.slice(2)))
    noBase(r.ratchet(), /src\/server\/core\/a\.ts .*missing or unreadable/)
    const json = r.ratchet(['--json'])
    assert.equal(json.status, 2)
    assert.equal(JSON.parse(json.stdout).ok, false)

    const bare = blRepo(t, { 'docs/x.md': 'x\n' })
    bare.commit({ [A]: 'export {}\n' })
    noBase(bare.ratchet(), /:src\/server does not exist/)

    const dir = mkdtempSync(join(tmpdir(), 'kovo-bl-nogit-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const outside = blRepoAt(dir)
    outside.write(BASE)
    noBase(outside.ratchet([], { GIT_CEILING_DIRECTORIES: tmpdir() }), /no readable HEAD commit/)
  })
})

test('two branches changing different files both pass, merge without a conflict, and pass merged', t => {
  const r = blRepo(t, BASE)
  r.commit({ [A]: regexes(1) }, 'cut core')
  assert.equal(r.ratchet().status, 0)
  r.git('checkout', '-qb', 'agents/y', 'main')
  r.commit({ [APP]: regexes(1) }, 'cut app')
  assert.equal(r.ratchet().status, 0)
  assert.deepEqual(
    readdirSync(r.dir).filter(f => f !== '.git'),
    ['src'],
    'the ratchet writes no totals file for branches to conflict on',
  )
  r.git('checkout', '-q', 'main')
  r.git('merge', '-q', '--no-ff', '-m', 'x', 'agents/x')
  r.git('merge', '-q', '--no-ff', '-m', 'y', 'agents/y')
  const merged = r.ratchet([], { KOVO_GATE_BASE_REF: 'origin/main' })
  assert.equal(merged.status, 0, merged.stderr)
  assert.match(merged.stdout, /regexHits 5\/8/)
})

test("a member's cut composes with hits main moved into the same file after the fork", t => {
  const filler = '// a\n// b\n// c\n// d\n'
  const r = blRepo(t, { [A]: regexes(3) + filler, [B]: regexes(2, 'moved') })
  r.commit({ [A]: filler }, 'cut every hit of a.ts')
  r.git('checkout', '-q', 'main')
  r.commit({ [A]: regexes(3) + filler + regexes(2, 'moved'), [B]: null }, 'move b.ts into a.ts')
  r.fetchMain()
  r.git('merge', '-q', '--no-ff', '-m', 'x', 'agents/x')
  const merged = r.ratchet()
  assert.equal(merged.status, 0, merged.stderr)
  assert.match(merged.stdout, /regexHits 2\/5/)
})

test('bitter-lesson-factory --record-wave measures the same base; growth and a missing base are refused', t => {
  const r = blRepo(t, BASE)
  const base = r.git('rev-parse', 'HEAD')
  const out = mkdtempSync(join(tmpdir(), 'kovo-bl-factory-'))
  t.after(() => rmSync(out, { recursive: true, force: true }))
  const replay = join(out, 'replay.json')
  const totals = { regressions: 0, cleanTwinFPs: 0, replayed: 1, cleanTwinSnapshotsEvaluated: 1 }
  const report = (outcome: string, gaps: readonly string[] = []) =>
    writeFileSync(replay, JSON.stringify({ outcome, gaps, totals }))
  report('complete')
  const { KOVO_GATE_BASE_REF: _base, ...env } = process.env
  const record = (id: string) =>
    spawnSync(
      process.execPath,
      [
        ...[FACTORY, '--record-wave', '--id', id, '--cluster', 'core', '--sha', base],
        ...['--replay-json', replay, '--ledger', join(out, 'ledger.json')],
      ],
      { cwd: r.dir, env: { ...env, KOVO_STATIC_CHECK_CACHE: 'off' }, encoding: 'utf8' },
    )
  assert.equal(record('w0').status, 2, 'HEAD is the root commit: no base')
  r.commit({ [A]: regexes(1) })
  report('incomplete', ['cohort_without_clean_twin'])
  const partial = record('w1')
  assert.equal(partial.status, 1, partial.stdout)
  assert.match(partial.stderr, /replay outcome=incomplete cohort_without_clean_twin/)
  report('complete')
  const ok = record('w1')
  assert.equal(ok.status, 0, ok.stderr)
  const { recorded } = JSON.parse(ok.stdout)
  assert.deepEqual(recorded.delta.cluster, { regexHits: -2, wordlistSets: 0 })
  assert.equal(recorded.baseline.commit, base)
  r.commit({ [APP]: regexes(5) })
  const grown = record('w2')
  assert.equal(grown.status, 1, grown.stdout)
  assert.match(grown.stderr, /heuristics grew vs base/)
})

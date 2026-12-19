/**
 * scripts/merge-batch.mjs SPLIT-COST b: a red (non-MAIN_RED) batch ejects the set of members owning its failing test
 * files (a member's own diff touches the test, or the test's import closure) and re-gates the rest as ONE batch; an
 * owner reaching a failing file no other member reaches is blamed, owners sharing every file are gated solo. An
 * ambiguous attribution or a red re-gate falls back to the solo fan-out.
 * Hermetic: real temp git repos + the real test-impact closure; injected gate / base re-run; no network.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  attributeFailingTests,
  closureReach,
  type GitRunner,
  type OwnedBranch,
} from '../scripts/lib/merge-batch-blame.mts'
import { runBlameEjection } from '../scripts/lib/merge-batch-solo-fanout.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'merge-batch.mjs')).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'blame-test',
  GIT_AUTHOR_EMAIL: 'blame@test.local',
  GIT_COMMITTER_NAME: 'blame-test',
  GIT_COMMITTER_EMAIL: 'blame@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const OWNED = 'tests/owned.test.ts'
const CLOSURE = 'tests/closure.test.ts'

/** Base: src/lib.ts + a test importing it. Each branch commits `<name>.md` (graph-scoped) plus its `extra` files. */
function setup(t: TestContext, branches: Record<string, Record<string, string>>) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-blame-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-blame-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (files: Record<string, string>, msg: string) => {
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  write(
    {
      'src/lib.ts': 'export const v = 1\n',
      [CLOSURE]: "import { v } from '../src/lib.ts'\nconsole.log(v)\n",
    },
    'base',
  )
  for (const [name, extra] of Object.entries(branches)) {
    git('checkout', '-q', '-b', name, 'main')
    write({ [`${name}.md`]: `${name}\n`, ...extra }, name)
  }
  git('checkout', '-q', 'main')
  const has = (sha: string, name: string) =>
    spawnSync('git', ['cat-file', '-e', `${sha}:${name}.md`], { cwd: repo, env: GIT_ENV })
      .status === 0
  const members = (sha: string) => Object.keys(branches).filter(n => has(sha, n))
  const log = (label: string, failing: string) => {
    const p = join(stateDir, `${label}.log`)
    writeFileSync(p, `FAIL ${failing}\n`)
    return p
  }
  return { repo, stateDir, git, members, log }
}

type Env = ReturnType<typeof setup>
type GateReq = { tipSha: string; branches: string[] }
type Row = { branch: string; status: string; note: string }

/** Gate: red when the tip holds any `bad` member (log names `failing`); records every gated member list. */
function gateOf(env: Env, isRed: (members: string[]) => boolean, failing: string) {
  const gated: string[][] = []
  const gate = async ({ tipSha, branches }: GateReq) => {
    gated.push(branches)
    return isRed(env.members(tipSha))
      ? { ok: false, logPath: env.log(`gate-${branches.join('-')}`, failing) }
      : { ok: true }
  }
  return { gate, gated }
}

async function run(env: Env, branches: string[], gate: unknown) {
  const errLines: string[] = []
  const write = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    errLines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        branches,
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        opusReview: false,
      },
      {
        gate,
        kernelReview: () => ({ ok: true }),
        skipSync: true,
        // Every failing file passes on base: branch-caused (never MAIN_RED / FLAKY).
        rerunOnBase: async () => ({ kind: 'conclusive', value: {} }),
      },
    )
    const row = (b: string): Row => s.results.find((r: Row) => r.branch === b)
    return { s, row, stderr: errLines.join('') }
  } finally {
    process.stderr.write = write
  }
}

describe('merge-batch blame ejection (SPLIT-COST b)', () => {
  test('single owner by direct touch: eject it, re-gate the rest once, no solo fan-out', async t => {
    const env = setup(t, { b1: {}, b2: { [OWNED]: 'broken\n' }, b3: {} })
    const { gate, gated } = gateOf(env, m => m.includes('b2'), OWNED)
    const { s, row, stderr } = await run(env, ['b1', 'b2', 'b3'], gate)
    assert.deepEqual(
      gated,
      [
        ['b1', 'b2', 'b3'],
        ['b1', 'b3'],
      ],
      'batch gate + ONE re-gate of the rest',
    )
    assert.deepEqual(s.merged, ['b1', 'b3'])
    assert.equal(row('b2').status, 'GATE_FAILED')
    assert.match(
      row('b2').note,
      /ejected: owns failing tests\/owned\.test\.ts; rest re-gated green/,
    )
    assert.match(
      stderr,
      /^BLAME_EJECT batch=3 branches=b2 proven=b2 tests=tests\/owned\.test\.ts$/m,
    )
    assert.doesNotMatch(stderr, /SOLO_FANOUT/)
  })

  test('single owner by import closure (real test-impact graph): eject the member editing the imported module', async t => {
    const env = setup(t, { b1: { 'src/lib.ts': 'export const v = 2\n' }, b2: {}, b3: {} })
    const { gate, gated } = gateOf(env, m => m.includes('b1'), CLOSURE)
    const { s, row, stderr } = await run(env, ['b1', 'b2', 'b3'], gate)
    assert.deepEqual(gated, [
      ['b1', 'b2', 'b3'],
      ['b2', 'b3'],
    ])
    assert.deepEqual(s.merged, ['b2', 'b3'])
    assert.equal(row('b1').status, 'GATE_FAILED')
    assert.match(
      stderr,
      /^BLAME_EJECT batch=3 branches=b1 proven=b1 tests=tests\/closure\.test\.ts$/m,
    )
  })

  test('two owners share the failing test: both ejected, the rest re-gated together, the owners gated solo', async t => {
    const env = setup(t, {
      b1: { 'src/lib.ts': 'export const v = 2\n' },
      b2: { [CLOSURE]: "import { v } from '../src/lib.ts'\nconsole.log(v, 1)\n" },
      b3: {},
      b4: {},
    })
    const { gate, gated } = gateOf(env, m => m.includes('b1'), CLOSURE)
    const { s, row, stderr } = await run(env, ['b1', 'b2', 'b3', 'b4'], gate)
    assert.match(
      stderr,
      /^BLAME_EJECT batch=4 branches=b1,b2 proven=- tests=tests\/closure\.test\.ts$/m,
    )
    assert.deepEqual(gated.slice(0, 2), [
      ['b1', 'b2', 'b3', 'b4'],
      ['b3', 'b4'],
    ])
    assert.match(stderr, /^SOLO_FANOUT batch=2 /m, 'only the shared owners fan out')
    assert.deepEqual(s.merged, ['b2', 'b3', 'b4'])
    assert.equal(row('b1').status, 'GATE_FAILED')
    assert.doesNotMatch(
      row('b1').note,
      /ejected/,
      'a shared owner is blamed only by its own solo gate',
    )
  })

  test("ambiguous (no member reaches the failing test): today's solo fan-out, unchanged", async t => {
    const env = setup(t, { b1: { [OWNED]: 'broken\n' }, b2: {}, b3: {} })
    const { gate, gated } = gateOf(env, m => m.includes('b1'), 'tests/nobody.test.ts')
    const { s, row, stderr } = await run(env, ['b1', 'b2', 'b3'], gate)
    assert.match(
      stderr,
      /^BLAME_AMBIGUOUS batch=3 reason=no member reaches tests\/nobody\.test\.ts$/m,
    )
    assert.match(stderr, /^SOLO_FANOUT batch=3 /m)
    for (const b of ['b1', 'b2', 'b3'])
      assert.ok(
        gated.some(g => g.join() === b),
        `${b} gated solo`,
      )
    assert.deepEqual(s.merged, ['b2', 'b3'])
    assert.equal(row('b1').status, 'GATE_FAILED')
    assert.doesNotMatch(row('b1').note, /ejected/)
  })

  test('re-gate of the rest fails: owner + rest fall back to the solo fan-out, nobody blamed by attribution', async t => {
    // b2 owns the named test, but b3 is red too (a failure the log does not attribute): the rest re-gate stays red.
    const env = setup(t, { b1: {}, b2: { [OWNED]: 'broken\n' }, b3: {} })
    const { gate, gated } = gateOf(env, m => m.includes('b2') || m.includes('b3'), OWNED)
    const { s, row, stderr } = await run(env, ['b1', 'b2', 'b3'], gate)
    assert.deepEqual(gated.slice(0, 2), [
      ['b1', 'b2', 'b3'],
      ['b1', 'b3'],
    ])
    assert.match(stderr, /^BLAME_EJECT batch=3 branches=b2 /m)
    assert.match(stderr, /^SOLO_FANOUT batch=3 /m)
    for (const b of ['b1', 'b2', 'b3'])
      assert.ok(
        gated.some(g => g.join() === b),
        `${b} gated solo`,
      )
    assert.deepEqual(s.merged, ['b1'])
    for (const b of ['b2', 'b3']) {
      assert.equal(row(b).status, 'GATE_FAILED')
      assert.doesNotMatch(row(b).note, /ejected/, 'blamed by its own solo gate')
    }
  })
})

describe('attributeFailingTests / runBlameEjection units', () => {
  const touched: Record<string, string> = { aa: 'x.ts', bb: 'y.ts', cc: 'z.ts' }
  const git: GitRunner = (_cwd, args) =>
    args[0] === 'merge-base'
      ? { ok: true, out: 'base' }
      : { ok: args.at(-1) !== 'bad', out: touched[args.at(-1) ?? ''] ?? '' }
  const group: OwnedBranch[] = ['aa', 'bb', 'cc'].map(n => ({ name: n, sha: n }))
  const closure = (map: Record<string, string[]>) => ({
    reach: (changed: readonly string[]) =>
      closureReach({
        mode: 'scoped',
        reason: '',
        closureTests: changed.flatMap(f => map[f] ?? []),
      }),
  })

  test('closure owner set / shared / unclaimed / full reach / everyone / carry / unreadable diff', () => {
    const at = (failing: string[], io = closure({ 'y.ts': ['t1', 't2'] }), g = group) =>
      attributeFailingTests(git, '/r', { baseSha: 'base', group: g, failing, baseRed: ['t8'] }, io)
    const owner = (m: OwnedBranch, tests: string[], exclusive = tests) => ({
      member: m,
      tests,
      exclusive,
    })
    assert.deepEqual(at(['t1', 't2']), {
      kind: 'eject',
      owners: [owner(group[1]!, ['t1', 't2'])],
      tests: ['t1', 't2'],
    })
    assert.deepEqual(at(['t1'], closure({ 'y.ts': ['t1'], 'z.ts': ['t1'] })), {
      kind: 'eject',
      owners: [owner(group[1]!, ['t1'], []), owner(group[2]!, ['t1'], [])],
      tests: ['t1'],
    })
    const reach = (branch: string, tests: number, claimed: string[]) =>
      ({ branch, kind: 'closure', tests, claimed }) as const
    assert.deepEqual(at(['t1', 't9']), {
      kind: 'ambiguous',
      reason: 'no member reaches t9',
      reach: [reach('aa', 0, []), reach('bb', 2, ['t1']), reach('cc', 0, [])],
    })
    assert.deepEqual(at([]), {
      kind: 'ambiguous',
      reason: 'no branch-caused failing test file in the gate log',
      reach: [],
    })
    assert.equal(at(['t1', 't8']).kind, 'eject', "base-red files are nobody's")
    const full = { reach: () => closureReach({ mode: 'full', reason: 'kernel', closureTests: [] }) }
    assert.deepEqual(at(['t1'], full), {
      kind: 'ambiguous',
      reason: 'every member reaches a failing test',
      reach: group.map(b => ({ branch: b.name, kind: 'full', reason: 'kernel', claimed: ['t1'] })),
    })
    // A full-reach member is a candidate for every failing file: ejected with the owners, never proven (exclusive).
    const aaFull = {
      reach: (changed: readonly string[]) =>
        closureReach(
          changed.includes('x.ts')
            ? { mode: 'full', reason: 'kernel', closureTests: [] }
            : { mode: 'scoped', reason: '', closureTests: changed.includes('y.ts') ? ['t1'] : [] },
        ),
    }
    assert.deepEqual(at(['t1'], aaFull), {
      kind: 'eject',
      owners: [owner(group[0]!, ['t1'], []), owner(group[1]!, ['t1'], [])],
      tests: ['t1'],
    })
    assert.deepEqual(at(['t9'], aaFull), {
      kind: 'eject',
      owners: [owner(group[0]!, ['t9'], [])],
      tests: ['t9'],
    })
    const all = closure({ 'x.ts': ['t1'], 'y.ts': ['t1'], 'z.ts': ['t1'] })
    assert.deepEqual(at(['t1'], all), {
      kind: 'ambiguous',
      reason: 'every member reaches a failing test',
      reach: group.map(b => reach(b.name, 1, ['t1'])),
    })
    assert.equal(
      at(['t1'], undefined, [group[0]!, { ...group[1]!, carry: true }, group[2]!]).kind,
      'ambiguous',
    )
    assert.match(
      (at(['t1'], undefined, [group[0]!, { name: 'bad', sha: 'bad' }]) as { reason: string })
        .reason,
      /cannot diff bad/,
    )
  })

  test('runBlameEjection: green rest blames proven owners, lands, fans out shared owners; red rest fans out all', async () => {
    const calls: string[] = []
    const io = (pass: boolean) => ({
      regate: async (rest: readonly string[]) => ({
        group: rest.filter(m => m !== 'conflict'),
        pass,
      }),
      isPass: (r: { group: readonly string[]; pass: boolean }) => r.group.length > 0 && r.pass,
      gated: (r: { group: readonly string[] }) => r.group,
      blame: (m: string, tests: readonly string[]) => void calls.push(`blame:${m}:${tests.join()}`),
      land: async (r: { group: readonly string[] }) => void calls.push(`land:${r.group.join()}`),
      fanout: async (g: readonly string[]) => void calls.push(`fanout:${g.join()}`),
      record: (own: { kind: string }) => void calls.push(`record:${own.kind}`),
    })
    const eject = (...owners: [string, string[]][]) => ({
      kind: 'eject' as const,
      owners: owners.map(([member, exclusive]) => ({
        member,
        tests: ['t1', ...exclusive],
        exclusive,
      })),
      tests: ['t1'],
    })
    await runBlameEjection(eject(['o', ['t1']]), ['a', 'o', 'b'], io(true))
    assert.deepEqual(calls.splice(0), ['record:eject', 'blame:o:t1', 'land:a,b'])
    await runBlameEjection(eject(['o', ['t2']], ['p', []]), ['a', 'o', 'p', 'b'], io(true))
    assert.deepEqual(calls.splice(0), ['record:eject', 'blame:o:t2', 'land:a,b', 'fanout:p'])
    await runBlameEjection(eject(['o', ['t1']]), ['a', 'o', 'conflict'], io(false))
    assert.deepEqual(calls.splice(0), ['record:eject', 'fanout:o,a'])
    await runBlameEjection({ kind: 'ambiguous', reason: 'r', reach: [] }, ['a', 'o'], io(true))
    assert.deepEqual(calls.splice(0), ['record:ambiguous', 'fanout:a,o'])
  })
})

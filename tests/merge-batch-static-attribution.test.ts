/**
 * Static attribution rounds (scripts/lib/merge-batch-static-attribution.mts, scripts/lib/merge-batch-solo-fanout.mts
 * `runBlameEjection`): a batch red only in typecheck / static checks ejects every culprit, round by round, and
 * re-gates the healthy members together. The gate and the check runner are injected; the merge-batch cases drive the
 * real runMergeBatch over a temp git repo, and the runner case executes the real node-side command in one.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnGit } from '../scripts/lib/merge-batch-base-rerun-io.mts'
import {
  BATCH_DECISION_LEDGER_FILE,
  type BatchDecisionRow,
} from '../scripts/lib/merge-batch-decision-ledger.mts'
import {
  makeRerunChecksAtCommits,
  type RerunChecksAtCommits,
} from '../scripts/lib/merge-batch-main-red-checks.mts'
import { conclusive, inconclusive } from '../scripts/lib/merge-infra-verdict.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const mb = await import(pathToFileURL(join(ROOT, 'scripts', 'merge-batch.mjs')).href)
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'static',
  GIT_AUTHOR_EMAIL: 'static@test.local',
  GIT_COMMITTER_NAME: 'static',
  GIT_COMMITTER_EMAIL: 'static@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const TYPECHECK = 'typecheck'
const PIN = 'static: repo pins'
const NAMES = ['b1', 'b2', 'b3', 'b4', 'b5', 'b6', 'b7', 'b8']

function tempRepo(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-static-attr-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-static-attr-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, text] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), text)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  return { repo, stateDir, git, commit }
}

/** main plus one branch per name, each adding `<name>.ts`. */
function setup(t: TestContext, names: readonly string[]) {
  const env = tempRepo(t)
  env.commit({ 'lib.ts': 'export const v = 1\n' }, 'base')
  for (const name of names) {
    env.git('checkout', '-q', '-b', name, 'main')
    env.commit({ [`${name}.ts`]: `export const ${name} = 1\n` }, name)
  }
  env.git('checkout', '-q', 'main')
  const has = (sha: string, name: string) =>
    spawnSync('git', ['cat-file', '-e', `${sha}:${name}.ts`], { cwd: env.repo }).status === 0
  return { ...env, members: (sha: string) => names.filter(n => has(sha, n)) }
}
type Env = ReturnType<typeof setup>

const phaseLog = (phase: string, body: string) =>
  [`== ${phase.replace(/^static: /, '')}`, body, '', '== phase summary'].join('\n') +
  `\nworker-gate: FAILED_PHASES=${phase}\n`
const tscLog = (name: string) =>
  phaseLog(TYPECHECK, `${name}.ts(1,14): error TS2322: Type 'number' is not assignable.`)
const pinLog = phaseLog(PIN, '[pins] stale pin: <file>:<name> is no longer a WeakMap')

/** The gate's log for the gated members, or null when they pass. */
type Verdict = (members: readonly string[]) => string | null

async function run(
  env: Env,
  names: readonly string[],
  verdict: Verdict,
  checks: ChecksFake,
  drumLeads: readonly string[] = [],
  priorities: Readonly<Record<string, string>> = {},
) {
  const gated: string[][] = []
  const asked: Array<{ commits: string[][]; phases: readonly string[] }> = []
  const gate = async ({ tipSha, branches }: { tipSha: string; branches: string[] }) => {
    gated.push([...branches].sort()) // the tip also holds whatever landed before
    const log = verdict(env.members(tipSha))
    if (log === null) return { ok: true }
    const logPath = join(env.stateDir, `gate-${gated.length}.log`)
    writeFileSync(logPath, log)
    return { ok: false, logPath }
  }
  const rerunChecksAtCommits: RerunChecksAtCommits = async req => {
    asked.push({ commits: req.commits.map(env.members), phases: req.phases })
    if (checks.kind === 'inconclusive') return inconclusive('remote', 'no node')
    const failingAt = (sha: string) =>
      new Map(req.phases.map(p => [p, checks.red(p, env.members(sha))] as const))
    return conclusive(new Map(req.commits.map(c => [c, { failing: failingAt(c) }] as const)))
  }
  const err: string[] = []
  const realWrite = process.stderr.write
  process.stderr.write = ((chunk: string | Uint8Array) => {
    err.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    const s = await mb.runMergeBatch(
      {
        repo: env.repo,
        branches: names,
        base: 'main',
        remoteGate: 'off',
        stateDir: env.stateDir,
        opusReview: false,
        drumLeads,
        priorities,
      },
      {
        gate,
        rerunChecksAtCommits,
        kernelReview: () => ({ ok: true }),
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
        rerunOnBase: async () => conclusive({}),
        rerunChecksOnBase: async () => conclusive({ failing: new Map() }),
      },
    )
    const file = join(env.stateDir, BATCH_DECISION_LEDGER_FILE)
    const ledger = readFileSync(file, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as BatchDecisionRow)
    const row = (b: string) => s.results.find((r: { branch: string }) => r.branch === b)
    const lines = err.join('').split('\n')
    const attributed = lines.filter(l => l.startsWith('STATIC_ATTRIBUTED '))
    return { merged: [...s.merged].sort(), row, gated, asked, ledger, attributed, lines }
  } finally {
    process.stderr.write = realWrite
  }
}
type ChecksFake =
  | { kind: 'inconclusive' }
  | { kind: 'runs'; red: (phase: string, members: readonly string[]) => boolean }

/** b1 breaks the typecheck (the log cites its line); with b1 gone, b2 breaks a check that cites none. */
const recorded: Verdict = m => (m.includes('b1') ? tscLog('b1') : m.includes('b2') ? pinLog : null)
const b2Alone: ChecksFake = { kind: 'runs', red: (p, m) => p === PIN && m.includes('b2') }
const without = (...out: string[]) => NAMES.filter(n => !out.includes(n))

describe('runMergeBatch: static-only red gates', () => {
  test('a typecheck culprit, then a static culprit with no line: the 6 healthy members land from one re-gate', async t => {
    const env = setup(t, NAMES)
    const r = await run(env, NAMES, recorded, b2Alone)
    assert.deepEqual(r.gated.slice(0, 3), [NAMES, without('b1'), without('b1', 'b2')])
    assert.deepEqual(r.merged, without('b1', 'b2'))
    assert.equal(new Set(r.merged.map(b => r.row(b).sha)).size, 1, 'one landing')
    for (const c of ['b1', 'b2']) {
      assert.ok(
        r.gated.slice(3).some(g => g.join() === c),
        `${c} gated on its own`,
      )
      assert.equal(r.row(c).status, 'GATE_FAILED')
      assert.match(
        r.row(c).note,
        /^gate failed/,
        `${c} settles on its own gate, not on the attribution`,
      )
    }
    assert.equal(r.gated.length, 5, 'three batch gates and one gate per culprit')
    assert.deepEqual(r.asked, [{ commits: [[], ...without('b1').map(n => [n])], phases: [PIN] }])
    assert.deepEqual(r.attributed, [
      'STATIC_ATTRIBUTED batch=8 round=1 by=line branches=b1 phases=typecheck',
      `STATIC_ATTRIBUTED batch=7 round=2 by=rerun branches=b2 phases=${PIN}`,
    ])
    const rows = r.ledger.flatMap(d => (d.kind === 'static_attributed' ? [d] : []))
    assert.deepEqual(
      rows.map(({ batch, round, by, branches, phases }) => ({
        batch,
        round,
        by,
        branches,
        phases,
      })),
      [
        { batch: 8, round: 1, by: 'line', branches: ['b1'], phases: [TYPECHECK] },
        { batch: 7, round: 2, by: 'rerun', branches: ['b2'], phases: [PIN] },
      ],
    )
  })

  test('one round by line: the green re-gate lands the rest and blames the owner without another gate', async t => {
    const env = setup(t, ['b1', 'b2', 'b3'])
    const verdict: Verdict = m => (m.includes('b1') ? tscLog('b1') : null)
    const r = await run(env, ['b1', 'b2', 'b3'], verdict, { kind: 'inconclusive' })
    assert.deepEqual(r.gated, [
      ['b1', 'b2', 'b3'],
      ['b2', 'b3'],
    ])
    assert.deepEqual(r.merged, ['b2', 'b3'])
    assert.match(
      r.row('b1').note,
      /^ejected: typecheck errors in b1\.ts merged with .*rest re-gated green$/,
    )
    assert.deepEqual(r.asked, [])
  })

  test('a red batch with piggybacked tickets is blamed by line too, never split by priority', async t => {
    const env = setup(t, ['b1', 'b2', 'b3'])
    const verdict: Verdict = m => (m.includes('b3') ? tscLog('b3') : null)
    const r = await run(env, ['b1', 'b2', 'b3'], verdict, { kind: 'inconclusive' }, ['b1'])
    assert.deepEqual(r.gated, [
      ['b1', 'b2', 'b3'],
      ['b1', 'b2'],
    ])
    assert.deepEqual(r.merged, ['b1', 'b2'])
    assert.match(r.row('b3').note, /^ejected: typecheck errors in b3\.ts/)
    assert.ok(!r.lines.some(l => l.startsWith('PIGGYBACK_EJECT')))
  })

  const TRIO = ['b1', 'b2', 'b3']
  const CRITICAL = { b1: 'critical' }
  const b2Unnamed: Verdict = m => (m.includes('b2') ? pinLog : null)
  /** The critical / drum lead b1 only ever re-gated without a rider after the first `shared` gates. */
  const leadAlone = (r: Awaited<ReturnType<typeof run>>, shared: number) => {
    const later = r.gated.slice(shared).filter(g => g.includes('b1'))
    assert.deepEqual(later, [['b1']], 'the lead re-gates alone, once')
    assert.ok(r.lines.some(l => l.startsWith('PIGGYBACK_EJECT ')))
  }

  test('a critical lead in an unattributed static red re-gates alone at once: no check re-run, no shared half', async t => {
    const r = await run(setup(t, TRIO), TRIO, b2Unnamed, b2Alone, [], CRITICAL)
    leadAlone(r, 1)
    assert.deepEqual(r.asked, [], 'the lead never waits for a pooled check re-run')
    assert.deepEqual(r.merged, ['b1', 'b3'])
    assert.equal(r.row('b2').status, 'GATE_FAILED')
  })

  test('a critical lead still takes line blame: the named rider leaves in one re-gate', async t => {
    const verdict: Verdict = m => (m.includes('b3') ? tscLog('b3') : null)
    const r = await run(setup(t, TRIO), TRIO, verdict, { kind: 'inconclusive' }, [], CRITICAL)
    assert.deepEqual(r.gated, [TRIO, ['b1', 'b2']])
    assert.deepEqual(r.merged, ['b1', 'b2'])
  })

  test('a drum lead whose check re-run names nobody re-gates alone, never in a half with a rider', async t => {
    const r = await run(setup(t, TRIO), TRIO, b2Unnamed, { kind: 'inconclusive' }, ['b1'])
    leadAlone(r, 1)
    assert.equal(r.asked.length, 1)
    assert.deepEqual(r.merged, ['b1', 'b3'])
  })

  test('a critical lead in an unattributed second round re-gates alone, without a check re-run', async t => {
    const names = ['b1', 'b2', 'b3', 'b4']
    const verdict: Verdict = m => (m.includes('b4') ? tscLog('b4') : b2Unnamed(m))
    const r = await run(setup(t, names), names, verdict, b2Alone, [], CRITICAL)
    assert.deepEqual(r.gated.slice(0, 2), [names, TRIO])
    leadAlone(r, 2)
    assert.deepEqual(r.asked, [])
    assert.deepEqual(r.merged, ['b1', 'b3'])
  })

  test('a culprit named only by the check re-run in round 1 still settles on its own gate', async t => {
    const env = setup(t, ['b1', 'b2', 'b3'])
    const verdict: Verdict = m => (m.includes('b2') ? pinLog : null)
    const r = await run(env, ['b1', 'b2', 'b3'], verdict, b2Alone)
    assert.deepEqual(r.gated, [['b1', 'b2', 'b3'], ['b1', 'b3'], ['b2']])
    assert.deepEqual(r.merged, ['b1', 'b3'])
    assert.match(r.row('b2').note, /^gate failed/)
  })

  const b2Only: Verdict = m => (m.includes('b2') ? pinLog : null)
  const pair: Verdict = m => (m.includes('b1') && m.includes('b4') ? pinLog : null)
  const keeps: ReadonlyArray<readonly [string, Verdict, ChecksFake, RegExp]> = [
    [
      'an inconclusive check run',
      b2Only,
      { kind: 'inconclusive' },
      /inconclusive \(remote: no node\)/,
    ],
    [
      'a check red on base too',
      b2Only,
      { kind: 'runs', red: () => true },
      /no failed check passes/,
    ],
    ['an interaction of two members', pair, { kind: 'runs', red: () => false }, /no member fails/],
    [
      'every member a culprit',
      b2Only,
      { kind: 'runs', red: (_p, m) => m.length > 0 },
      /every member fails/,
    ],
  ]
  for (const [what, verdict, checks, reason] of keeps)
    test(`${what} ejects nobody and keeps the split of the whole batch`, async t => {
      const names = ['b1', 'b2', 'b3', 'b4']
      const r = await run(setup(t, names), names, verdict, checks)
      assert.deepEqual(r.attributed, [])
      assert.match(r.lines.find(l => l.startsWith('STATIC_KEPT ')) ?? '', reason)
      const split = r.ledger.find(d => d.kind === 'binary_split')
      assert.deepEqual(split?.kind === 'binary_split' && split.group, names)
      if (verdict === b2Only) assert.deepEqual(r.merged, ['b1', 'b3', 'b4'])
    })

  test('a member that does not compose on the base keeps the split and runs no check', async t => {
    const { createStaticAttribution } =
      await import('../scripts/lib/merge-batch-static-attribution.mts')
    const attribution = createStaticAttribution({
      git: () => assert.fail('no line, no git read'),
      repo: '/nonexistent',
      compose: (_base, m) =>
        m.name === 'b' ? inconclusive('setup', 'conflict in x.ts') : conclusive('t'),
      rerun: async () => assert.fail('never runs a check'),
      say: () => {},
      record: () => assert.fail('nothing attributed'),
    })
    const group = ['a', 'b', 'c'].map(name => ({ name, sha: name }))
    const red = { baseSha: 'base', tip: 'tip', group, gateLog: pinLog }
    assert.deepEqual(await attribution.round(red, 2), { kind: 'kept' })
  })

  test('an unattributable second round fans out without the first culprit, which gates alone', async t => {
    const r = await run(setup(t, NAMES), NAMES, recorded, { kind: 'inconclusive' })
    const split = r.ledger.find(d => d.kind === 'binary_split')
    assert.deepEqual(split?.kind === 'binary_split' && split.group, without('b1'))
    assert.deepEqual(
      r.gated.slice(1).filter(g => g.includes('b1')),
      [['b1']],
      'b1 never rides with another member again',
    )
    assert.deepEqual(r.merged, without('b1', 'b2'))
    assert.equal(r.row('b1').status, 'GATE_FAILED')
    assert.match(r.row('b1').note, /^gate failed/)
  })

  test('a second round red in the test phase is not attributed: no check re-run', async t => {
    const names = ['b1', 'b2', 'b3', 'b4']
    const tests = 'FAIL tests/x.test.ts\nworker-gate: FAILED_PHASES=fast behavioral suites (full)\n'
    const verdict: Verdict = m =>
      m.includes('b1') ? tscLog('b1') : m.includes('b2') ? tests : null
    const r = await run(setup(t, names), names, verdict, b2Alone)
    assert.deepEqual(r.asked, [])
    assert.deepEqual(r.merged, ['b3', 'b4'])
  })
})

describe('makeRerunChecksAtCommits: the node-side command in a real checkout', () => {
  /** A checkout whose stub gate scripts read `verdicts.json` ({ check?, tsc? } exit codes) of the commit under test. */
  function checkout(t: TestContext) {
    const env = tempRepo(t)
    const read = `JSON.parse(require('fs').readFileSync('verdicts.json','utf8'))`
    const base = env.commit(
      {
        'verdicts.json': '{"check":0,"tsc":0}',
        'tsconfig.json': '{}',
        'package.json': '{"type":"commonjs"}',
        'scripts/worker-gate.sh': [
          'case "$1" in',
          "  --print-static-checks) printf 'pins\\tnode\\tscripts/pins.ts\\nother\\tnode\\tscripts/o.ts\\n';;",
          `  --print-parallelism) echo '{"tscHeapMb":64}';;`,
          'esac',
        ].join('\n'),
        'scripts/run-static-checks.ts': [
          `const code=${read}.check`,
          'console.log(JSON.stringify({results:[{label:"pins",code}]}))',
          'process.exit(code)',
        ].join('\n'),
        'scripts/lib/incremental-tsc.mts': [
          "import { readFileSync } from 'node:fs'",
          "if (!process.env.NODE_OPTIONS?.includes('=64')) process.exit(75)",
          "process.exit(JSON.parse(readFileSync('verdicts.json', 'utf8')).tsc)",
        ].join('\n'),
      },
      'base',
    )
    const at = (name: string, verdicts: object) => {
      env.git('checkout', '-q', '-b', name, base)
      return env.commit({ 'verdicts.json': JSON.stringify(verdicts) }, name)
    }
    return { ...env, base, at }
  }

  async function rerun(env: ReturnType<typeof checkout>, commits: string[]) {
    const calls: string[] = []
    const heads: string[] = []
    const run = makeRerunChecksAtCommits({
      git: spawnGit,
      gate: async () => ({
        placeNodes: async () => ({
          nodes: [{ name: 'w0', host: 'w0', leaseId: 'lease-1', capacity: 1 }],
          unplaced: [],
          demand: false,
        }),
        attachPollMs: async () => 1,
        sleep: async () => {},
        now: () => 0,
      }),
      scheduler: async () => args => {
        calls.push(String(args[0]))
        if (args[0] === 'release') return { status: 0, stdout: '{"released":true}\n', stderr: '' }
        const ref = String(args[args.indexOf('--base-ref') + 1])
        const wt = join(env.stateDir, 'node')
        env.git('worktree', 'add', '-q', '--detach', wt, ref)
        const cmd = String(args[args.indexOf('--cmd') + 1])
        const r = spawnSync('bash', ['-c', cmd], { cwd: wt, encoding: 'utf8', env: GIT_ENV })
        const head = spawnSync('git', ['rev-parse', 'HEAD'], { cwd: wt, encoding: 'utf8' })
        heads.push(ref, head.stdout.trim())
        assert.ok(existsSync(wt))
        return { status: r.status, stdout: '{"ok":true}\n', stderr: `${r.stderr}${r.stdout}` }
      },
      say: () => {},
    })
    const phases = [TYPECHECK, 'static: pins']
    const prior = process.env.KOVO_STATE_DIR
    process.env.KOVO_STATE_DIR = env.stateDir // the lease hold never reads the host's placement ledger
    try {
      const verdict = await run({ repo: env.repo, baseSha: env.base, commits, phases })
      return { verdict, calls, heads }
    } finally {
      if (prior === undefined) delete process.env.KOVO_STATE_DIR
      else process.env.KOVO_STATE_DIR = prior
    }
  }

  test('one placement runs exactly the failed phases at every commit and leaves HEAD in place', async t => {
    const env = checkout(t)
    const tsc = env.at('tsc', { check: 0, tsc: 2 })
    const pin = env.at('pin', { check: 1, tsc: 0 })
    const r = await rerun(env, [env.base, tsc, pin])
    assert.equal(r.verdict.kind, 'conclusive', JSON.stringify(r.verdict))
    const failing = r.verdict.kind === 'conclusive' ? r.verdict.value : new Map()
    const got = [env.base, tsc, pin].map(c => Object.fromEntries(failing.get(c)!.failing))
    assert.deepEqual(got, [
      { typecheck: false, 'static: pins': false },
      { typecheck: true, 'static: pins': false },
      { typecheck: false, 'static: pins': true },
    ])
    assert.deepEqual(r.calls, ['remote-exec', 'release'], 'one placement for all commits')
    assert.equal(r.heads[0], r.heads[1], 'a moved HEAD would be pulled back as a job result')
  })

  test('a typecheck infra exit at one commit makes the whole run inconclusive', async t => {
    const env = checkout(t)
    const r = await rerun(env, [env.base, env.at('oom', { check: 0, tsc: 137 })])
    assert.equal(r.verdict.kind, 'inconclusive')
  })
})

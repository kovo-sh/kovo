/**
 * Static attribution rounds (scripts/lib/merge-batch-static-attribution.mts, scripts/lib/merge-batch-solo-fanout.mts
 * `runBlameEjection`): a batch red only in typecheck / static checks ejects every culprit, round by round, and
 * re-gates the healthy members together. The gate and the check runner are injected; the merge-batch cases drive the
 * real runMergeBatch over a temp git repo, and the runner case executes the real node-side command in one. The rounds
 * that attribute nothing are in tests/merge-batch-static-attribution-kept.test.ts.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { spawnGit } from '../scripts/lib/merge-batch-base-rerun-io.mts'
import {
  makeRerunChecksAtCommits,
  makeRerunChecksOnBase,
} from '../scripts/lib/merge-batch-main-red-checks.mts'
import {
  b2Alone,
  GIT_ENV,
  NAMES,
  PIN,
  pinLog,
  recorded,
  run,
  setup,
  tempRepo,
  tscLog,
  TYPECHECK,
  type Verdict,
  without,
} from './helpers/static-attribution-batch.ts'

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
    // What is stacked on the red tip goes before the rest looks for a machine.
    assert.deepEqual(r.refused, [{ members: ['b1', 'b2', 'b3'], gates: 1 }])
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

  /** `ask` over a fake pool node that runs the shipped command in a real checkout of the shipped ref. */
  async function onNode<T>(
    env: ReturnType<typeof checkout>,
    ask: (io: Parameters<typeof makeRerunChecksOnBase>[0]) => Promise<T>,
  ) {
    const calls: string[] = []
    const heads: string[] = []
    const io: Parameters<typeof makeRerunChecksOnBase>[0] = {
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
    }
    const prior = process.env.KOVO_STATE_DIR
    process.env.KOVO_STATE_DIR = env.stateDir // the lease hold never reads the host's placement ledger
    try {
      return { verdict: await ask(io), calls, heads }
    } finally {
      if (prior === undefined) delete process.env.KOVO_STATE_DIR
      else process.env.KOVO_STATE_DIR = prior
    }
  }

  const PHASES = [TYPECHECK, 'static: pins']
  const rerun = (env: ReturnType<typeof checkout>, commits: string[]) =>
    onNode(env, io =>
      makeRerunChecksAtCommits(io)({
        repo: env.repo,
        baseSha: env.base,
        commits,
        phases: PHASES,
      }),
    )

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

  test('a base re-run typechecks the base beside its own checks', async t => {
    const env = checkout(t)
    const pool = process.env.KOVO_COMPUTE_POOL
    // `local` parked: the re-run takes the pool node.
    process.env.KOVO_COMPUTE_POOL = JSON.stringify([{ name: 'w0', host: 'w0' }])
    t.after(() => {
      if (pool === undefined) delete process.env.KOVO_COMPUTE_POOL
      else process.env.KOVO_COMPUTE_POOL = pool
    })
    const baseSha = env.at('red', { check: 0, tsc: 2 })
    const ask = (phases: string[]) =>
      onNode(env, io => makeRerunChecksOnBase(io)({ repo: env.repo, baseSha, phases }))
    const { verdict } = await ask(PHASES)
    assert.equal(verdict.kind, 'conclusive', JSON.stringify(verdict))
    const failing = verdict.kind === 'conclusive' ? Object.fromEntries(verdict.value.failing) : {}
    assert.deepEqual(failing, { typecheck: true, 'static: pins': false })
  })
})

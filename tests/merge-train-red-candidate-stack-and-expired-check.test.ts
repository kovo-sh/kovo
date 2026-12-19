/**
 * Merge train vs a red candidate and a date-expired baseline entry (GATE-FAIL-SOURCES c):
 *   1. scripts/lib/merge-train-speculative.mts: once the head's candidate gate FAILED, a critical ticket arriving
 *      during the head's remaining pass (bisect / solo fan-out) stacks on the last green tip (the head gate's base),
 *      never on the red candidate, and its pass then reuses that stacked verdict (main never moved).
 *   2. scripts/lib/merge-batch-main-red.mts: a gate whose failing check (e.g. the unwired-export ratchet tripping an
 *      expired exception) also fails on base today is MAIN_RED (never branch blame); a check clean on base, an
 *      unattributed failing phase, or an unknown base state keep today's blame / no-verdict semantics.
 *   3. scripts/lib/merge-batch-main-red-checks.mts: the base-side command runs for real (bash) over a fixture base
 *      checkout whose `scripts/worker-gate.sh --print-static-checks` registry declares one expired-entry check.
 * Hermetic: in-memory queue / gates, a temp fixture dir; no network, pool or worker-gate.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  runSpeculativeBatches,
  type GateRequest,
  type GateResult,
  type QueueClaim,
  type SpeculativeIo,
} from '../scripts/lib/merge-train-speculative.mts'
import { inCriticalScope, type CriticalScope } from '../scripts/lib/merge-train-critical-scope.mts'
import { createMainRedClassifier } from '../scripts/lib/merge-batch-main-red.mts'
import {
  type BaseChecksRerun,
  baseChecksCmd,
  failedGatePhases,
  parseBaseChecks,
} from '../scripts/lib/merge-batch-main-red-checks.mts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const tmp = (prefix: string) => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

interface Ticket extends QueueClaim {
  readonly priority: string
}
const ticket = (branch: string, priority = 'normal'): Ticket => ({
  branch,
  sha: Buffer.from(branch).toString('hex').padEnd(40, '0').slice(0, 40),
  priority,
})

async function waitFor(what: string, ok: () => boolean, logs: readonly string[]) {
  const end = Date.now() + 4000
  while (!ok()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}\n${logs.join('\n')}`)
    await new Promise(r => setTimeout(r, 5))
  }
}

test('a critical ticket arriving after the head candidate went red stacks on the last green tip', async () => {
  const GREEN = 'f'.repeat(40)
  const queue: Ticket[] = [ticket('agents/head')]
  const logs: string[] = []
  const stackedOn: string[] = []
  const trees = new Map<string, string>()
  let main = GREEN
  let n = 0
  let pass = 0
  let headTip = ''
  let finishBisect!: () => void
  const bisect = new Promise<void>(r => (finishBisect = r))
  const build = (base: string, branches: readonly { name: string }[] | readonly string[]) => {
    const tip = (++n).toString(16).padStart(40, '0')
    trees.set(tip, `${base}:${branches.map(b => (typeof b === 'string' ? b : b.name)).join(',')}`)
    return tip
  }
  const take = (pick: (t: Ticket) => boolean, max = Infinity) => {
    const out = queue.filter(pick).slice(0, max)
    for (const c of out) queue.splice(queue.indexOf(c), 1)
    return out
  }
  const io: SpeculativeIo = {
    runMergeBatch: async (o, deps) => {
      const branches = o.branches as string[]
      const wrap = deps.wrapGate as (g: SpeculativeIo['gate']) => SpeculativeIo['gate']
      const head = pass++ === 0
      const tip = build(main, branches)
      if (head) headTip = tip
      const r = await wrap(async () => ({ ok: !head }))({
        baseSha: main,
        tipSha: tip,
        label: 'pass',
        hint: 'any',
        branches,
        priorityLane: 'landing',
        shardRequest: DEFAULT_SHARD_REQUEST,
      })
      if (head) await bisect // the red head's bisect / solo fan-out: minutes after its candidate failed
      if (r.ok) main = r.gatedTip ?? tip
      const status = r.ok ? 'MERGED' : 'GATE_FAILED'
      return {
        base: 'main',
        baseSha: main,
        gateCalls: 1,
        landings: r.ok ? 1 : 0,
        elapsedMs: 1,
        results: branches.map(branch => ({ branch, status })),
        merged: r.ok ? branches : [],
        failed: r.ok ? [] : branches,
      }
    },
    gate: async (req: GateRequest): Promise<GateResult> => {
      stackedOn.push(req.baseSha)
      return { ok: true }
    },
    buildTip: (_repo, base, branches) => ({ tip: build(base, branches), included: branches }),
    revParse: () => main,
    treeOf: (_repo, s) => trees.get(s) ?? `tree-${s}`,
    queue: {
      dequeueReadyBatch: o =>
        o.criticalOnly
          ? take(t => inCriticalScope(t, o.criticalOnly as CriticalScope), o.max)
          : take(() => true),
      claimableCount: () => queue.length,
      criticalClaimable: (_file, scope) => queue.some(t => inCriticalScope(t, scope)),
      passRate: lane => ({ lane, p: null, samples: 0 }),
      releaseClaims: claims => queue.push(...(claims as Ticket[])),
      applyBatchResults: claims => ({
        landed: [],
        requeued: [],
        failed: claims.map(c => c.branch),
        stale: [],
      }),
    },
    redLockPath: join(tmp('kovo-red-cand-'), 'main-red.lock'),
    recordCriticalLane: () => {},
    pollMs: 5,
    log: line => logs.push(line),
  }
  const run = runSpeculativeBatches({ repo: '/nonexistent', base: 'main' }, {}, {}, io)
  await new Promise(r => setTimeout(r, 30)) // the head candidate's gate has settled red
  queue.push(ticket('agents/p0', 'critical'))
  await waitFor('critical stack', () => stackedOn.length > 0, logs)
  finishBisect()
  const s = await run
  assert.notEqual(headTip, '')
  assert.deepEqual(stackedOn, [GREEN], logs.join('\n')) // never the red candidate
  assert.ok(
    logs.some(
      l => l === `STACK_REBASE reason=candidate_red gate=critical red=${headTip} on=${GREEN}`,
    ),
  )
  assert.ok(
    logs.some(l => l.startsWith(`CRITICAL_LANE reuse on=${GREEN} ok=true`)),
    logs.join('\n'),
  )
  assert.deepEqual(s?.merged, ['agents/p0'])
})

/** worker-gate.sh `phase_summary`: rows by the gate's own printf format, then the `FAILED_PHASES=` record. */
const phaseRows = (rows: readonly [string, string, string][]) => {
  const printed = rows.map(([st, secs, label]) =>
    spawnSync('printf', ['  %-8s %7ss  %s\n', st, secs, label]).stdout.toString(),
  )
  const failed = rows.filter(([st]) => st !== 'PASS').map(([, , label]) => label)
  return `== phase summary\n${printed.join('')}worker-gate: FAILED_PHASES=${failed.join('; ')}\n`
}

function classifier(failing: BaseChecksRerun | null) {
  const asked: string[][] = []
  const said: string[] = []
  const c = createMainRedClassifier({
    repo: '/nonexistent',
    rerunOnBase: async () => {
      throw new Error('no failing test file: never re-run on base')
    },
    say: l => said.push(l),
    isKernelTest: () => false,
    openFlakyTests: () => new Set(),
    rerunChecksOnBase: async req => {
      asked.push([...req.phases])
      if (!failing) throw new Error('unexpected base check re-run')
      return failing
    },
  })
  return { c, asked, said }
}
const writeLog = (text: string) => {
  const p = join(tmp('kovo-red-cand-log-'), 'gate.log')
  writeFileSync(p, text)
  return p
}
const BASE = 'a'.repeat(40)
const UNWIRED = 'unwired-export ratchet'
const conclusiveChecks = (entries: [string, boolean][]): BaseChecksRerun => ({
  kind: 'conclusive',
  value: { failing: new Map(entries) },
})

test('a failing check that also fails on base today (an expired dated entry) is MAIN_RED', async () => {
  const log = writeLog(
    `  vendor/x.ts: expired on 2026-12-16\n${phaseRows([
      ['PASS', '2.0', 'typecheck'],
      ['FAIL', '3.1', UNWIRED],
      ['KILLED', '-', 'fast behavioral suites (fail-fast)'],
    ])}`,
  )
  const { c, asked } = classifier(conclusiveChecks([[UNWIRED, true]]))
  const v = await c.classify({ baseSha: BASE, logPath: log })
  assert.deepEqual(asked, [[UNWIRED]])
  assert.equal(v.mainRed, true, v.note)
  assert.equal(v.inconclusive, false)
  assert.match(v.note, /^MAIN_RED: gate check\(s\) unwired-export ratchet also fail on base/)
  // Memoized per base: a bisect sub-gate on the same base never re-runs the check.
  assert.equal((await c.classify({ baseSha: BASE, logPath: log })).mainRed, true)
  assert.equal(asked.length, 1)
})

test('a check clean on base, an unattributed phase, or an unknown base state never reads as main red', async () => {
  const one = writeLog(phaseRows([['FAIL', '1.0', `static: ${UNWIRED}`]]))
  const clean = classifier(conclusiveChecks([[`static: ${UNWIRED}`, false]]))
  const cv = await clean.c.classify({ baseSha: BASE, logPath: one })
  assert.deepEqual([cv.mainRed, cv.inconclusive], [false, false])

  const mixed = writeLog(
    phaseRows([
      ['FAIL', '1.0', UNWIRED],
      ['FAIL', '9.0', 'typecheck'],
    ]),
  )
  const unattributed = classifier(conclusiveChecks([[UNWIRED, true]]))
  const uv = await unattributed.c.classify({ baseSha: BASE, logPath: mixed })
  assert.deepEqual([uv.mainRed, uv.inconclusive], [false, false]) // typecheck may be the branch's: blame

  const unknown = classifier({ kind: 'inconclusive', fault: 'crash', detail: 'killed' })
  const nv = await unknown.c.classify({ baseSha: BASE, logPath: one })
  assert.deepEqual([nv.mainRed, nv.inconclusive], [false, true])
  assert.match(nv.note, /^MAIN_RED_UNKNOWN: /)
})

test('the base-side command re-runs exactly the failing registry checks for real (bash) and parses them', () => {
  const dir = tmp('kovo-red-cand-base-')
  mkdirSync(join(dir, 'scripts'))
  const registry = [
    `${UNWIRED}\tnode\tscripts/check-expired.mjs`,
    'clean ratchet\tnode\tscripts/check-ok.mjs',
    'never asked\tnode\tscripts/check-expired.mjs',
  ].join('\n')
  writeFileSync(
    join(dir, 'scripts/worker-gate.sh'),
    `printf '%s\\n' ${registry
      .split('\n')
      .map(l => `'${l}'`)
      .join(' ')}\n`,
  )
  chmodSync(join(dir, 'scripts/worker-gate.sh'), 0o755)
  writeFileSync(join(dir, 'scripts/check-expired.mjs'), 'process.exit(1)\n')
  writeFileSync(join(dir, 'scripts/check-ok.mjs'), 'process.exit(0)\n')
  // The runner's --specs/--json contract (scripts/run-static-checks.ts): one result per spec line, exit 1 on a FAIL.
  writeFileSync(
    join(dir, 'scripts/run-static-checks.ts'),
    [
      "const { readFileSync } = require('node:fs')",
      "const { spawnSync } = require('node:child_process')",
      "const specs = readFileSync(process.argv[process.argv.indexOf('--specs') + 1], 'utf8').split('\\n').filter(Boolean)",
      "const results = specs.map(l => { const [label, cmd, ...args] = l.split('\\t'); return { label, code: spawnSync(cmd, args).status } })",
      'console.log(JSON.stringify({ results }, null, 2))',
      'process.exit(results.some(r => r.code !== 0) ? 1 : 0)',
    ].join('\n'),
  )
  writeFileSync(join(dir, 'package.json'), '{"type":"commonjs"}\n')
  const phases = [`static: clean ratchet`, UNWIRED, 'typecheck']
  const r = spawnSync('bash', ['-c', baseChecksCmd(BASE, phases, 30_000)], {
    cwd: dir,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  const v = parseBaseChecks(`${r.stdout}\n${r.stderr}`, phases, 'local')
  assert.equal(v.kind, 'conclusive', JSON.stringify(v))
  if (v.kind !== 'conclusive') return
  assert.deepEqual([...v.value.failing].sort(), [
    ['static: clean ratchet', false],
    [UNWIRED, true],
  ])
  // No completion sentinel (killed mid-run) is never a verdict.
  assert.equal(parseBaseChecks('KOVO_BASE_CHECKS_LISTED=1\n', phases, 'local').kind, 'inconclusive')
  assert.deepEqual(
    failedGatePhases(
      phaseRows([
        ['FAIL', '3.1', UNWIRED],
        ['PASS', '-', 'x'],
      ]),
    ),
    [UNWIRED],
  )
})

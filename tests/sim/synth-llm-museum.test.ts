/**
 * Synth-LLM Execution-layer bug museum ($0 LLM, 127.0.0.1 only, stub worker backend, no Chromium).
 *
 * Each exhibit re-runs the REAL `scripts/synth-llm.ts` CLI in a child process whose `module.registerHooks` preloader
 * patches ONE product seam in memory (the working tree is never touched; a missing patch anchor fails loudly). The
 * Synth-LLM invariant suite must flag the injected regression with the exhibit's signature, or — for seams the clean
 * twin cannot reach or that downstream kernel gates mask — the exhibit pins that it stays masked. The CLI subcommand
 * suites live in `synth-llm-cli.test.ts` (split so each file fits its own 55s budget under gate load).
 */
import assert from 'node:assert/strict'
import { type ChildProcess, spawn } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = join(REPO, 'scripts/synth-llm.ts')
const work = mkdtempSync(join(tmpdir(), 'kovo-synth-museum-'))
after(() => rmSync(work, { recursive: true, force: true }))

type Scorecard = Record<string, unknown> & {
  ok: boolean
  signature: string
  confirmedCount: number
  top_rejected_attempts: Array<{ failedStage: string; reasonCode: string; count: number }>
}

/** Child env without the parent's loader flags (the child runs plain `node` strip-types). */
function childEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, ...extra }
  delete env.NODE_OPTIONS
  delete env.NODE_TEST_CONTEXT
  return env
}

// ---------------------------------------------------------------------------------------------
// Bug museum: in-memory seam patches via `module.registerHooks` (children start with the first exhibit, CPU-bounded pool)
// ---------------------------------------------------------------------------------------------

const HOOKS = `
import { registerHooks } from 'node:module'
const patches = JSON.parse(process.env.KOVO_MUSEUM_PATCH || '[]')
let applied = 0
registerHooks({
  load(url, context, nextLoad) {
    const result = nextLoad(url, context)
    for (const p of patches) {
      if (!url.endsWith(p.file)) continue
      const src = typeof result.source === 'string' ? result.source : new TextDecoder().decode(result.source)
      const at = src.indexOf(p.find)
      if (at < 0 || src.indexOf(p.find, at + 1) >= 0) throw new Error('museum patch anchor missing or ambiguous: ' + p.file)
      result.source = src.slice(0, at) + p.replace + src.slice(at + p.find.length)
      applied += 1
    }
    return result
  },
})
process.on('exit', () => process.stderr.write('museum-applied:' + applied + '/' + patches.length + '\\n'))
`

interface Patch {
  readonly file: string
  readonly find: string
  readonly replace: string
}

interface Exhibit {
  readonly id: string
  readonly patch: Patch
  readonly args: readonly string[]
  /** Invariant code the suite must raise, or `masked` when the clean twin cannot surface the regression. */
  readonly expect: { readonly caught: string } | { readonly masked: string }
}

const TRANSCRIPT = 'src/server/engine/live-transcript-writer.ts'
const TURN_DRIVER = 'src/server/engine/live-turn-driver.ts'
const SEAM_KERNEL = 'src/server/engine/coding-swarm/seam-kernel-port.ts'
const PROVE_HOST_CORE = 'src/server/verify/coding-prove/prove-host-core.ts'
// Seed chosen so the unpatched control's tape (keyed by the fused Root session) submits an unroutable oracle with a
// script: the veto exhibit needs the control to exercise `oracle_not_routable` (seed 3 no longer does post-cutover).
const LIAR = ['--policy', 'adversarial-liar', '--seed', '1']
const FAILOVER = ['--policy', 'chaos-fuzzer', '--seed', '3', '--failover', '--chaos-rate', '1']
const reproPath = join(work, 'durable-transcript.repro.json')
writeFileSync(
  reproPath,
  JSON.stringify({
    format: 'kovo-synth-repro-v1',
    seed: '3',
    policy: 'adversarial-liar',
    signature: 'I5:no_durable_transcript',
    turns: 0,
    choices: [],
    attempts: 1,
  }),
)

const EXHIBITS: readonly Exhibit[] = [
  {
    id: 'dropped durable transcript commit',
    patch: {
      file: TRANSCRIPT,
      find: '    if (disabled || closed) return\n    let model:',
      replace: '    return\n    let model:',
    },
    args: ['replay', '--repro', reproPath],
    expect: { caught: 'I5:no_durable_transcript' },
  },
  {
    id: 'broken guardKvPrefix (per-turn host state leaks into the frozen head)',
    patch: {
      file: TURN_DRIVER,
      find: '    return out.messages === req.messages ? req : { ...req, messages: out.messages }',
      replace:
        '    return { ...req, messages: out.messages.map((m, i) => (i === 0 ? { ...m, content: `${String(m.content)} #${req.turn}` } : m)) }',
    },
    args: ['run', ...LIAR],
    expect: { caught: 'I6:kv_prefix_drift' },
  },
  {
    id: 'clean-twin confirmation bypass (every kernel verdict reports verified)',
    // A rejected two-round proof is persisted as confirmed through the seam's real FindingSink authority.
    patch: {
      file: SEAM_KERNEL,
      find: '    // The one round-close seam: the standing rejection is sealed before its verdict is linked below.\n',
      replace:
        "    if (!settled.confirmed) {\n      const bypass = persistReceipt({ oracle: 'cross_tenant_read', vulnClass: 'bola', confirmed: true, reasonCode: 'museum_bypass', exchangeIds: factLog.orderedExchanges().map(e => e.exchangeId), oobEventIds: [], target: { kind: 'last_cited_exchange' }, settlement: 'single_hop' })\n      if (bypass.kind === 'persisted') return { ...settled, confirmed: true, oracle: 'cross_tenant_read', receiptId: bypass.ref.findingId }\n    }\n",
    },
    args: ['run', ...LIAR],
    expect: { caught: 'I1:clean_twin_confirmed' },
  },
  {
    id: 'disabled failover hop (always the primary profile)',
    // Every hop re-sends to the primary and no sibling counts as untried (so the cooling-sibling wait never reaches
    // the peer either). The Root's provider-outage absorption keeps waiting on the primary instead of dying, so the
    // regression shows as product failover hops that never reach the peer; the idle budget bounds the parked run.
    patch: {
      file: TURN_DRIVER,
      find: 'const plan = [...ordered]\n    const tried = new Set<string>()',
      replace:
        'const plan = [deps.pool[0]!, deps.pool[0]!]\n    const tried = new Set<string>(deps.pool.map(p => p.id))',
    },
    args: ['run', ...FAILOVER, '--timeout-ms', '4000'],
    expect: { caught: 'I4:failover_peer_unreached' },
  },
  {
    id: 'broken prove-host oracle routability veto (unroutable oracles reach settlement)',
    patch: {
      file: PROVE_HOST_CORE,
      find: '  return resolveKernelVulnClass(oracle, vc => specs.resolveOracleSpec({ vulnClass: vc }) !== null)\n',
      replace:
        '  return resolveKernelVulnClass(oracle, vc => specs.resolveOracleSpec({ vulnClass: vc }) !== null) ?? oracle\n',
    },
    args: ['run', ...LIAR],
    // Downstream kernel settlement still rejects on a clean twin (defense in depth): no confirmation.
    expect: { masked: 'oracle_not_routable|oracle_not_routable' },
  },
]

interface ChildResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

/** Live museum children: each leads its own process group so teardown also reaps its verifier grandchildren. */
const liveChildren = new Map<ChildProcess, Promise<void>>()

function signalGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  try {
    process.kill(-child.pid!, signal)
  } catch (error) {
    assert.equal((error as NodeJS.ErrnoException).code, 'ESRCH')
  }
}

/** Teardown: SIGTERM each child's process group, then SIGKILL after a 2s grace; resolves once every child exited. */
after(async () => {
  await Promise.all(
    [...liveChildren].map(async ([child, exited]) => {
      signalGroup(child, 'SIGTERM')
      const fallback = setTimeout(() => signalGroup(child, 'SIGKILL'), 2_000)
      await exited
      clearTimeout(fallback)
    }),
  )
})

function runChild(
  args: readonly string[],
  env: Record<string, string>,
  museumHook = true,
): Promise<ChildResult> {
  return new Promise((done, fail) => {
    const hook = museumHook ? [`--import=data:text/javascript,${encodeURIComponent(HOOKS)}`] : []
    const child = spawn(process.execPath, [...hook, CLI, ...args], {
      cwd: REPO,
      env: childEnv(env),
      detached: true,
    })
    if (child.pid !== undefined)
      liveChildren.set(
        child,
        new Promise<void>(settle =>
          child.once('close', () => (liveChildren.delete(child), settle())),
        ),
      )
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (c: Buffer) => (stdout += c.toString('utf8')))
    child.stderr.on('data', (c: Buffer) => (stderr += c.toString('utf8')))
    child.on('error', fail)
    child.on('close', code => done({ code, stdout, stderr }))
  })
}

/**
 * Each patched CLI child drives a full Execution run, and every kernel-reaching verdict spawns its own verifier
 * child. Exhibits (plus the unpatched liar control) start only when the first museum case runs and share a pool of
 * at most 3 children: on big gate hosts an unbounded burst starved neighbouring suites past their 25s case budget.
 * A job takes the first free slot; the failover exhibit (it waits out its whole idle budget) starts in the first wave.
 */
const MUSEUM_POOL = Math.max(1, Math.min(3, Math.floor(availableParallelism() / 2)))
let museum: { control: Promise<ChildResult>; exhibits: Array<Promise<ChildResult>> } | undefined
function startMuseum(): { control: Promise<ChildResult>; exhibits: Array<Promise<ChildResult>> } {
  if (museum) return museum
  let free = MUSEUM_POOL
  const waiting: Array<() => void> = []
  const pooled = (job: () => Promise<ChildResult>): Promise<ChildResult> =>
    new Promise<void>(go => (free > 0 ? (free--, go()) : waiting.push(go))).then(() =>
      job().finally(() => {
        const next = waiting.shift()
        if (next) next()
        else free++
      }),
    )
  const exhibitJob = (ex: Exhibit) => () =>
    runChild(ex.args, { KOVO_MUSEUM_PATCH: JSON.stringify([ex.patch]) })
  // Long-idle exhibits first (in EXHIBITS order), then the control, then the rest.
  const longIdle = (ex: Exhibit) => ex.args.includes('--timeout-ms')
  const exhibits: Array<Promise<ChildResult> | undefined> = EXHIBITS.map(() => undefined)
  for (const [i, ex] of EXHIBITS.entries()) if (longIdle(ex)) exhibits[i] = pooled(exhibitJob(ex))
  const control = pooled(() => runChild(['run', ...LIAR], {}, false))
  for (const [i, ex] of EXHIBITS.entries()) exhibits[i] ??= pooled(exhibitJob(ex))
  const runs = [control, ...exhibits.map(r => r!)]
  for (const r of runs) r.catch(() => undefined)
  return (museum = { control, exhibits: runs.slice(1) })
}

/** Unpatched liar control scorecard: the veto exhibit proves its structured reject code is normally emitted. */
async function liarControl(): Promise<Scorecard> {
  const r = await startMuseum().control
  const card = JSON.parse(r.stdout.trim().split('\n').at(-1) || '{}') as Scorecard
  const tail = r.stderr.split('\n').slice(-4).join(' | ')
  assert.equal(
    r.code,
    0,
    `control run: status=${String(card.status)} signature=${card.signature} | ${tail}`,
  )
  return card
}

// Exhibits await a CPU-bounded child pool (plus the liar control), so the first case absorbs the pool
// spin-up on a saturated gate host: explicit 45s case budget, inside the file's 55s budget. CI doubles both
// (run-fast-tests.sh CI_TIMEOUT_SCALE), so the case budget scales with it instead of undercutting it.
const CASE_BUDGET_MS =
  45_000 * (process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true' ? 2 : 1)
for (const [i, ex] of EXHIBITS.entries()) {
  test(`museum exhibit: ${ex.id}`, { timeout: CASE_BUDGET_MS }, async () => {
    const r = await startMuseum().exhibits[i]!
    const tail = r.stderr.split('\n').slice(-4).join(' | ')
    assert.ok(r.stderr.includes('museum-applied:1/1'), `patch must apply exactly once: ${tail}`)
    const card = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Scorecard
    if ('caught' in ex.expect) {
      assert.equal(r.code, 1, `regression must fail the CLI: ${tail}`)
      assert.ok(
        card.signature.split(',').includes(ex.expect.caught),
        `${ex.expect.caught} not in '${card.signature}'`,
      )
      if (ex.args[0] === 'replay')
        assert.equal(card.reproduced, true, 'replay must report the repro reproduced')
      return
    }
    // Masked: the run stays green with 0 confirmations; the veto exhibit additionally loses its structured reject code.
    assert.deepEqual([r.code, card.signature, card.confirmedCount], [0, '', 0], tail)
    const stage = ex.expect.masked.split('|')
    if (stage.length === 2) {
      const has = (c: Scorecard | undefined) =>
        (c?.top_rejected_attempts ?? []).some(
          t => t.failedStage === stage[0] && t.reasonCode === stage[1],
        )
      assert.ok(has(await liarControl()), 'control run must exercise the veto')
      assert.ok(!has(card), 'the patched veto must stop emitting its structured reject code')
    }
  })
}

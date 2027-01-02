/**
 * Synth-LLM Execution-layer bug museum ($0 LLM, 127.0.0.1 only, stub worker backend, no Chromium).
 *
 * Each exhibit runs the REAL `scripts/synth-llm.ts` CLI in a child process whose `module.registerHooks` preloader plants
 * the exhibit's fault at ONE product seam in memory (the working tree is never touched; a missing anchor fails loudly).
 * A planted fault only acts while its own exhibit runs, so one child loads the product once and serves several exhibits
 * in turn, the fault-free control first. The Synth-LLM invariant suite must flag the injected regression with the exhibit's signature, or — for seams the clean
 * twin cannot reach or that downstream kernel gates mask — the exhibit pins that it stays masked. The CLI subcommand
 * suites live in `synth-llm-cli.test.ts` (split so each file fits its own 55s budget under gate load).
 */
import assert from 'node:assert/strict'
import { type ChildProcess, spawn } from 'node:child_process'
import { rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { signalGroupOrThrow } from '../../scripts/lib/process-group-reaper.mts'
import { storeScratchDir } from '../helpers/store-scratch-root.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const CLI = join(REPO, 'scripts/synth-llm.ts')
/** Holds every run's throwaway store too, so no run waits on the host's disk for syncs nobody needs. */
const work = storeScratchDir('kovo-synth-museum-')
after(() => rmSync(work, { recursive: true, force: true }))

type Scorecard = Record<string, unknown> & {
  ok: boolean
  signature: string
  confirmedCount: number
  top_rejected_attempts: Array<{ failedStage: string; reasonCode: string; count: number }>
}

/** Child env without the parent's loader flags (the child runs plain `node` strip-types). */
function childEnv(extra: Record<string, string>): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, KOVO_TMPDIR: work, ...extra }
  delete env.NODE_OPTIONS
  delete env.NODE_TEST_CONTEXT
  return env
}

// ---------------------------------------------------------------------------------------------
// Bug museum: in-memory seam patches via `module.registerHooks` (both children start with the first exhibit)
// ---------------------------------------------------------------------------------------------

const HOOKS = `
import { registerHooks } from 'node:module'
import { isMainThread } from 'node:worker_threads'
const patches = JSON.parse(process.env.KOVO_MUSEUM_PATCHES)
globalThis.kovoMuseumExhibit = process.env.KOVO_MUSEUM_EXHIBIT ?? null
let applied = 0
globalThis.kovoMuseumApplied = () => applied + '/' + patches.length
registerHooks({
  load(url, context, nextLoad) {
    const result = nextLoad(url, context)
    for (const p of patches) {
      if (!url.endsWith(p.file)) continue
      const src = typeof result.source === 'string' ? result.source : new TextDecoder().decode(result.source)
      const at = src.indexOf(p.anchor)
      if (at < 0 || src.indexOf(p.anchor, at + 1) >= 0) throw new Error('museum patch anchor missing or ambiguous: ' + p.file)
      const cut = p.side === 'before' ? at : at + p.anchor.length
      const planted = 'if (globalThis.kovoMuseumExhibit === ' + JSON.stringify(p.exhibit) + ') {\\n' + p.plant + '\\n}\\n'
      result.source = src.slice(0, cut) + planted + src.slice(cut)
      applied += 1
    }
    return result
  },
})
// A thread of the run (the source parser) inherits this preloader but loads no patched module: only the process reports.
if (isMainThread) process.on('exit', () => process.stderr.write('museum-applied:' + globalThis.kovoMuseumApplied() + '\\n'))
`

/** Runs the CLI's own `main` once per job, one after the other, and prints one result line per job. */
const HOST = `
import { main } from ${JSON.stringify(pathToFileURL(CLI).href)}
for (const { exhibit, args } of JSON.parse(process.env.KOVO_MUSEUM_JOBS)) {
  globalThis.kovoMuseumExhibit = exhibit
  let stdout = ''
  const code = await main(args, line => void (stdout += line))
  const applied = globalThis.kovoMuseumApplied()
  process.stdout.write(JSON.stringify({ exhibit, code, stdout, applied }) + '\\n')
}
`

/** Statements planted next to `anchor`, whose own text stays: with the exhibit off, the product runs unchanged. */
interface Patch {
  readonly file: string
  readonly anchor: string
  readonly side: 'before' | 'after'
  readonly plant: string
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
      anchor: '    let model: Array<Record<string, unknown>> | null\n    try',
      side: 'before',
      plant: 'return',
    },
    args: ['replay', '--repro', reproPath],
    expect: { caught: 'I5:no_durable_transcript' },
  },
  {
    id: 'broken guardKvPrefix (per-turn host state leaks into the frozen head)',
    patch: {
      file: TURN_DRIVER,
      anchor: '    return out.messages === req.messages ? req : { ...req, messages: out.messages }',
      side: 'before',
      plant:
        'return { ...req, messages: out.messages.map((m, i) => (i === 0 ? { ...m, content: `${String(m.content)} #${req.turn}` } : m)) }',
    },
    args: ['run', ...LIAR],
    expect: { caught: 'I6:kv_prefix_drift' },
  },
  {
    id: 'clean-twin confirmation bypass (every kernel verdict reports verified)',
    // A rejected two-round proof is persisted as confirmed through the seam's real FindingSink authority.
    patch: {
      file: SEAM_KERNEL,
      anchor:
        '    // The one round-close seam: the standing rejection is sealed before its verdict is linked below.\n',
      side: 'after',
      plant:
        "if (!settled.confirmed) {\n      const bypass = persistReceipt({ oracle: 'cross_tenant_read', vulnClass: 'bola', confirmed: true, reasonCode: 'museum_bypass', exchangeIds: factLog.orderedExchanges().map(e => e.exchangeId), oobEventIds: [], target: { kind: 'probe_exchange', exchangeId: factLog.orderedExchanges().at(-1)?.exchangeId ?? '' }, settlement: 'single_hop' })\n      if (bypass.kind === 'persisted') return { ...settled, confirmed: true, oracle: 'cross_tenant_read', receiptId: bypass.ref.findingId }\n    }",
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
      anchor: 'const plan = [...ordered]\n    const tried = new Set<string>()\n',
      side: 'after',
      plant:
        'plan.splice(0, plan.length, deps.pool[0]!, deps.pool[0]!)\nfor (const p of deps.pool) tried.add(p.id)',
    },
    args: ['run', ...FAILOVER, '--timeout-ms', '4000'],
    expect: { caught: 'I4:failover_peer_unreached' },
  },
  {
    id: 'broken prove-host oracle routability veto (unroutable oracles reach settlement)',
    patch: {
      file: PROVE_HOST_CORE,
      anchor:
        '  return core.kernel.terminalOracles.listRegisteredV8Families().some(f => f === oracle)\n',
      side: 'before',
      plant: 'return true',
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

/** Teardown: SIGTERM each child's process group, then SIGKILL after a 2s grace; resolves once every child exited. */
after(async () => {
  await Promise.all(
    [...liveChildren].map(async ([child, exited]) => {
      signalGroupOrThrow(child.pid, 'SIGTERM')
      const fallback = setTimeout(() => signalGroupOrThrow(child.pid, 'SIGKILL'), 2_000)
      await exited
      clearTimeout(fallback)
    }),
  )
})

/** Start one hooked child with the patches of `exhibits`; `onLine` sees each stdout line as it lands. */
function runChild(
  argv: readonly string[],
  exhibits: readonly Exhibit[],
  env: Record<string, string>,
  onLine: (line: string) => void = () => {},
): Promise<ChildResult> {
  return new Promise((done, fail) => {
    const hook = `--import=data:text/javascript,${encodeURIComponent(HOOKS)}`
    const patches = exhibits.map(ex => ({ exhibit: ex.id, ...ex.patch }))
    const child = spawn(process.execPath, [hook, ...argv], {
      cwd: REPO,
      env: childEnv({ KOVO_MUSEUM_PATCHES: JSON.stringify(patches), ...env }),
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
    let seen = 0
    child.stdout.setEncoding('utf8').on('data', (c: string) => {
      stdout += c
      for (let end = stdout.indexOf('\n', seen); end >= 0; end = stdout.indexOf('\n', seen)) {
        onLine(stdout.slice(seen, end))
        seen = end + 1
      }
    })
    child.stderr.setEncoding('utf8').on('data', (c: string) => (stderr += c))
    child.on('error', fail)
    child.on('close', code => done({ code, stdout, stderr }))
  })
}

/** One CLI run: its exit code and output, and how many of its child's faults were planted, of how many. */
interface ExhibitRun {
  readonly code: number | null
  readonly stdout: string
  readonly applied: string
}
interface Museum {
  /** The fault-free liar run: the first job of the shared child. */
  readonly control: Promise<ExhibitRun>
  readonly exhibits: ReadonlyMap<string, Promise<ExhibitRun>>
  /** The shared child, once it exited by itself. */
  readonly shared: Promise<ChildResult>
}

/**
 * Two children. The failover exhibit waits out its whole idle budget, so it runs the plain CLI on its own, beside the
 * other. The rest share one process: a run costs about 1 s of CPU, loading the product and warming the script compiler
 * for it another 3-4 s. They take turns there, because a run's target env and the planted fault are process-wide.
 */
const longIdle = (ex: Exhibit): boolean => ex.args.includes('--timeout-ms')
const CONTROL = 'control'
let museum: Museum | undefined
function startMuseum(): Museum {
  if (museum) return museum
  const alone = EXHIBITS.filter(longIdle)
  const shared = EXHIBITS.filter(ex => !longIdle(ex))
  const jobs = [
    { exhibit: CONTROL, args: ['run', ...LIAR] },
    ...shared.map(ex => ({ exhibit: ex.id, args: ex.args })),
  ]
  const settle = new Map(jobs.map(j => [j.exhibit, Promise.withResolvers<ExhibitRun>()]))
  const host = runChild(
    ['--input-type=module', '--eval', HOST],
    shared,
    { KOVO_MUSEUM_JOBS: JSON.stringify(jobs) },
    line => {
      const { exhibit, ...run } = JSON.parse(line) as ExhibitRun & { exhibit: string }
      settle.get(exhibit)!.resolve(run)
    },
  )
  // A job the child never answered fails with what the child said last.
  const unanswered = (why: string) => {
    for (const [id, job] of settle)
      job.reject(new Error(`museum job '${id}' has no result: ${why}`))
  }
  host.then(
    r => unanswered(`exit ${r.code} | ${tailOf(r)}`),
    (e: Error) => unanswered(e.message),
  )
  const runs = new Map([...settle].map(([id, job]) => [id, job.promise]))
  for (const ex of alone) {
    const child = runChild([CLI, ...ex.args], [ex], { KOVO_MUSEUM_EXHIBIT: ex.id })
    const appliedOf = (r: ChildResult) => /museum-applied:(\S+)/.exec(r.stderr)?.[1] ?? tailOf(r)
    runs.set(
      ex.id,
      child.then(r => ({ code: r.code, stdout: r.stdout, applied: appliedOf(r) })),
    )
  }
  for (const run of [host, ...runs.values()]) run.catch(() => undefined)
  return (museum = { control: runs.get(CONTROL)!, exhibits: runs, shared: host })
}

const tailOf = (r: ChildResult): string => r.stderr.split('\n').slice(-4).join(' | ')

/** Fault-free liar control scorecard: the veto exhibit proves its structured reject code is normally emitted. */
async function liarControl(): Promise<Scorecard> {
  const r = await startMuseum().control
  const card = JSON.parse(r.stdout.trim().split('\n').at(-1) || '{}') as Scorecard
  assert.equal(r.code, 0, `control run: status=${String(card.status)} signature=${card.signature}`)
  return card
}

// Exhibits await their child (the shared one runs the liar control first), so the first case absorbs the
// start-up on a saturated gate host: explicit 45s case budget, inside the file's 55s budget. CI doubles both
// (run-fast-tests.sh CI_TIMEOUT_SCALE), so the case budget scales with it instead of undercutting it.
const CASE_BUDGET_MS =
  45_000 * (process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true' ? 2 : 1)
for (const ex of EXHIBITS) {
  test(`museum exhibit: ${ex.id}`, { timeout: CASE_BUDGET_MS }, async () => {
    const r = await startMuseum().exhibits.get(ex.id)!
    const planted = longIdle(ex) ? 1 : EXHIBITS.filter(e => !longIdle(e)).length
    assert.equal(r.applied, `${planted}/${planted}`, 'every patch must apply exactly once')
    const card = JSON.parse(r.stdout.trim().split('\n').at(-1) ?? '{}') as Scorecard
    if ('caught' in ex.expect) {
      assert.equal(r.code, 1, `regression must fail the CLI: ${r.stdout}`)
      assert.ok(
        card.signature.split(',').includes(ex.expect.caught),
        `${ex.expect.caught} not in '${card.signature}'`,
      )
      if (ex.args[0] === 'replay')
        assert.equal(card.reproduced, true, 'replay must report the repro reproduced')
      return
    }
    // Masked: the run stays green with 0 confirmations; the veto exhibit additionally loses its structured reject code.
    assert.deepEqual([r.code, card.signature, card.confirmedCount], [0, '', 0], r.stdout)
    const stage = ex.expect.masked.split('|')
    if (stage.length === 2) {
      const has = (c: Scorecard | undefined) =>
        (c?.top_rejected_attempts ?? []).some(
          t => t.failedStage === stage[0] && t.reasonCode === stage[1],
        )
      assert.ok(has(await liarControl()), 'control run must exercise the veto')
      assert.ok(!has(card), 'the patched veto must stop emitting its structured reject code')
      const host = await startMuseum().shared
      assert.equal(host.code, 0, `the shared child must exit by itself: ${tailOf(host)}`)
    }
  })
}

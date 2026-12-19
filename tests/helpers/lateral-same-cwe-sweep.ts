/**
 * R3-13 lateral same-CWE FP permutation sweep over the parity corpus.
 *
 * Every single-hop FP corpus case with recorded exchanges is relabeled into each same-CWE sibling single-hop label;
 * no relabeling may confirm through `evaluateTerminalOracle` or a direct `verifyReceipt`. The sweep is ~25k pure kernel
 * evaluations, so it runs as `LATERAL_SWEEP_PARTS` parallel test files (`tests/oracle-lateral-same-cwe-sweep-part-N`):
 * `tests/oracle-admission.test.ts` owns the corpus coverage and permutation-count floors and pins that every FP case
 * lands in exactly one part and every part file exists.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { availableParallelism } from 'node:os'
import test, { after, describe } from 'node:test'
import { fileURLToPath } from 'node:url'
import { Worker } from 'node:worker_threads'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import type { RoleName } from '../../src/server/oracle-invariants.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../../src/server/oracle-spec.ts'
import { buildProofReceipt, verifyReceipt } from '../../src/server/proof-receipt.ts'
import { evaluateTerminalOracle } from '../../src/server/terminal-oracle-registry.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
const CORPUS_DIR = join(REPO_ROOT, 'tests', 'parity', 'corpus')
const TEST_SIGNING_KEY = 'r3-13-oracle-admission-signing-key-2026'

/** Parallel sweep files; part `n` sweeps the FP cases whose sorted index is `n - 1` modulo this count. */
export const LATERAL_SWEEP_PARTS = 3
/** Repo-relative path of sweep part `n` (1-based). */
export const lateralSweepPartFile = (part: number): string =>
  `tests/oracle-lateral-same-cwe-sweep-part-${part}.test.ts`
export const lateralSweepPartFileExists = (part: number): boolean =>
  existsSync(join(REPO_ROOT, lateralSweepPartFile(part)))

export interface CorpusFile {
  archetype?: string
  id: string
  side: 'tp' | 'fp' | 'retest'
  expected: { confirmed: boolean }
  paths: {
    replay?: boolean
    floorReceipt?: boolean
    composite?: boolean
    proofReceipt?: boolean
  }
  canonicalLabel: { cwe?: string; vulnClass?: string }
  personas: Array<{
    handle: string
    role: RoleName
    tenant: string
    auth: 'bearer' | 'cookie' | 'header' | 'unknown'
    headerName: string
    headerValue: string
  }>
  exchanges: Array<{
    id: string
    arm: 'control' | 'probe' | 'setup' | 'cleanup'
    method: string
    pathAndQuery: string
    persona: string | null
    requestJson?: unknown
    requestHeaders?: Record<string, string>
    status: number
    responseHeaders: Record<string, string>
    body: string
    durationMs?: number
    evidenceRole?: string
    originOverride?: string
    /** QA-08B119959: host transcript seq (mirrors kernel-parity-pin `hostSeq`; equal = concurrent rank). */
    hostSeq?: number
  }>
  proofReceipt?: {
    vulnClass?: string
    param?: string
    targetMethod?: string
    targetPathAndQuery?: string
    claimedDelta?: string
    oobEvents?: Array<{ id: string }>
  }
  composite?: {
    v8OracleInput?: { family?: string }
  }
}

export function loadCorpusFiles(): CorpusFile[] {
  return readdirSync(CORPUS_DIR)
    .filter(f => f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as CorpusFile)
}

/** Every single-hop FP corpus case with recorded exchanges the lateral sweep relabels (corpus order). */
export function lateralFpCases(corpus: readonly CorpusFile[]): CorpusFile[] {
  // v10 tenancy-canary / intra-tenant-RBAC cases are specialized kernel oracles, not single-hop receipt
  // shapes: their intervening-share / public-at-create / role-premise facts do not live in the generic
  // single-hop exchange payload, so relabeling them into a sibling single-hop rule would be a category
  // error. They are pinned against their real entry points in tests/kernel-parity-pin.test.ts instead. R3-05
  // reviewer bypass cases for those oracles keep their mandated `<review-id>-...-fp` IDs, so the specialized
  // oracle family is also recognized by `archetype` (e.g. k1-fuzz-ambiguous-target-opus-bypass-fp).
  const specializedKernelCase = (c: CorpusFile): boolean =>
    ['v10-tenancy-canary-', 'v10-intra-tenant-rbac-'].some(
      p => c.id.startsWith(p) || (c.archetype ?? '').startsWith(p),
    )
  return corpus.filter(
    c =>
      c.side === 'fp' &&
      c.expected.confirmed === false &&
      c.exchanges.length > 0 &&
      !specializedKernelCase(c) &&
      (!c.paths.composite ||
        Boolean(c.paths.proofReceipt || c.paths.replay || c.paths.floorReceipt)),
  )
}

/** The same-CWE single-hop sibling labels a case is relabeled into (none without a seed label). */
export function sameCweSiblings(c: CorpusFile): readonly string[] {
  const seedLabel = c.proofReceipt?.vulnClass ?? c.canonicalLabel.vulnClass ?? c.canonicalLabel.cwe
  if (!seedLabel) return []
  return DEFAULT_ORACLE_SPEC_REGISTRY.sameCweSiblingLabels(seedLabel, 'single_hop')
}

/** The FP cases sweep part `part` (1-based) owns. */
export function lateralSweepPart(fpCases: readonly CorpusFile[], part: number): CorpusFile[] {
  return fpCases.filter((_, i) => i % LATERAL_SWEEP_PARTS === part - 1)
}

/** Relabel every case into each same-CWE sibling; returns the permutation count and every false confirm. */
export function lateralFalseConfirms(cases: readonly CorpusFile[]): {
  totalPermutations: number
  falseConfirms: string[]
} {
  let totalPermutations = 0
  const falseConfirms: string[] = []

  for (const c of cases) {
    const siblings = sameCweSiblings(c)
    if (siblings.length === 0) continue

    const personaMap = new Map(c.personas.map(p => [p.handle, p]))
    const log = new HostFactLog({ signingKey: TEST_SIGNING_KEY })
    const origin = 'https://app.example.test'

    c.exchanges.forEach((ex, idx) => {
      const persona = ex.persona ? personaMap.get(ex.persona) : undefined
      log.recordExchange({
        exchangeId: ex.id,
        seq: ex.hostSeq ?? idx + 1,
        method: ex.method,
        origin: ex.originOverride ?? origin,
        pathAndQuery: ex.pathAndQuery,
        status: ex.status,
        requestHeaders: {
          ...(persona ? { [persona.headerName]: persona.headerValue } : {}),
          ...(ex.requestHeaders ?? {}),
        },
        rawRequestBody: ex.requestJson !== undefined ? JSON.stringify(ex.requestJson) : null,
        responseHeaders: ex.responseHeaders,
        rawResponseBody: ex.body,
        actor: persona?.handle ?? null,
        actorRole: persona?.role ?? null,
        actorTenant: persona?.tenant ?? null,
        ambientAuth: persona?.auth ?? 'unknown',
        arm: ex.arm,
        ...(ex.evidenceRole ? { evidenceRole: ex.evidenceRole } : {}),
        durationMs: ex.durationMs ?? 25,
        timestampMs: 1_700_000_000_000 + (idx + 1) * 100,
        cleanSession: true,
      })
    })

    const targetEx = c.exchanges.find(e => e.arm === 'probe') ?? c.exchanges[0]!
    const transcript = log.toHostSignedTranscript({ signingKey: TEST_SIGNING_KEY })

    for (const sibling of siblings) {
      totalPermutations += 1
      const receipt = buildProofReceipt({
        vulnClass: sibling,
        target: {
          origin,
          method: (c.proofReceipt?.targetMethod ?? targetEx.method).toUpperCase(),
          pathAndQuery: c.proofReceipt?.targetPathAndQuery ?? targetEx.pathAndQuery,
          ...(c.proofReceipt?.param ? { param: c.proofReceipt.param } : {}),
        },
        exchangeIds: c.exchanges.map(e => e.id),
        claimedDelta: `Lateral same-CWE permutation (${c.id} -> ${sibling})`,
      })

      const termRes = evaluateTerminalOracle(
        log,
        { kind: 'single_hop', receipt },
        { signingKey: TEST_SIGNING_KEY },
      )
      const directRes = verifyReceipt(
        receipt,
        { ...transcript, oobSigningKey: TEST_SIGNING_KEY },
        { signingKey: TEST_SIGNING_KEY },
      )

      if (termRes.confirmed) {
        falseConfirms.push(`${c.id} -> ${sibling} [evaluateTerminalOracle]: ${termRes.reason}`)
      }
      if (directRes.confirmed) {
        falseConfirms.push(`${c.id} -> ${sibling} [verifyReceipt]: ${directRes.reason}`)
      }
    }
  }
  return { totalPermutations, falseConfirms }
}

/** FP cases per sweep test (~2.5s of kernel CPU): every chunk is its own test with its own `--test-timeout` budget. */
const LATERAL_SWEEP_CHUNK_SIZE = 48
type LateralSweep = ReturnType<typeof lateralFalseConfirms>

/** Worker fan-out: at most 4 threads, fewer when the host or the outer runner's `--test-concurrency` is smaller. */
function sweepConcurrency(): number {
  const flag = '--test-concurrency'
  const index = process.execArgv.findLastIndex(arg => arg === flag || arg.startsWith(`${flag}=`))
  const arg = process.execArgv[index]
  const limit = arg === flag ? process.execArgv[index + 1] : arg?.slice(flag.length + 1)
  return Math.min(availableParallelism(), 4, Number(limit) || Infinity)
}

/** Worker threads running this real helper module (no test-runner preloads), each loading the kernel graph once. */
class LateralSweepWorkerPool {
  readonly #idle: Worker[] = []
  readonly #live = new Set<Worker>()

  /** `lateralFalseConfirms(chunk)` on an idle (or new) worker; aborting `signal` terminates that worker. */
  run(chunk: readonly CorpusFile[], signal: AbortSignal): Promise<LateralSweep> {
    const worker = this.#idle.pop() ?? this.#spawn()
    return new Promise((resolveSweep, reject) => {
      const settle = (): void => {
        signal.removeEventListener('abort', onAbort)
        worker.off('message', onMessage).off('error', onError).off('exit', onExit)
      }
      const onMessage = (sweep: LateralSweep): void => {
        settle()
        this.#idle.push(worker)
        resolveSweep(sweep)
      }
      const onError = (error: unknown): void => {
        settle()
        this.#discard(worker)
        reject(error)
      }
      const onExit = (code: number): void => {
        settle()
        this.#live.delete(worker)
        reject(
          new Error(`lateral sweep worker exited with code ${code} before completing its chunk`),
        )
      }
      const onAbort = (): void => {
        settle()
        this.#discard(worker)
        reject(signal.reason)
      }
      signal.addEventListener('abort', onAbort, { once: true })
      worker.on('message', onMessage).on('error', onError).on('exit', onExit)
      worker.postMessage(chunk)
    })
  }

  close(): Promise<unknown> {
    const workers = [...this.#live]
    this.#live.clear()
    this.#idle.length = 0
    return Promise.all(workers.map(worker => worker.terminate()))
  }

  #spawn(): Worker {
    const boot = `const { parentPort, workerData } = require('node:worker_threads')
const helper = import(workerData.helper)
parentPort.on('message', async chunk => parentPort.postMessage((await helper).lateralFalseConfirms(chunk)))`
    const worker = new Worker(boot, {
      eval: true,
      execArgv: [],
      workerData: { helper: import.meta.url },
    })
    this.#live.add(worker)
    return worker
  }

  #discard(worker: Worker): void {
    this.#live.delete(worker)
    void worker.terminate()
  }
}

/**
 * Register sweep part `part` (1-based) in the calling test file: fixed-size chunks of the part's FP cases, each its own
 * test replayed on a worker thread, run `sweepConcurrency()` at a time. One test over the whole part outgrew a single
 * per-test budget under gate CPU contention and cancelled its shards; a fixed chunk keeps per-test work constant as
 * the corpus grows, and a queued chunk's budget starts only when it runs.
 */
export function defineLateralSweepPart(part: number): void {
  const cases = lateralSweepPart(lateralFpCases(loadCorpusFiles()), part)
  const chunkCount = Math.ceil(cases.length / LATERAL_SWEEP_CHUNK_SIZE)
  const concurrency = sweepConcurrency()
  const pool = new LateralSweepWorkerPool()
  after(() => pool.close())
  const permutations: number[] = []
  const title = `R3-13 lateral same-CWE permutation part ${part}/${LATERAL_SWEEP_PARTS}`

  describe(
    `${title}: zero FP corpus cases flip under same-CWE sibling relabeling`,
    { concurrency },
    () => {
      for (let chunk = 0; chunk < chunkCount; chunk += 1) {
        const chunkCases = cases.slice(
          chunk * LATERAL_SWEEP_CHUNK_SIZE,
          (chunk + 1) * LATERAL_SWEEP_CHUNK_SIZE,
        )
        test(`chunk ${chunk + 1}/${chunkCount}`, async t => {
          const { totalPermutations, falseConfirms } = await pool.run(chunkCases, t.signal)
          permutations[chunk] = totalPermutations
          assert.deepEqual(
            falseConfirms,
            [],
            `Lateral same-CWE relabeling caused false confirms:\n  - ${falseConfirms.join('\n  - ')}`,
          )
        })
      }
    },
  )

  test(`${title}: owns FP corpus cases and runs same-CWE permutations over them`, () => {
    assert.ok(cases.length > 0, `lateral sweep part ${part} owns no FP corpus cases`)
    assert.equal(
      permutations.filter(n => n !== undefined).length,
      chunkCount,
      `lateral sweep part ${part} lost a chunk`,
    )
    const totalPermutations = permutations.reduce((sum, n) => sum + n, 0)
    assert.ok(totalPermutations > 0, `lateral sweep part ${part} ran no same-CWE permutations`)
  })
}

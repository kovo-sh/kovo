/**
 * The `--prove` SDK-surface preflight (`layer: verify`): the `tsc --strict` check of `prove-ts-check.ts`, run on one warm
 * worker thread (`prove-ts-preflight-worker.ts`) so a large script never blocks the scan's event loop. Verdicts are
 * kept in a least-recently-used cache bounded only by `TS_PREFLIGHT_CACHE_MAX_BYTES`: a `--dry-run` then the real call,
 * a retried proof, or the advisories of a round that threw re-check nothing.
 */
import { TS_PREFLIGHT_CACHE_MAX_BYTES } from '../../run-safety-budgets.ts'
import { resolveAppAsset } from '../../runtime/app-paths.ts'
import { UntrustedComputePool } from '../../runtime/sandbox/untrusted-compute-pool.ts'
import type { ScriptForm, TsPreflightResult, TsPreflightTask } from './prove-ts-check.ts'
import { proveTypeSurface } from './prove-type-surface.ts'
import type { KovoPersonaBinding } from './sdk-persona-ids.ts'

/** The run's counter sink (`undefined`: the caller records none). */
export type PreflightCounter = ((name: string, delta?: number) => void) | undefined

const COUNTER = 'coding_prove.preflight'

interface CachedVerdict {
  readonly result: TsPreflightResult
  readonly bytes: number
}
/** Verdicts by task, least recently used first (`Map` keeps insertion order; a hit re-inserts its entry). */
const verdicts = new Map<string, CachedVerdict>()
let cachedBytes = 0

/** Upper bound of the string bytes an entry holds: V8 stores at most two bytes per UTF-16 code unit. */
const bytesOf = (key: string, result: TsPreflightResult): number =>
  2 * (key.length + JSON.stringify(result).length)

function drop(key: string): number {
  const bytes = verdicts.get(key)?.bytes ?? 0
  verdicts.delete(key)
  cachedBytes -= bytes
  return bytes
}

function store(key: string, entry: CachedVerdict): void {
  drop(key)
  verdicts.set(key, entry)
  cachedBytes += entry.bytes
}

/** Evict least recently used verdicts until the cache is within its byte ceiling; an oversized one evicts itself. */
function evictOverCeiling(onCounter: PreflightCounter): void {
  for (const key of verdicts.keys()) {
    if (cachedBytes <= TS_PREFLIGHT_CACHE_MAX_BYTES) return
    const bytes = drop(key)
    onCounter?.(`${COUNTER}.cache_evicted`)
    onCounter?.(`${COUNTER}.cache_evicted_bytes`, bytes)
  }
}

/** Requests the pool's own hard maximum: `tsc` needs more than the parser defaults, and the preflight adds no cap. */
const POOL_HARD_MAX = Number.MAX_SAFE_INTEGER
let pool: UntrustedComputePool | undefined
/** One thread, spawned on the first check: its warm compiler serves every script, and it is unref'd while idle. */
const preflightPool = (): UntrustedComputePool =>
  (pool ??= new UntrustedComputePool({
    workerEntry: resolveAppAsset(
      'src/server/verify/coding-prove/prove-ts-preflight-worker.ts',
      import.meta.url,
    ),
    workerData: proveTypeSurface(),
    maxConcurrency: 1,
    maxQueueSize: POOL_HARD_MAX,
    defaultTimeoutMs: POOL_HARD_MAX,
    maxPayloadBytes: POOL_HARD_MAX,
    resourceLimits: { maxOldGenerationSizeMb: POOL_HARD_MAX },
  }))

/**
 * The `checkProofTypeScript` verdict of `source`, from the cache or the worker thread. A check the thread cannot finish
 * (a crash, the pool's wall clock) rejects: it is never read as an admitted script.
 */
export async function preflightProofTypeScript(
  source: string,
  form: ScriptForm,
  personas: KovoPersonaBinding,
  onCounter: PreflightCounter,
): Promise<TsPreflightResult> {
  const task: TsPreflightTask = { source, form, personas }
  const key = JSON.stringify([form, personas, source])
  const hit = verdicts.get(key)
  if (hit !== undefined) {
    store(key, hit)
    onCounter?.(`${COUNTER}.cache_hit`)
    return hit.result
  }
  // No abort signal: aborting would end the warm thread, and the round reads the run's cancellation itself.
  const result = await preflightPool().run<TsPreflightResult>('ts_preflight', task)
  onCounter?.(`${COUNTER}.worker_thread_served`)
  store(key, { result, bytes: bytesOf(key, result) })
  evictOverCeiling(onCounter)
  return result
}

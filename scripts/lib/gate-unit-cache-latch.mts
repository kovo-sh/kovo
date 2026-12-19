/**
 * Gate unit cache sweep backstop (GATE-CACHE-S2b-2): the post-merge full sweep is the cache's falsifier, so it never
 * consumes the cache, and a missed or red sweep latches every consult off.
 *
 *   sweep:   `sweepCacheOff*` force `KOVO_GATE_UNIT_CACHE=off` on the local sweep child env AND inside the swept
 *            command itself (the pool node's own ambient env never reaches a remote sweep either).
 *   latch:   `latchConsult` writes `consult-latch.json` into the coordinator custody dir (outside the repo, never
 *            shipped) on `FULL_SWEEP_OVERDUE` or a sweep regression; it sticks until an operator removes the file. A
 *            latched coordinator ships no seed records and exports `KOVO_GATE_UNIT_CONSULT=latched` into its dispatched
 *            gates; a latched session logs `would=miss reason=consult_latched:<reason>` instead of consulting.
 *   ledger:  `recordConsultHit` appends one `(tip, unit, entry)` row per would-hit a dispatched gate reported to
 *            `consult-hits.jsonl`, so a later sweep failure traces back to the entry a consult would have skipped on.
 *
 * Shadow telemetry: every write is fail-safe (one `GATE_UNIT_SHADOW_FAULT` line, never a throw); an unreadable latch
 * file reads as latched (fail closed: the consult stays off).
 */
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { gateUnitCustodyDir, shadowFaultLine } from './gate-unit-cache-store.mts'

/** Exported (`latched`) by a latched coordinator into its dispatched gates (`KOVO_GATE_UNIT_`: never a traced read). */
export const GATE_UNIT_CONSULT_ENV = 'KOVO_GATE_UNIT_CONSULT'
const LATCH_FILE = 'consult-latch.json'
const HITS_FILE = 'consult-hits.jsonl'

export type LatchReason = 'full_sweep_overdue' | 'full_sweep_regression'

export type ConsultLatch =
  | { readonly kind: 'open' }
  | { readonly kind: 'latched'; readonly reason: string; readonly where: string }

/** The consult latch of this process: the dispatching coordinator's (env), else this host's custody file. */
export function readConsultLatch(env: NodeJS.ProcessEnv): ConsultLatch {
  const shipped = env[GATE_UNIT_CONSULT_ENV]
  if (shipped === 'latched')
    return { kind: 'latched', reason: 'coordinator', where: GATE_UNIT_CONSULT_ENV }
  const path = join(gateUnitCustodyDir(env), LATCH_FILE)
  let text: string
  try {
    if (!existsSync(path)) return { kind: 'open' }
    text = readFileSync(path, 'utf8')
  } catch {
    return { kind: 'latched', reason: 'unreadable', where: path }
  }
  let reason: unknown
  try {
    reason = (JSON.parse(text) as { reason?: unknown }).reason
  } catch {
    reason = 'unreadable'
  }
  return {
    kind: 'latched',
    reason: typeof reason === 'string' ? reason : 'unreadable',
    where: path,
  }
}

/** Latch every consult off (the first latch's reason sticks); logs `GATE_UNIT_CACHE_UNSOUND`. Never throws. */
export function latchConsult(
  env: NodeJS.ProcessEnv,
  o: { readonly reason: LatchReason; readonly sha: string },
  log: (line: string) => void,
): void {
  try {
    const dir = gateUnitCustodyDir(env)
    const path = join(dir, LATCH_FILE)
    if (!existsSync(path)) {
      mkdirSync(dir, { recursive: true, mode: 0o700 })
      const tmp = `${path}.${process.pid}.tmp`
      writeFileSync(tmp, JSON.stringify({ ...o, at: new Date().toISOString() }), { mode: 0o600 })
      renameSync(tmp, path)
    }
    log(
      `GATE_UNIT_CACHE_UNSOUND latch=${path} reason=${o.reason} sha=${o.sha} (consult off until removed)`,
    )
  } catch (err) {
    log(shadowFaultLine('latch', err))
  }
}

/** One would-hit a dispatched gate reported on `tip` (`entry`: the entry key prefix its shadow line names). */
export interface ConsultHit {
  readonly tip: string
  readonly unit: string
  readonly entry: string
  readonly run: string
  readonly role: string
}

/** Append `hits` to the coordinator's consult hit ledger. Never throws. */
export function recordConsultHits(
  env: NodeJS.ProcessEnv,
  hits: readonly ConsultHit[],
  log: (line: string) => void,
): void {
  if (hits.length === 0) return
  try {
    const dir = gateUnitCustodyDir(env)
    mkdirSync(dir, { recursive: true, mode: 0o700 })
    const at = new Date().toISOString()
    appendFileSync(
      join(dir, HITS_FILE),
      hits.map(h => `${JSON.stringify({ ...h, at })}\n`).join(''),
    )
  } catch (err) {
    log(shadowFaultLine('hit_ledger', err))
  }
}

/** The post-merge sweep child env: never a cache consumer, whatever the ambient env says. */
export function sweepCacheOffEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return { ...env, KOVO_GATE_UNIT_CACHE: 'off' }
}

/** The swept command with the cache forced off inside it (a pool node's ambient env never turns it on). */
export function sweepCacheOffCmd(cmd: string): string {
  return `export KOVO_GATE_UNIT_CACHE=off; ${cmd}`
}

/**
 * Warm-pool test files as shadow gate units (GATE-CACHE S2b-3; `gate-unit-cache.mts`, design §3.2 + council Q7).
 *
 * A warm runner process (`fast-test-runner-driver.mts`) runs many files in sequence, so whatever one file loads stays
 * loaded for the next: a file's verdict is a function of every input its process read since boot. Under
 * `KOVO_GATE_UNIT_CACHE=shadow` each warm file is therefore one real unit of the runner's session:
 *   - Boot: the process starts with the unit tracer preloaded as a traced root (its boot record is scratch, never
 *     merged), so every read it makes from boot on is held.
 *   - Per file: the driver opens the file's own trace segment (`test-import-trace.mts` `UnitSegmentApi`), which
 *     replays the process's boot reads and every taint it holds, then traces the file; the segment's `end` carries the
 *     file's own CPU (`cpu_ms`). Children the file spawns inherit the unit's trace dir in its env.
 *   - Key: the unit's argv (driver flags + driver + file) and its process affinity. Never the files the process ran
 *     before it: scheduling follows live timings, so that list differs between gates of one tree.
 *   - Record: only a process's FIRST file. Module instances, globals and caches an earlier file left in memory can decide
 *     a later file's verdict and are no traced read, so a later file's PASS is not a function of its key and is never
 *     stored. A first file ran on boot state alone: its verdict is a function of argv, affinity and its trace.
 *   - Match: any warm run of the file, whatever ran before it. A hit claims the file passes from a fresh process, which is
 *     the verdict the gate settles on anyway (a warm failure re-runs isolated, and the isolated run is authoritative).
 *     When state an earlier file left breaks the real run, the falsifier reports the would-hit as unsound.
 *   - Recycle: a unit that leaves its process tainted or holding a kernel read (`carriesResidue`) would hand that on
 *     to every later unit, so the process is retired after it, its first unit included: the driver's `ready` reports
 *     whether its traced boot already holds a taint (`UnitSegmentApi.tainted`), and only a boot-tainted process is
 *     kept (its residue is the boot's own, which a fresh process would only repeat).
 * Every would-hit still runs, under `shadow` and `enforce` alike, and is checked by the session's falsifier.
 */
import { randomUUID } from 'node:crypto'
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { carriesResidue, type GateUnitSession } from './gate-unit-cache.mts'
import type { WarmFileResult } from './fast-test-worker-pool.mts'
import {
  UNIT_ENV_KEYS_ENV,
  UNIT_ROOT_ENV,
  UNIT_TEMP_ROOTS_ENV,
  UNIT_TOKEN_ENV,
  UNIT_TRACE_DIR_ENV,
  UNIT_TRACER_HREF,
} from './test-import-trace.mts'

/** A warm run's gate unit: untraced (cache off), or one unit of the runner's shadow session. */
export type WarmGateUnit =
  | { readonly kind: 'untraced' }
  | {
      readonly kind: 'shadow'
      readonly session: GateUnitSession
      /** The checkout the session keys (the traced root's tree). */
      readonly root: string
      /** The unit name (the repo-relative test path, as for the file's isolated unit). */
      readonly name: string
      /** Runner-owned dirs of this file beyond the pool's own sandbox (e.g. its suite state dir). */
      readonly tempRoots: readonly string[]
      /** The file's gate verdict from its warm result (only a PASS is recorded). */
      pass(warm: WarmFileResult): boolean
    }

/**
 * One warm process's unit history: how many files it ran and whether it is residue-free before its next file
 * (set from the boot's taint on `ready`, then by each finished unit).
 */
export interface WarmUnitHistory {
  ran: number
  clean: boolean
}

export const freshUnitHistory = (): WarmUnitHistory => ({ ran: 0, clean: false })

/** Slot key suffix: traced and untraced processes never share files. */
export const warmTraceKey = (gate: WarmGateUnit): string =>
  gate.kind === 'shadow' ? `|traced:${gate.root}` : ''

/** The traced boot of a warm process: the tracer preload and a scratch boot record dir under the pool's scratch. */
export function warmBoot(
  gate: WarmGateUnit,
  scratchDir: string,
  id: number,
  env: NodeJS.ProcessEnv,
): { readonly execArgv: readonly string[]; readonly env: Readonly<Record<string, string>> } {
  if (gate.kind === 'untraced') return { execArgv: [], env: {} }
  const boot = join(scratchDir, `boot-${id}`)
  mkdirSync(boot)
  return {
    execArgv: [`--import=${UNIT_TRACER_HREF}`],
    env: {
      [UNIT_TRACE_DIR_ENV]: boot,
      [UNIT_ROOT_ENV]: gate.root,
      [UNIT_TOKEN_ENV]: randomUUID(),
      [UNIT_TEMP_ROOTS_ENV]: JSON.stringify([scratchDir]),
      [UNIT_ENV_KEYS_ENV]: JSON.stringify(Object.keys(env)),
    },
  }
}

/** The driver's segment request for one file: its unit's trace dir, token and temp roots (null: untraced). */
export interface WarmSegment {
  readonly dir: string
  readonly token: string
  readonly tempRoots: readonly string[]
}

export interface WarmUnitRun {
  /** The file's whole env: its hermetic env plus the unit's tracer plumbing minus the root token (segment-borne). */
  readonly env: NodeJS.ProcessEnv
  readonly segment: WarmSegment | null
  /** Classify / log / record the finished file; true when its process must be retired before its next file. */
  finish(warm: WarmFileResult): boolean
}

/**
 * Begin `file`'s unit on the warm process `proc` (its argv key: the driver's own command line plus the file; `env`:
 * the file's hermetic env; `tempRoots`: the pool's per-file sandbox and scratch dirs).
 */
export function beginWarmUnit(
  gate: WarmGateUnit,
  proc: {
    readonly argv: readonly string[]
    readonly key: string
    readonly history: WarmUnitHistory
  },
  file: string,
  fileEnv: NodeJS.ProcessEnv,
  tempRoots: readonly string[],
): WarmUnitRun {
  const history = proc.history
  if (gate.kind === 'untraced') {
    history.ran += 1
    return { env: fileEnv, segment: null, finish: () => false }
  }
  const spec = {
    name: gate.name,
    argv: [...proc.argv, file],
    env: fileEnv,
    tempRoots: [...tempRoots, ...gate.tempRoots],
    inputs: [`warm-affinity:${proc.key}`],
    runs: [],
  }
  const unit = gate.session.beginWarm(spec, history.ran)
  const { [UNIT_TOKEN_ENV]: token, ...plumbing } = unit.env
  const dir = plumbing[UNIT_TRACE_DIR_ENV]
  const roots = plumbing[UNIT_TEMP_ROOTS_ENV]
  if (token === undefined || dir === undefined || roots === undefined)
    throw new Error(
      'fast-test-warm-units: shadow unit env lacks its token / trace dir / temp roots',
    )
  history.ran += 1
  return {
    env: { ...fileEnv, ...plumbing },
    segment: { dir, token, tempRoots: JSON.parse(roots) as string[] },
    finish(warm) {
      const lookup = unit.finish({ pass: gate.pass(warm), wallMs: warm.wallMs, attempt: 'first' })
      const residue = carriesResidue(lookup)
      const recycle = residue && history.clean
      history.clean = !residue
      return recycle
    },
  }
}

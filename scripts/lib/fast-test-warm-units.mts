/**
 * Warm-pool test files as shadow gate units (GATE-CACHE S2b-3; `gate-unit-cache.mts`, design §3.2 + council Q7).
 *
 * A warm runner process (`fast-test-runner-driver.mts`) runs many files in sequence, so whatever one file loads stays
 * loaded for the next: a file's verdict is a function of every input its process read since boot. Under
 * `KOVO_GATE_UNIT_CACHE=shadow` each warm file is therefore one real unit of the runner's session:
 *   - Boot: the process starts with the unit tracer preloaded as a traced root (its boot record is scratch, never
 *     merged), so every read it makes from boot on is held.
 *   - Per file: the driver opens the file's own trace segment (`test-import-trace.mts` `UnitSegmentApi`), which
 *     replays the process's whole cumulative read set and every taint, then traces the file; the segment's `end`
 *     carries the file's own CPU (`cpu_ms`). Children the file spawns inherit the unit's trace dir in its env.
 *   - Key: the unit's argv (driver flags + driver + file) and out-of-band inputs: the ordered list of files this
 *     process ran before it and its affinity, so a would-hit needs the same history.
 *   - Recycle: a unit that leaves its process tainted or holding a kernel read (`carriesResidue`) would hand that on
 *     to every later unit, so the process is retired after it, its first unit included: the driver's `ready` reports
 *     whether its traced boot already holds a taint (`UnitSegmentApi.tainted`), and only a boot-tainted process is
 *     kept (its residue is the boot's own, which a fresh process would only repeat).
 * Under `shadow` every would-hit still runs and is checked by the session's trace-diff falsifier. Under `enforce`
 * (Slice 3) a hit on a coordinator-seeded entry is skipped (`skip`): the file never reaches the process, and the
 * process's history does not grow, so its next file keys exactly as if the skipped one was never scheduled there.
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
 * One warm process's unit history: the files it ran (in order) and whether it is residue-free before its next file
 * (set from the boot's taint on `ready`, then by each finished unit).
 */
export interface WarmUnitHistory {
  readonly prior: string[]
  clean: boolean
}

export const freshUnitHistory = (): WarmUnitHistory => ({ prior: [], clean: false })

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
  readonly kind: 'run'
  /** The file's whole env: its hermetic env plus the unit's tracer plumbing minus the root token (segment-borne). */
  readonly env: NodeJS.ProcessEnv
  readonly segment: WarmSegment | null
  /** Classify / log / record the finished file; true when its process must be retired before its next file. */
  finish(warm: WarmFileResult): boolean
}

/** A warm file's start: run it on the process, or skip it on an enforced gate unit cache hit (`entry`: its key). */
export type WarmUnitStart = WarmUnitRun | { readonly kind: 'skip'; readonly entry: string }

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
): WarmUnitStart {
  const history = proc.history
  if (gate.kind === 'untraced') {
    history.prior.push(file)
    return { kind: 'run', env: fileEnv, segment: null, finish: () => false }
  }
  const spec = {
    name: gate.name,
    argv: [...proc.argv, file],
    env: fileEnv,
    tempRoots: [...tempRoots, ...gate.tempRoots],
    inputs: [`warm-affinity:${proc.key}`, `warm-prior:${JSON.stringify(history.prior)}`],
    runs: [],
  }
  const start = gate.session.startTestUnit(spec, 'first')
  if (start.kind === 'skip') return start
  const unit = start.unit
  const { [UNIT_TOKEN_ENV]: token, ...plumbing } = unit.env
  const dir = plumbing[UNIT_TRACE_DIR_ENV]
  const roots = plumbing[UNIT_TEMP_ROOTS_ENV]
  if (token === undefined || dir === undefined || roots === undefined)
    throw new Error(
      'fast-test-warm-units: shadow unit env lacks its token / trace dir / temp roots',
    )
  history.prior.push(file)
  return {
    kind: 'run',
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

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
 *     to every later unit, so the process is retired after it. A fresh process's first unit never recycles it: its
 *     residue may be the boot's own, which a fresh process would only repeat.
 * Every would-hit still runs (shadow only) and is checked by the session's trace-diff falsifier.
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

/** One warm process's unit history: the files it ran (in order) and whether the last one left it residue-free. */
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
  /** Env added to the file's env: the unit's tracer plumbing, minus the root token (the segment carries it). */
  readonly env: Readonly<Record<string, string>>
  readonly segment: WarmSegment | null
  /** Classify / log / record the finished file; true when its process must be retired before its next file. */
  finish(warm: WarmFileResult): boolean
}

/** Begin `file`'s unit on a warm process with `history` (argv: the driver's own command line plus the file). */
export function beginWarmUnit(
  gate: WarmGateUnit,
  history: WarmUnitHistory,
  o: {
    readonly file: string
    readonly argv: readonly string[]
    readonly affinity: string
    readonly env: NodeJS.ProcessEnv
    readonly tempRoots: readonly string[]
  },
): WarmUnitRun {
  if (gate.kind === 'untraced') {
    history.prior.push(o.file)
    return { env: {}, segment: null, finish: () => false }
  }
  const unit = gate.session.begin({
    name: gate.name,
    argv: o.argv,
    env: o.env,
    tempRoots: [...o.tempRoots, ...gate.tempRoots],
    inputs: [`warm-affinity:${o.affinity}`, `warm-prior:${JSON.stringify(history.prior)}`],
    runs: [],
  })
  const { [UNIT_TOKEN_ENV]: token, ...env } = unit.env
  const dir = env[UNIT_TRACE_DIR_ENV]
  const roots = env[UNIT_TEMP_ROOTS_ENV]
  if (token === undefined || dir === undefined || roots === undefined)
    throw new Error('fast-test-warm-units: shadow unit env lacks its token / trace dir / temp roots')
  history.prior.push(o.file)
  return {
    env,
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

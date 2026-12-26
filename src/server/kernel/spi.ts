/**
 * Confirmation-kernel SPI (Wave 4 W4-B1; locked decisions D1=A, D6=B).
 *
 * Pure, synchronous contracts between the R3-05 verdict core and the host. This is a LEAF module:
 * it imports only zero-runtime brand types, performs no I/O, reads no clock / randomness / environment, and declares no
 * async function (D6=B): async prove/replay runners collect observations outside the kernel;
 * verdicts are pure synchronous functions of those immutable observations.
 */
import type { KernelConfirmedVerdict } from '../../shared/brands.ts'
import { RESERVED_PROTO_KEYS } from '../core/js/proto-keys.ts'

/** Single-source Tier 1 witness brand (`src/shared/brands.ts`), minted only by `mintKernelConfirmedVerdict` below. */
export type { KernelConfirmedVerdict } from '../../shared/brands.ts'

/** SPI contract revision; bumped on any breaking change to the shapes below. */
export const KERNEL_SPI_VERSION = 'w4b1.3' as const

/* --- Deterministic environment --- */

/** Explicit, host-supplied clock. The kernel never reads wall time itself. */
export interface KernelClock {
  /** Epoch milliseconds as decided by the host (fixed for deterministic replays). */
  now(): number
}

export type KernelEnvMode = 'production' | 'benchmark' | 'test'

/** Deterministic kernel environment: clock, seed and string metadata are all explicit inputs. */
export interface KernelEnv {
  readonly clock: KernelClock
  /** Deterministic seed label for any seeded derivation (never `Math.random`). */
  readonly seed: string
  readonly mode: KernelEnvMode
  readonly metadata: Readonly<Record<string, string>>
}

export interface KernelEnvInput {
  readonly clock?: KernelClock
  readonly epochMs?: number
  readonly seed?: string
  readonly mode?: KernelEnvMode
  readonly metadata?: Readonly<Record<string, string>>
}

const KERNEL_ENV_MODES: ReadonlySet<string> = new Set(['production', 'benchmark', 'test'])

function isRecordObject(value: unknown): boolean {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function freezeClock(clock: KernelClock): Readonly<KernelClock> {
  const rawNow = clock.now.bind(clock)
  return Object.freeze({
    now: (): number => {
      const value = assertSynchronousVerdict(rawNow(), 'KernelClock.now')
      if (typeof value !== 'number' || !Number.isFinite(value)) {
        throw new TypeError('KernelClock: now() must return a finite number (fail-closed).')
      }
      return value
    },
  })
}

/** A clock frozen at `epochMs` (default 0) — the deterministic default for verdict evaluation. */
export function fixedKernelClock(epochMs = 0): KernelClock {
  if (typeof epochMs !== 'number' || !Number.isFinite(epochMs))
    throw new TypeError('KernelClock: epochMs must be a finite number (fail-closed).')
  return Object.freeze({ now: () => epochMs })
}

/** Validate and freeze a kernel environment. Misconfiguration throws instead of falling back silently. */
export function createKernelEnv(input: KernelEnvInput = {}): Readonly<KernelEnv> {
  if (!isRecordObject(input))
    throw new TypeError('KernelEnv: input must be an object (fail-closed).')
  if (
    input.epochMs !== undefined &&
    (typeof input.epochMs !== 'number' || !Number.isFinite(input.epochMs))
  ) {
    throw new TypeError('KernelEnv: epochMs must be a finite number (fail-closed).')
  }
  if (
    input.clock !== undefined &&
    (!isRecordObject(input.clock) || typeof input.clock.now !== 'function')
  ) {
    throw new TypeError('KernelEnv: clock.now must be a function (fail-closed).')
  }
  const seed = input.seed ?? 'kovo-kernel'
  if (typeof seed !== 'string' || seed.length === 0)
    throw new TypeError('KernelEnv: seed must be a non-empty string (fail-closed).')
  const mode = input.mode ?? 'production'
  if (!KERNEL_ENV_MODES.has(mode))
    throw new TypeError(`KernelEnv: unknown mode "${String(mode)}" (fail-closed).`)
  if (input.metadata !== undefined && !isRecordObject(input.metadata)) {
    throw new TypeError('KernelEnv: metadata must be a plain record of strings (fail-closed).')
  }
  const metadata: [string, string][] = []
  for (const key of Object.keys(input.metadata ?? {})) {
    if (RESERVED_PROTO_KEYS.has(key))
      throw new TypeError(`KernelEnv: forbidden metadata key "${key}" (fail-closed).`)
    const value = (input.metadata as Record<string, unknown>)[key]
    if (typeof value !== 'string')
      throw new TypeError(`KernelEnv: metadata "${key}" must be a string (fail-closed).`)
    metadata.push([key, value])
  }
  return Object.freeze({
    clock: input.clock ? freezeClock(input.clock) : fixedKernelClock(input.epochMs ?? 0),
    seed,
    mode,
    metadata: Object.freeze(Object.fromEntries(metadata)),
  })
}

/* --- Pure verdict contracts --- */

/** Canonical pure synchronous verdict shape. */
export interface Verdict {
  readonly confirmed: boolean
  readonly reason: string
  readonly evidence?: Readonly<Record<string, unknown>>
  readonly diagnostics?: readonly string[]
}

/**
 * D6=B runtime guard: a verdict-core result must never be a thenable. Returns `value` unchanged;
 * throws fail-closed when an injected handler tried to smuggle async work into the verdict core.
 */
export function assertSynchronousVerdict<T>(value: T, label: string): T {
  const then =
    value !== null && (typeof value === 'object' || typeof value === 'function')
      ? (value as { then?: unknown }).then
      : undefined
  if (typeof then === 'function')
    throw new TypeError(
      `${label}: verdict core returned a thenable (D6=B: verdicts are pure synchronous functions of observations).`,
    )
  return value
}

/**
 * Mint the frozen `KernelConfirmedVerdict` witness for a verdict the kernel evaluated synchronously to
 * `confirmed: true`. Rejects thenables (D6=B) and anything not strictly `confirmed === true`; the witness is a
 * frozen shallow envelope, so no caller can flip it after minting. Kernel-only (`scripts/brand-registry.json`).
 */
export function mintKernelConfirmedVerdict<T extends Pick<Verdict, 'confirmed'>>(
  verdict: T,
): KernelConfirmedVerdict<T> {
  const checked = assertSynchronousVerdict(verdict, 'mintKernelConfirmedVerdict')
  if (checked === null || typeof checked !== 'object' || checked.confirmed !== true) {
    throw new TypeError(
      'mintKernelConfirmedVerdict: only a confirmed kernel verdict can be witnessed (fail-closed).',
    )
  }
  const envelope: Readonly<T> = Object.freeze({ ...checked })
  return envelope as KernelConfirmedVerdict<T>
}

/**
 * C111 W1-E Tier 1 Proven result of an authz / RLS facade: a confirmation leaves the kernel only as its minted
 * `KernelConfirmedVerdict` witness; a rejection stays the plain unbranded verdict.
 */
/** The fields every authz / RLS oracle verdict carries (its `evidence` is a closed per-oracle interface). */
export interface AuthzVerdictCore {
  readonly confirmed: boolean
  readonly reason: string
  readonly rejectedBy: string | null
}

export type AuthzFacadeVerdict<V extends AuthzVerdictCore> =
  | (V & { readonly confirmed: false })
  | KernelConfirmedVerdict<V>

/** Witness an authz / RLS facade verdict: mint only a synchronous `confirmed: true` verdict (D6=B guard first). */
export function witnessAuthzVerdict<V extends AuthzVerdictCore>(
  verdict: V,
  label: string,
): AuthzFacadeVerdict<V> {
  const checked = assertSynchronousVerdict(verdict, label)
  if (checked.confirmed === true) return mintKernelConfirmedVerdict(checked)
  return checked as V & { readonly confirmed: false }
}

/**
 * C111 W1-E counterfactual premise replay telemetry: what the unchanged kernel WOULD decide under a substituted premise.
 * Deliberately unbranded and confirmation-free (`wouldConfirm`, never `confirmed`): it can never enter
 * `FindingSink.confirm`, and replaying a premise never mints `KernelConfirmedVerdict` or `HostVerifiedPremise`.
 */
export interface CounterfactualPremiseTelemetry {
  readonly kind: 'counterfactual_premise_replay'
  readonly wouldConfirm: boolean
  readonly rejectedBy: string | null
}

/* --- Kernel facade --- */

/** Any pure synchronous kernel function (parameter types are bound by the concrete facade). */
export type PureKernelFn = (...args: never[]) => unknown

/** The verdict-core entry points every kernel facade binds. */
export interface KernelVerdictCore {
  readonly evaluateTerminalOracle: PureKernelFn
  readonly classifyTerminalEffect: PureKernelFn
  /** C95-S1D: the causal proof entry (authz requests settle through the authz bridge; prove settlement calls it). */
  readonly evaluateCausalProof: PureKernelFn
}

export type TerminalOracleKind = 'single_hop' | 'v8_family'

export interface TerminalOracleDescriptor {
  readonly id: string
  readonly kind: TerminalOracleKind
  /** `false` when the handler came from this kernel instance's `extraTerminalOracles`. */
  readonly builtIn: boolean
}

/** Read-only view of one kernel instance's terminal oracle set. */
export interface TerminalOracleCatalog {
  resolveTerminalOracle(id: string): TerminalOracleDescriptor | null
  listTerminalOracleClasses(): readonly string[]
}

/** Frozen kernel facade: verdict core + terminal oracle catalog + deterministic environment. */
export type Kernel<
  Core extends KernelVerdictCore = KernelVerdictCore,
  Registry = unknown,
> = Readonly<
  Core &
    TerminalOracleCatalog & {
      readonly spiVersion: typeof KERNEL_SPI_VERSION
      readonly env: Readonly<KernelEnv>
      /** The instance's own (sealed) terminal oracle registry. */
      readonly terminalOracles: Registry
    }
>

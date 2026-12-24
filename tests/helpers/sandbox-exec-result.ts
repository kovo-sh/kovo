/**
 * Canonical test factory for the `RuntimeSandboxPort.execBash` result ADT (`RuntimeSandboxExecOutcome`): one inline
 * arm (full streams, no spill pointer) and one spilled arm (empty streams + head / tail / `outputPath`). Fakes build
 * results here instead of ad-hoc partial object literals, so an illegal half-spilled shape is a `tsc` error.
 */
import type {
  RuntimeSandboxExecOutcome,
  RuntimeSandboxExecResult,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'

type InlineArm = Extract<RuntimeSandboxExecOutcome, { readonly truncated: false }>
type SpilledArm = Extract<RuntimeSandboxExecOutcome, { readonly truncated: true }>

const FACTS = { exitCode: 0, signal: null, timedOut: false, durationMs: 1 } as const

/** An inline (un-spilled) result; `totalBytes` defaults to the combined stream bytes. */
export function inlineSandboxExecResult(
  over: Partial<Omit<InlineArm, 'truncated'>> = {},
): InlineArm {
  const stdout = over.stdout ?? ''
  const stderr = over.stderr ?? ''
  const totalBytes = Buffer.byteLength(stdout) + Buffer.byteLength(stderr)
  return { ...FACTS, totalBytes, ...over, stdout, stderr, truncated: false }
}

/** A spilled result: the combined output lives at `outputPath`; the inline streams are always empty. */
export function spilledSandboxExecResult(
  spill: Pick<SpilledArm, 'outputPath' | 'totalBytes'> &
    Partial<Omit<SpilledArm, 'truncated' | 'stdout' | 'stderr'>>,
): SpilledArm {
  return {
    ...FACTS,
    head: '',
    tail: '',
    omitted: { firstByte: 0, lastByte: spill.totalBytes - 1, firstLine: 1, lastLine: 1 },
    spillTruncated: false,
    ...spill,
    stdout: '',
    stderr: '',
    truncated: true,
  }
}

/** Compile-time bridge: every ADT arm is a legacy `RuntimeSandboxExecResult` (out-of-lease consumers keep reading it). */
export const asLegacySandboxExecResult = (r: RuntimeSandboxExecOutcome): RuntimeSandboxExecResult =>
  r

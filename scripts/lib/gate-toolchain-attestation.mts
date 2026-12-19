/**
 * Gate-runner toolchain attestation: the environment a `run-fast-tests.sh` verdict was produced in, self-reported by
 * the runner that produced it (text: one `Fast-test toolchain: ...` line, which GitHub's `--log-failed` keeps with the
 * failed step; `--json`: the report's `toolchain` field). Fields are the gate-cache toolchain (gate-tree-cache.mts
 * `gateToolchain`) minus its day bucket and installed-dependency digest: the runner's Node version and installed
 * TypeScript version. ci-auto-heal's CI_ONLY rung compares the failing CI job's attestation with each worker re-run's:
 * a missing, unknown or different attestation is never evidence that a failure is CI-only. The dependency install is
 * not compared: a failure that passes on our workers at the run head never locks main over an install digest.
 */
import { installedTypeScriptVersion } from './gate-tree-cache.mts'

export const TOOLCHAIN_ATTESTATION_PREFIX = 'Fast-test toolchain:'
/** The compared fields, in attestation order. */
export const TOOLCHAIN_FIELDS = ['node', 'ts'] as const

export interface RunnerToolchain {
  readonly node: string
  readonly ts: string
}
/** `toolchain` of a `--json` report: the attested toolchain, or why the runner could not attest one. */
export type ToolchainAttestation =
  | { readonly kind: 'attested'; readonly toolchain: RunnerToolchain }
  | { readonly kind: 'unknown'; readonly reason: string }

const ATTESTED_LINE_RE = /^Fast-test toolchain: node=(v\d+\.\d+\.\d+\S*) ts=(\S+)$/
const FIELD_RE: Readonly<Record<(typeof TOOLCHAIN_FIELDS)[number], RegExp>> = {
  node: /^v\d+\.\d+\.\d+\S*$/,
  ts: /^\S+$/,
}

/** This process's runner toolchain in checkout `repo`; an unreadable install is `unknown` with the reason. */
export function attestRunnerToolchain(repo: string): ToolchainAttestation {
  try {
    return {
      kind: 'attested',
      toolchain: { node: process.version, ts: installedTypeScriptVersion(repo) },
    }
  } catch (err) {
    return { kind: 'unknown', reason: err instanceof Error ? err.message : String(err) }
  }
}

/** The runner's text-mode attestation line. */
export function formatToolchainAttestation(a: ToolchainAttestation): string {
  if (a.kind === 'unknown') return `${TOOLCHAIN_ATTESTATION_PREFIX} unknown (${a.reason})`
  const { node, ts } = a.toolchain
  return `${TOOLCHAIN_ATTESTATION_PREFIX} node=${node} ts=${ts}`
}

/** The toolchain an attestation line names; null for any other line (incl. an `unknown` attestation). */
export function parseToolchainAttestationLine(line: string): RunnerToolchain | null {
  const m = ATTESTED_LINE_RE.exec(String(line).trim())
  return m ? { node: m[1]!, ts: m[2]! } : null
}

/** The toolchain of a `--json` report's `toolchain` field; null when absent, unknown or malformed. */
export function reportToolchain(value: unknown): RunnerToolchain | null {
  const a = value as { kind?: unknown; toolchain?: Record<string, unknown> } | null
  if (a?.kind !== 'attested' || typeof a.toolchain !== 'object' || a.toolchain === null) return null
  const t = a.toolchain
  const ok = TOOLCHAIN_FIELDS.every(f => typeof t[f] === 'string' && FIELD_RE[f].test(t[f]))
  return ok ? { node: String(t.node), ts: String(t.ts) } : null
}

/** Fields on which `local` differs from `ci` (empty: same environment). */
export function toolchainMismatch(ci: RunnerToolchain, local: RunnerToolchain): string[] {
  return TOOLCHAIN_FIELDS.filter(f => ci[f] !== local[f]).map(f => `${f}:${ci[f]}!=${local[f]}`)
}

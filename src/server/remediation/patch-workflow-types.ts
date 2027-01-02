/**
 * Patch workflow types, the LLM author output schema, and the facade host port.
 *
 * Split from `patch-workflow.ts` (Council 15); public types are re-exported unchanged by the facade.
 */
import type { RegistryPolicy, RepoExecResult } from './repo-exec.ts'
import { z } from 'zod'
import type { Finding } from '../../domain.ts'
import type { DeclarativeReplaySpec } from '../../replay-spec.ts'
import type { BrokerHttpRequest, Grant, RequestBroker } from '../boundary/transport/broker.ts'
import type { LabRunner } from '../lab-runner.ts'
import type { NamedSecret } from '../redact.ts'
import type { ResolvedModelProfile } from '../runtime/llm/model-settings.ts'
import type { LlmSpendMeter } from '../core/ports/llm-spend.ts'
import type { WorkerBackend } from '../runtime/sandbox/worker-backend.ts'
import type { Store } from '../store.ts'

declare const repoRelPathBrand: unique symbol
/**
 * A repository-relative POSIX path in final form: the exact key the diff parser, the patched-copy writer, and every
 * gate compare. Values come only from `admitRawRepoRelPath` (author / finding input) or `hostParsedRepoRelPath`
 * (already-parsed `normalizedPath` / `filesModified`); nothing ever re-strips a prefix from one.
 */
export type RepoRelPath = string & { readonly [repoRelPathBrand]: 'RepoRelPath' }

/** Outcome of admitting an untrusted path; a refusal names the exact rule so the author can resend the path. */
export type RawRepoRelPathAdmission =
  | { kind: 'admitted'; path: RepoRelPath }
  | { kind: 'refused'; raw: string; reason: string }

/** Structural defect of a candidate repo-relative path, or `null` when it is canonical. */
function repoRelPathDefect(path: string): string | null {
  if (path === '') return 'empty path'
  if (/[\x00-\x1f\x7f]/.test(path)) return 'control character in path'
  if (path.includes('\\')) return 'backslash separator (use `/`)'
  if (path.startsWith('/')) return 'absolute path (cite it relative to the repository root)'
  if (path.split('/').some(seg => seg === '' || seg === '.' || seg === '..'))
    return 'empty, `.` or `..` path segment'
  return null
}

/**
 * Admit an author- or finding-supplied path verbatim. No prefix is ever stripped (a top-level `a/` directory stays
 * itself) and the disk is never probed for a candidate spelling: the cited string is the path every gate compares.
 */
export function admitRawRepoRelPath(raw: string): RawRepoRelPathAdmission {
  const defect = repoRelPathDefect(raw)
  return defect === null
    ? { kind: 'admitted', path: raw as RepoRelPath }
    : { kind: 'refused', raw, reason: `Refused repository path "${raw}": ${defect}.` }
}

/**
 * Brand a path the host already parsed (`parseUnifiedDiff` `normalizedPath`, `applyUnifiedDiffToDirectory`
 * `filesModified`) verbatim: its one diff prefix is already gone, so a top-level `a/` directory stays itself.
 * A structurally invalid value is a host wiring bug and throws (fail closed).
 */
export function hostParsedRepoRelPath(path: string): RepoRelPath {
  const defect = repoRelPathDefect(path)
  if (defect !== null)
    throw new Error(`Host-parsed repository path "${path}" is invalid: ${defect}.`)
  return path as RepoRelPath
}

/** `export_blocked`: the verified diff carries exact credential material, so it can never ship byte-identical. */
export type PatchStatus = 'draft' | 'approved' | 'rejected' | 'withheld' | 'export_blocked'
export type CallerCompatibility = 'attacker_only' | 'needs_operator_step' | 'breaks_callers'
export type DynamicRetestVerdict = 'fixed' | 'reproduced' | 'inconclusive' | 'skipped'

export interface PatchCodeLocation {
  repo: string
  file: string
  startLine: number
  endLine: number
  snippet?: string
  label?: string
}
export interface CoverageInventoryEntry {
  file: string
  line?: number
  symbol: string
  role: 'primary_sink' | 'sibling_route' | 'sibling_writer' | 'middleware' | 'helper'
  coveredByPatch: boolean
  notes: string
}
/**
 * Host offline syntax / static-AST verdict for an authored patch. A discriminated union so "never ran" can never read
 * as a pass: only `passed` clears Gate 1 (`not_applicable` = nothing checkable, e.g. a pure deletion diff).
 */
export type PatchSyntaxCheckResult =
  | { kind: 'passed'; command: string; output?: string }
  | { kind: 'failed'; command: string; output: string }
  | { kind: 'toolchain_unavailable'; reason: string; output?: string }
  | { kind: 'not_applicable'; reason: string }
export interface PatchApplicabilityResult {
  applicable: boolean
  filesModified: string[]
  syntaxCheck: PatchSyntaxCheckResult
  hasSubstantiveDiffChange: boolean
  citedFileModified: boolean
  fixAppliedToCitedFile: boolean
  error?: string
  /** `kovo.repoExec` run of the author's `testCommand` against the patched scratch copy (absent when none given). */
  repoExec?: RepoExecResult
}
export interface PatchAuthorOutput {
  repo: string
  coverageInventory: CoverageInventoryEntry[]
  fixBefore: string
  fixAfter: string
  diff: string
  codeLocations: PatchCodeLocation[]
  rationale: string
  /** Author-synthesized repo test command run via `kovo.repoExec` on the patched copy (optional). */
  testCommand?: string
  syntaxCheck: PatchSyntaxCheckResult
  applicability?: PatchApplicabilityResult
}
export interface PatchGateResult {
  gate: 1 | 2 | 3 | 4 | 5 | 6
  name:
    | 'applicability'
    | 'security_closure'
    | 'sibling_coverage'
    | 'caller_compatibility'
    | 'repo_conventions'
    | 'dynamic_retest'
  passed: boolean
  detail: string
  enforcingLocation?: string
}
/** Host-decided gate rows for one authored patch (static gates 1/2/3/5; Gate 4 + 6 settle in the lab trial). */
export interface PatchGateEvaluation {
  approved: boolean
  status: PatchStatus
  callerCompatibility: CallerCompatibility
  gates: PatchGateResult[]
  reviewNotes: string
  enforcingLocation?: string
}
export interface PatchProposalResult {
  id: string
  runId: string
  findingId: string
  repo: string
  status: PatchStatus
  callerCompatibility: CallerCompatibility
  fixBefore: string
  fixAfter: string
  diff: string
  codeLocations: PatchCodeLocation[]
  coverageInventory: CoverageInventoryEntry[]
  gates: PatchGateResult[]
  reviewNotes: string
  dynamicRetestVerdict: DynamicRetestVerdict
  dynamicRetestSummary?: string
  createdAt: number
  updatedAt: number
}
export type PatchLlmCall = (prompt: { systemPrompt: string; userPrompt: string }) => Promise<string>

export interface PatchLabRetestContext {
  labRunner: LabRunner
  runId: string
  /** The lab's sanitized source workspace. */
  sanitizedRepoDir: string
  replaySpec: DeclarativeReplaySpec
  replaySpecId?: string
  envelopeTrust?: 'host_persisted' | 'untrusted'
  broker: RequestBroker
  grant: Grant
  /** Aborts when the retest's own job ends early (its run was stopped or cleaned up). */
  signal: AbortSignal
  storage?: Store
  assignmentId?: string
  baselineCaller?: BrokerHttpRequest
  baselineExpectStatus?: number[]
}
export interface PatchWorkflowParams {
  runId: string
  finding: Finding & { codeLocations?: PatchCodeLocation[] }
  repo: string
  reposDir: string
  backend?: WorkerBackend
  authorLlmCall?: PatchLlmCall
  modelProfiles?: readonly ResolvedModelProfile[]
  candidatePatch?: Partial<PatchAuthorOutput>
  labRetest?: PatchLabRetestContext
  signal?: AbortSignal
  secrets?: readonly NamedSecret[]
  /** The money meter of the run (required whenever `modelProfiles` author the patch). */
  spend?: LlmSpendMeter
  /** Run-scoped telemetry counter sink (e.g. `remediation.repo_exec.runs`). */
  onCounter?: (name: string) => void
  /** `kovo.repoExec` Tier-2 public-registry dependency install policy (required at every hop; never defaulted). */
  registryPolicy: RegistryPolicy
}
export interface SynthesizedBaselineCaller {
  caller: BrokerHttpRequest
  expectStatus: number[]
  source: 'explicit' | 'spec_control'
}

// ============================================================================
// LLM author output schema
// ============================================================================

export const authorOutputSchema = z.object({
  coverageInventory: z
    .array(
      z.object({
        file: z.string().min(1),
        line: z.number().int().positive().optional(),
        symbol: z.string().min(1),
        role: z.enum(['primary_sink', 'sibling_route', 'sibling_writer', 'middleware', 'helper']),
        coveredByPatch: z.boolean(),
        notes: z.string(),
      }),
    )
    .default([]),
  fixBefore: z.string().min(1),
  fixAfter: z.string(),
  diff: z.string().optional(),
  codeLocations: z
    .array(
      z.object({
        repo: z.string().min(1).optional(),
        file: z.string().min(1),
        startLine: z.number().int().positive(),
        endLine: z.number().int().positive(),
        snippet: z.string().optional(),
        label: z.string().optional(),
      }),
    )
    .min(1),
  rationale: z.string().min(1),
  testCommand: z.string().min(1).optional(),
})

// ============================================================================
// Facade host port
// ============================================================================

/**
 * Capabilities owned by the `patch-workflow.ts` facade that the split stages call: the Gate-6 baseline and per-run lock
 * helpers. The facade binds the port once at module load; the stages are only reachable through the facade, so an
 * unbound port is a wiring bug and fails closed.
 */
export interface PatchWorkflowHostPort {
  readonly synthesizeGate6BaselineCaller: (
    params: Gate6BaselineCallerParams,
  ) => SynthesizedBaselineCaller | null
  readonly withGate6RunLock: <T>(runId: string, fn: () => Promise<T>) => Promise<T>
}

/** Inputs for the facade's safe read-only Gate-6 baseline caller synthesis. */
export interface Gate6BaselineCallerParams {
  explicitBaselineCaller?: BrokerHttpRequest
  explicitExpectStatus?: number[]
  replaySpec: DeclarativeReplaySpec
  finding?: Finding
  storage?: Store
  runId?: string
  grant?: Grant
}

let boundHostPort: PatchWorkflowHostPort | null = null

export function bindPatchWorkflowHostPort(port: PatchWorkflowHostPort): void {
  boundHostPort = port
}

export function patchWorkflowHost(): PatchWorkflowHostPort {
  if (boundHostPort === null)
    throw new Error(
      'patch-workflow host port is unbound: load src/server/remediation/patch-workflow.ts first',
    )
  return boundHostPort
}

/**
 * `kovo index <repo-dir> [--out <path>] [--deadline-ms <n>]` (c64 M3): the standalone `$0` entrypoint -> guard -> id ->
 * sink index. It calls the session static pass's own builder (`buildRepoPolicyIndex`), so its JSONL is byte-identical
 * to the in-session `/kovo-shared/entrypoint-sink-index.jsonl` for the same repo, with zero containers and no model.
 *
 * Without `--out` the JSONL doc itself is written to stdout (pipe it into `jq` / `rg`); with `--out` the doc is written
 * atomically to that path and ONE `kovo.agent/v1` envelope reports the path and counts. A usage error is always an
 * envelope. A degraded policy model still yields the index (`policyGuards: null`, a `policy_model_degraded` warning).
 * `--deadline-ms` is the operator's wall-clock budget (unbounded by default; the operator signal still aborts).
 */
import { statSync } from 'node:fs'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import {
  type AgentExitCode,
  type AgentExitStatus,
  type AgentEnvelopeInput,
  type AgentWarning,
  exitCodeForStatus,
} from '../../../shared/agent-contract/index.ts'
import type { StageDegraded, StageOk } from '../../core/result/stage-result.ts'
import { SHARED_FILE_MODE, writeFileAtomic } from '../../core/scratch/shared-plane-files.ts'
import { closePolyglotParseClient } from '../../discovery/syntax/polyglot-client.ts'
import { buildRepoPolicyIndex } from '../../orchestration/session-static-surface.ts'
import { type AgentEnvelopeSink, emitAgentEnvelope } from './agent-envelope.ts'

const INDEX_COMMAND = 'kovo index'
const USAGE = 'Usage: kovo index <repo-dir> [--out <path>] [--deadline-ms <n>]'

export interface IndexCliIo {
  readonly stdout: { write(chunk: string): unknown }
  readonly signal: AbortSignal
}

type ParsedIndexArgs =
  | {
      readonly kind: 'ok'
      readonly repoDir: string
      readonly out: string | null
      readonly deadlineMs: number
    }
  | { readonly kind: 'usage'; readonly message: string }

function parseIndexArgs(argv: readonly string[], now: number): ParsedIndexArgs {
  let parsed
  try {
    parsed = parseArgs({
      args: [...argv],
      options: { out: { type: 'string' }, 'deadline-ms': { type: 'string' } },
      allowPositionals: true,
      strict: true,
    })
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
    return { kind: 'usage', message: err.message }
  }
  const [dir, ...extra] = parsed.positionals
  if (dir === undefined || extra.length > 0)
    return { kind: 'usage', message: 'expected exactly one <repo-dir>' }
  const repoDir = resolve(dir)
  if (!statSync(repoDir, { throwIfNoEntry: false })?.isDirectory())
    return { kind: 'usage', message: `<repo-dir> is not a directory: ${dir}` }
  const rawDeadline = parsed.values['deadline-ms']
  const budget = rawDeadline === undefined ? Number.POSITIVE_INFINITY : Number(rawDeadline)
  if (!(budget > 0)) return { kind: 'usage', message: '--deadline-ms must be a positive number' }
  const out = parsed.values.out === undefined ? null : resolve(parsed.values.out)
  return { kind: 'ok', repoDir, out, deadlineMs: now + budget }
}

/** Counts-only stage warnings (failure code + error class, never the raw message). */
function stageWarnings(
  stage: StageOk<unknown> | StageDegraded<unknown>,
  code: string,
): AgentWarning[] {
  if (stage.status === 'ok') return []
  return stage.failures.map(f => ({ code, message: `${f.stage}: ${f.code} (${f.errorName})` }))
}

export async function runIndexCli(
  argv: readonly string[],
  io: IndexCliIo,
  sink: AgentEnvelopeSink,
): Promise<AgentExitCode> {
  const startedAt = Date.now()
  const telemetry = () => ({ durationMs: Math.max(0, Date.now() - startedAt), runId: null })
  const envelope = (
    status: AgentExitStatus,
    data: AgentEnvelopeInput['data'],
    warnings: AgentWarning[],
  ): AgentExitCode => {
    const remediation = status === 'usage' ? [{ code: 'usage', message: USAGE, command: null }] : []
    const input = { command: INDEX_COMMAND, status, data, warnings, remediation }
    return emitAgentEnvelope({ ...input, telemetry: telemetry() }, sink).exitCode
  }
  const args = parseIndexArgs(argv, startedAt)
  if (args.kind === 'usage')
    return envelope('usage', {}, [{ code: 'usage', message: args.message }])
  const pass = buildRepoPolicyIndex({
    repoDir: args.repoDir,
    runtimeServerActions: [],
    deadlineMs: args.deadlineMs,
    signal: io.signal,
  })
  await closePolyglotParseClient()
  const warnings = [
    ...stageWarnings(pass.policyStage, 'policy_model_degraded'),
    ...stageWarnings(pass.sinkIndexStage, 'index_degraded'),
  ]
  const index = pass.sinkIndexStage.value
  if (index === null) return envelope(io.signal.aborted ? 'interrupted' : 'error', {}, warnings)
  const cut = (index.counts.filesSkipped ?? 0) + (index.counts.reachEntriesSkipped ?? 0) > 0
  const status: AgentExitStatus = cut ? 'budget_or_timeout' : 'ok'
  if (args.out === null) {
    io.stdout.write(index.text) // the stdout-doc mode prints no envelope: its exit code alone carries the status
    return exitCodeForStatus(status)
  }
  writeFileAtomic(args.out, index.text, SHARED_FILE_MODE)
  return envelope(status, { path: args.out, counts: { ...index.counts } }, warnings)
}

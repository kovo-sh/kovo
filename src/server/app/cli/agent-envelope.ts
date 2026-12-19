/**
 * Redacted `kovo.agent/v1` envelope emitter (c58 M5): the one stdout writer for every agent-facing `kovo ... --json`
 * command. The envelope is built and validated by the shared contract (`src/shared/agent-contract/`), every free-form
 * field is scrubbed, and the scrubbed envelope is re-validated before a single byte reaches stdout.
 *
 * Scrubbing reuses the canonical redactors only (no envelope-specific pattern table):
 *   1. `redactJsonValueForExport` — exact host secrets (`sink.secrets`: model API keys, vault secrets, persona
 *      session / bearer tokens) in every encoding variant, plus the heuristic credential shapes (known API-key
 *      prefixes, JWTs, `Bearer` values, PEM keys, credential-named JSON keys, signed-URL query params).
 *   2. Host canary markers (`kovo_tc_…` / `kovo_rb_…`, the single non-kernel `HOST_MARKER_RE`) — every token of every
 *      string leaf and object key, through the same structural JSON walker, so the output always re-serializes.
 *
 * Closed-grammar fields (`schemaVersion`, `status`, `exitCode`, machine `code`s, `durationMs`) carry no secret
 * material and are never rewritten; the final `parseAgentEnvelope` fails closed (throws) if any scrubbed field no
 * longer satisfies the contract, so a malformed envelope is never emitted.
 */
import { emitAgentEnvelope as writeEnvelope } from '../../../../packages/cli/src/agent-envelope.mjs'
import { HOST_MARKER_RE } from '../../../domain/seed-recipe.ts'
import {
  type AgentEnvelope,
  type AgentEnvelopeInput,
  buildAgentEnvelope,
  parseAgentEnvelope,
} from '../../../shared/agent-contract/index.ts'
import { redactJsonTree } from '../../core/redact/redact-heuristic.ts'
import { type NamedSecret, redactJsonValueForExport } from '../../redact.ts'

const HOST_MARKER_PLACEHOLDER = '[redacted:host_marker]'

/** Where one envelope goes and which exact host-held values it must never contain. */
export interface AgentEnvelopeSink {
  /** Exact secret values this invocation holds (API keys, vault secrets, session tokens, minted canaries). */
  readonly secrets: readonly NamedSecret[]
  /** Process stdout (or a test capture); receives exactly one JSON line per envelope. */
  readonly stdout: { write(chunk: string): unknown }
}

/**
 * A marker may sit inside a larger `[A-Za-z0-9_-]` run (`run-kovo_tc_…`, `id_kovo_rb_…`), so the anchored marker shape
 * is tested at every `-` / `_` segment boundary; from the first hit the rest of the run is replaced.
 */
function scrubHostMarkerRun(run: string): string {
  for (let i = 0; i < run.length; i += 1) {
    if (i > 0 && run[i - 1] !== '-' && run[i - 1] !== '_') continue
    if (HOST_MARKER_RE.test(run.slice(i))) return `${run.slice(0, i)}${HOST_MARKER_PLACEHOLDER}`
  }
  return run
}

function scrubHostMarkerTokens(text: string): string {
  return text.replace(/[A-Za-z0-9_-]+/g, scrubHostMarkerRun)
}

function scrubFreeForm<T>(value: T, secrets: readonly NamedSecret[]): T {
  return redactJsonTree(redactJsonValueForExport(value, secrets), {
    text: scrubHostMarkerTokens,
    literal: literal => literal,
    piiKey: null,
    subtree: null,
  })
}

/** Build, scrub, re-validate, and write one `kovo.agent/v1` envelope as a single JSON line; returns what was written. */
export function emitAgentEnvelope(
  input: AgentEnvelopeInput,
  sink: AgentEnvelopeSink,
): AgentEnvelope {
  const built = buildAgentEnvelope(input)
  const free = scrubFreeForm(
    {
      command: built.command,
      data: built.data,
      warnings: built.warnings,
      remediation: built.remediation,
      runId: built.telemetry.runId,
    },
    sink.secrets,
  )
  const envelope = parseAgentEnvelope({
    ...built,
    command: free.command,
    data: free.data,
    warnings: free.warnings,
    remediation: free.remediation,
    telemetry: { durationMs: built.telemetry.durationMs, runId: free.runId },
  })
  writeEnvelope(envelope, sink.stdout)
  return envelope
}

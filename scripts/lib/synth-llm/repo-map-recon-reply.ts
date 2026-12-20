/**
 * Synth-LLM reply for the coding swarm's Turn-0 repo-map recon (`repo-map-recon.ts`).
 *
 * The recon is a separate bash conversation launched beside the `$0` floor, before the Root's first turn. Served by a
 * case policy, it would claim the case's first-come proof chain (so the Root never runs it) and, never writing its
 * artifact, would hold the Root back until the recon's wrap-up notice. The harness therefore answers it outside the
 * policy: turn 1 writes the empty `kovo-repo-map/v1` document with one `bash` call (a quoted heredoc), every later turn
 * replies without a tool call so the host validates and publishes it.
 *
 * The session is recognized by its exact system prompt (the first `developer` input item: the real producer's
 * `renderRepoMapSystemPrompt`), never by prose matching.
 */
import { renderRepoMapSystemPrompt } from '../../../src/server/engine/coding-swarm/repo-map/repo-map-prompt.ts'
import {
  REPO_MAP_DOC,
  REPO_MAP_SCHEMA,
} from '../../../src/server/engine/coding-swarm/repo-map/repo-map-types.ts'
import type { JsonRecord, SynthRequestView, SynthToolCall } from './types.ts'
import { asRecord } from './world-tracker.ts'

const RECON_SYSTEM_PROMPT = renderRepoMapSystemPrompt()

/** True when the request is the repo-map recon conversation (its run-constant system prompt heads the input). */
export function isRepoMapReconRequest(body: JsonRecord): boolean {
  const head = Array.isArray(body.input) ? asRecord(body.input[0]) : null
  return head?.role === 'developer' && head.content === RECON_SYSTEM_PROMPT
}

/** The recon turn's tool calls: one artifact write on its first turn, none after (the host then settles it). */
export function repoMapReconCalls(view: SynthRequestView, shellTool: string): SynthToolCall[] {
  if (view.priorCalls.length > 0) return []
  const doc = { schema: REPO_MAP_SCHEMA, routes: [], authFiles: [], highValue: [] }
  return [
    {
      name: shellTool,
      arguments: {
        command: `cat > /kovo-scratch/${REPO_MAP_DOC} <<'EOF'\n${JSON.stringify(doc)}\nEOF`,
      },
    },
  ]
}

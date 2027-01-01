#!/usr/bin/env node
/**
 * Pinned token counts of the swarm's KV-shared session prompt text (run by `scripts/check-prose-coaching-ratchet.mts`
 * and standalone): per session kind, the run-invariant static head (`buildWorkerSystemPrompt` up to its per-run
 * `Run facts:` block) plus the per-worker opening tail (`SESSION_OPENING_TAIL`), estimated at the one registered
 * `LLM_CHARS_PER_TOKEN` ratio.
 *
 * Each pin is the exact measured count of the current tree (a structural pin, like the static-head SHA pins in
 * `tests/sys-contract-canary.test.ts`), never headroom: any prompt edit — growth or diet — fails until the same diff
 * re-pins the count, so every prompt token added to every worker session is a reviewed, visible number.
 */
import { LLM_CHARS_PER_TOKEN } from '../../src/server/core/budgets/run-safety-budgets-llm.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  type SwarmSessionKind,
  type WorkerPromptRuntime,
} from '../../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { ORACLE_SPEC_REGISTRY } from '../../src/server/verify/coding-prove/oracle-spec-registry.ts'

/** Measured static head + opening tail tokens per session kind (re-pin in the diff that changes the prompt). */
export const SESSION_PROMPT_TOKEN_CEILINGS: Readonly<Record<SwarmSessionKind, number>> = {
<<<<<<< HEAD
  root: 3573,
=======
  root: 3536,
>>>>>>> main
  child_auditor: 564,
  child_prover: 2258,
}

/** Any runtime renders the same run-invariant head: one synthetic origin, persona and the full oracle registry. */
const RUNTIME: WorkerPromptRuntime = {
  allowedOrigins: ['https://app-a.test'],
  personas: [{ id: 'owner', authenticated: true, tenant: 'tenant-a', role: 'owner' }],
  repo: null,
  kernel: { listOracles: () => ORACLE_SPEC_REGISTRY.map(s => s.canonicalName) },
  telemetry: { recordCounter: () => {} },
}

const FACTS_MARKER = '\nRun facts:\n'

/** The rendered KV-shared text of one session kind: its static head and its opening tail. */
export function sessionPromptText(kind: SwarmSessionKind): { head: string; tail: string } {
  const prompt = buildWorkerSystemPrompt(RUNTIME, 'https://app-a.test/', kind)
  const end = prompt.indexOf(FACTS_MARKER)
  if (end < 0)
    throw new Error(`session ${kind}: no '${FACTS_MARKER.trim()}' block in the system prompt`)
  return { head: prompt.slice(0, end), tail: SESSION_OPENING_TAIL[kind] }
}

/** `ceil(utf8 bytes / LLM_CHARS_PER_TOKEN)`: the registered estimate every swarm budget uses. */
export const estimatePromptTokens = (text: string): number =>
  Math.ceil(Buffer.byteLength(text, 'utf8') / LLM_CHARS_PER_TOKEN)

/** Measured tokens of every session kind (pin order). */
export function measureSessionPromptTokens(): Record<SwarmSessionKind, number> {
  const kinds = Object.keys(SESSION_PROMPT_TOKEN_CEILINGS) as SwarmSessionKind[]
  return Object.fromEntries(
    kinds.map(kind => {
      const { head, tail } = sessionPromptText(kind)
      return [kind, estimatePromptTokens(head) + estimatePromptTokens(tail)]
    }),
  ) as Record<SwarmSessionKind, number>
}

/** Every session kind whose measured tokens differ from its pin (growth and diet alike need a re-pin). */
export function checkSessionPromptTokenBudget(): { ok: boolean; violations: string[] } {
  const measured = measureSessionPromptTokens()
  const violations = (Object.keys(measured) as SwarmSessionKind[]).flatMap(kind => {
    const pinned = SESSION_PROMPT_TOKEN_CEILINGS[kind]
    const now = measured[kind]
    return now === pinned
      ? []
      : [
          `session-prompt-tokens ${kind}: pinned ${pinned}, measured ${now} ` +
            `(${now > pinned ? '+' : ''}${now - pinned}); re-pin SESSION_PROMPT_TOKEN_CEILINGS in ` +
            'scripts/lib/session-prompt-token-budget.mts',
        ]
  })
  return { ok: violations.length === 0, violations }
}

if (import.meta.main) {
  const { ok, violations } = checkSessionPromptTokenBudget()
  if (ok)
    process.stdout.write(
      `PASS session prompt tokens ${JSON.stringify(measureSessionPromptTokens())}\n`,
    )
  else process.stderr.write(`FAIL session prompt tokens\n${violations.join('\n')}\n`)
  process.exitCode = ok ? 0 : 1
}

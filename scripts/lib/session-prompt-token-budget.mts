#!/usr/bin/env node
/**
 * The committed text of the swarm's KV-shared session prompts, and its token counts (run by
 * `scripts/check-prose-coaching-ratchet.mts`, `tests/sys-contract-canary.test.ts` and standalone): per session kind, the
 * run-invariant static head (`buildWorkerSystemPrompt` up to its per-run `Run facts:` block) plus the per-worker opening
 * tail (`SESSION_OPENING_TAIL`), estimated at the one registered `LLM_CHARS_PER_TOKEN` ratio.
 *
 * The pin is the exact text, never a hash or a count of it: any prompt edit fails until the same diff regenerates
 * `tests/fixtures/session-prompts/` with `--write`, so every prompt byte is a reviewed line. Two branches that edit
 * different clauses merge by git's own text merge into the merged prompt; two hashes or counts never could. For that the
 * Script API every proving session embeds is stored once, and a clause per line (a trailing ` \` joins the next line).
 *
 *   node scripts/lib/session-prompt-token-budget.mts [--write]
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { LLM_CHARS_PER_TOKEN } from '../../src/server/core/budgets/run-safety-budgets-llm.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../../src/server/engine/coding-swarm/swarm-proof-api-preamble.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  type SwarmSessionKind,
  type WorkerPromptRuntime,
} from '../../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { ORACLE_SPEC_REGISTRY } from '../../src/server/verify/coding-prove/oracle-spec-registry.ts'

/** Any runtime renders the same run-invariant head: one synthetic origin, persona and the full oracle registry. */
const RUNTIME: WorkerPromptRuntime = {
  allowedOrigins: ['https://app-a.test'],
  personas: [{ id: 'owner', authenticated: true, tenant: 'tenant-a', role: 'owner' }],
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

const SNAPSHOT_DIR = 'tests/fixtures/session-prompts'
const SNAPSHOT_ROOT = fileURLToPath(new URL(`../../${SNAPSHOT_DIR}/`, import.meta.url))
const SCRIPT_API_FILE = 'script-api.txt'
const SCRIPT_API_MARK = '{{script-api.txt}}'
const TAIL_MARK = '\n\n## opening tail\n'
const KINDS = Object.keys({
  root: true,
  root_solo: true,
  child_auditor: true,
  child_prover: true,
} satisfies Record<SwarmSessionKind, true>) as SwarmSessionKind[]

type SessionPrompt = ReturnType<typeof sessionPromptText>

const toLines = (text: string): string => `${text.replace(/([.;:,]) (?=\S)/g, '$1 \\\n')}\n`
const fromLines = (lines: string): string => lines.replace(/\n$/, '').replaceAll(' \\\n', ' ')

/** A committed snapshot file; an absent one reads as empty, which no rendered prompt equals. */
const committed = (file: string): string =>
  existsSync(join(SNAPSHOT_ROOT, file)) ? readFileSync(join(SNAPSHOT_ROOT, file), 'utf8') : ''

/** The prompt text the tree commits for one session kind, read back from its snapshot files. */
export function committedSessionPrompt(kind: SwarmSessionKind): SessionPrompt {
  const [head = '', tail = ''] = fromLines(committed(`${kind}.txt`)).split(TAIL_MARK)
  return { head: head.replace(SCRIPT_API_MARK, () => fromLines(committed(SCRIPT_API_FILE))), tail }
}

/** Every snapshot file as the current prompt builders render it. */
function renderedSnapshots(): [file: string, text: string][] {
  return [
    [SCRIPT_API_FILE, toLines(CODING_SWARM_PROOF_API_PREAMBLE)],
    ...KINDS.map((kind): [string, string] => {
      const { head, tail } = sessionPromptText(kind)
      const own = head.replace(CODING_SWARM_PROOF_API_PREAMBLE, () => SCRIPT_API_MARK)
      return [`${kind}.txt`, toLines(own + TAIL_MARK + tail)]
    }),
  ]
}

/** `ceil(utf8 bytes / LLM_CHARS_PER_TOKEN)`: the registered estimate every swarm budget uses. */
export const estimatePromptTokens = (text: string): number =>
  Math.ceil(Buffer.byteLength(text, 'utf8') / LLM_CHARS_PER_TOKEN)

const tokensByKind = (
  promptOf: (kind: SwarmSessionKind) => SessionPrompt,
): Record<SwarmSessionKind, number> =>
  Object.fromEntries(
    KINDS.map(kind => {
      const { head, tail } = promptOf(kind)
      return [kind, estimatePromptTokens(head) + estimatePromptTokens(tail)]
    }),
  ) as Record<SwarmSessionKind, number>

/** Tokens of the committed prompt text per session kind. */
export const SESSION_PROMPT_TOKEN_CEILINGS: Readonly<Record<SwarmSessionKind, number>> =
  tokensByKind(committedSessionPrompt)

/** Measured tokens of every session kind (pin order). */
export const measureSessionPromptTokens = (): Record<SwarmSessionKind, number> =>
  tokensByKind(sessionPromptText)

/** Every session kind whose rendered text differs from its committed one, and every snapshot file not as `--write` leaves it. */
export function checkSessionPromptTokenBudget(): { ok: boolean; violations: string[] } {
  const measured = measureSessionPromptTokens()
  const rewrite = 'run node scripts/lib/session-prompt-token-budget.mts --write and review the diff'
  const violations = KINDS.flatMap(kind => {
    const [now, pin] = [sessionPromptText(kind), committedSessionPrompt(kind)]
    if (now.head === pin.head && now.tail === pin.tail) return []
    const [tokens, pinned] = [measured[kind], SESSION_PROMPT_TOKEN_CEILINGS[kind]]
    return [
      `session-prompt-tokens ${kind}: text differs from ${SNAPSHOT_DIR}/, committed ${pinned} tokens, measured ` +
        `${tokens} (${tokens > pinned ? '+' : ''}${tokens - pinned}); ${rewrite}`,
    ]
  })
  for (const [file, text] of renderedSnapshots())
    if (committed(file) !== text) violations.push(`${SNAPSHOT_DIR}/${file} is stale: ${rewrite}`)
  return { ok: violations.length === 0, violations }
}

if (import.meta.main && process.argv.includes('--write')) {
  mkdirSync(SNAPSHOT_ROOT, { recursive: true })
  for (const [file, text] of renderedSnapshots()) writeFileSync(join(SNAPSHOT_ROOT, file), text)
  process.stdout.write(`WROTE ${SNAPSHOT_DIR}/\n`)
} else if (import.meta.main) {
  const { ok, violations } = checkSessionPromptTokenBudget()
  if (ok)
    process.stdout.write(
      `PASS session prompt tokens ${JSON.stringify(measureSessionPromptTokens())}\n`,
    )
  else process.stderr.write(`FAIL session prompt tokens\n${violations.join('\n')}\n`)
  process.exitCode = ok ? 0 : 1
}

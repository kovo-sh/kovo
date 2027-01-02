/**
 * NO-PROMPT-DIGEST-PIN: a test or script that reads the rendered session prompts never pins a value computed from their
 * whole text. Two branches that edit different prompt lines each rewrite such a pin, so they always conflict on it, and
 * neither side's value is right for the merged prompt. Pin the text itself (`tests/fixtures/session-prompts/`, read with
 * `committedSessionPrompt`): git merges it line by line. In a file that names a prompt source a violation is:
 *   - `digest`: a string literal that is a whole SHA-256 hex digest;
 *   - `count`: a session kind mapped to a number literal (`child_prover: 2288`).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOTS = ['tests', 'scripts'] as const
const CODE = /\.(?:mts|ts|mjs)$/
const PROMPT_SOURCE =
  /\b(?:buildWorkerSystemPrompt|sessionPromptText|committedSessionPrompt|CODING_SWARM_PROOF_API_PREAMBLE)\b/
const SHA256_HEX = /^[0-9a-f]{64}$/
const SESSION_KINDS: ReadonlySet<string> = new Set([
  'root',
  'root_solo',
  'child_auditor',
  'child_prover',
])

function pinOf(n: ts.Node): string | null {
  if (ts.isStringLiteralLike(n)) return SHA256_HEX.test(n.text) ? 'digest' : null
  if (!ts.isPropertyAssignment(n) || !ts.isNumericLiteral(n.initializer)) return null
  const named = ts.isIdentifier(n.name) || ts.isStringLiteral(n.name)
  return named && SESSION_KINDS.has(n.name.text) ? 'count' : null
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const root of ROOTS) {
    if (!ctx.exists(root)) continue
    for (const rel of ctx.files(root)) {
      if (!CODE.test(rel) || !PROMPT_SOURCE.test(ctx.read(rel))) continue
      const sf = ctx.sourceFile(rel)
      const visit = (n: ts.Node): void => {
        const pin = pinOf(n)
        if (pin !== null) {
          const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
          out.push(
            `${rel}:${line} ${pin} \`${n.getText(sf)}\`: every two prompt edits conflict on it; compare with ` +
              'committedSessionPrompt (scripts/lib/session-prompt-token-budget.mts) instead',
          )
        }
        ts.forEachChild(n, visit)
      }
      visit(sf)
    }
  }
  return out
}

const HEX = '0123456789abcdef'.repeat(4)

export const invariant: RepoInvariant = {
  id: 'no-prompt-digest-pin',
  description:
    'tests and scripts pin the session prompts by their committed text, never by a hash or a token count of it',
  check,
  fixtures: {
    clean: {
      'tests/helpers/heads.ts':
        'assert.equal(buildWorkerSystemPrompt(rt, url, kind), committedSessionPrompt(kind).head)\n',
      'tests/helpers/other.ts': `assert.equal(sha256(image), '${HEX}')\nconst workers = { root: 1 }\n`,
    },
    violating: {
      'tests/helpers/heads.ts': `const head = buildWorkerSystemPrompt(rt, url, kind)\nassert.equal(sha256(head), '${HEX}')\n`,
      'scripts/lib/budget.mts':
        'const PINS = { root: 2437 }\nconst now = count(sessionPromptText(kind))\n',
    },
  },
}

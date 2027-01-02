/**
 * NO-PROMPT-DIGEST-PIN: a test or script that reads the rendered session prompts never pins a value computed from their
 * whole text. Two branches that edit different prompt lines each rewrite such a pin, so they always conflict on it, and
 * neither side's value is right for the merged prompt. Pin the text itself (`tests/fixtures/session-prompts/`, read with
 * `committedSessionPrompt`): git merges it line by line. In a file that names a prompt source a violation is:
 *   - `digest`: a string literal that is a whole SHA-256 hex digest;
 *   - `count`: a session kind mapped to a number literal (`child_prover: 2288`).
 * The least budget of a scan is priced from the same prompts, so in a file that names it a violation is:
 *   - `cost`: a string literal that is a whole dollar amount in cents (`'$9.73'`).
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOTS = ['tests', 'scripts'] as const
const CODE = /\.(?:mts|ts|mjs)$/
const PROMPT_SOURCE =
  /\b(?:buildWorkerSystemPrompt|sessionPromptText|committedSessionPrompt|CODING_SWARM_PROOF_API_PREAMBLE)\b/
const LEAST_BUDGET_SOURCE = /\b(?:budgetWarning|leastBudget|leastBudgetOf|leastScanBudget)\b/
const USD_CENTS = /^\$\d+\.\d\d$/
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

const costPinOf = (n: ts.Node): string | null =>
  ts.isStringLiteralLike(n) && USD_CENTS.test(n.text) ? 'cost' : null

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const root of ROOTS) {
    if (!ctx.exists(root)) continue
    for (const rel of ctx.files(root)) {
      if (!CODE.test(rel)) continue
      const text = ctx.read(rel)
      const readsPrompts = PROMPT_SOURCE.test(text)
      const readsLeastBudget = LEAST_BUDGET_SOURCE.test(text)
      if (!readsPrompts && !readsLeastBudget) continue
      const sf = ctx.sourceFile(rel)
      const visit = (n: ts.Node): void => {
        const pin = (readsPrompts ? pinOf(n) : null) ?? (readsLeastBudget ? costPinOf(n) : null)
        if (pin !== null) {
          const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
          const instead =
            pin === 'cost'
              ? 'compute it from the prompts and the prices'
              : 'compare with committedSessionPrompt (scripts/lib/session-prompt-token-budget.mts)'
          out.push(
            `${rel}:${line} ${pin} \`${n.getText(sf)}\`: every two prompt edits conflict on it; ${instead} instead`,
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
    'tests and scripts pin the session prompts by their committed text, never by a hash, token count or price of it',
  check,
  fixtures: {
    clean: {
      'tests/helpers/heads.ts':
        'assert.equal(buildWorkerSystemPrompt(rt, url, kind), committedSessionPrompt(kind).head)\n',
      'tests/helpers/other.ts': `assert.equal(sha256(image), '${HEX}')\nconst workers = { root: 1 }\n`,
      'tests/helpers/least.ts':
        "assert.ok(budgetWarning.includes(aboutOf(prices, 1)))\nconst line = '$0.07 (49%)'\n",
      'tests/helpers/price.ts': "assert.equal(shown, '$9.73')\n",
    },
    violating: {
      'tests/helpers/heads.ts': `const head = buildWorkerSystemPrompt(rt, url, kind)\nassert.equal(sha256(head), '${HEX}')\n`,
      'scripts/lib/budget.mts':
        'const PINS = { root: 2437 }\nconst now = count(sessionPromptText(kind))\n',
      'tests/helpers/least.ts': "const about = '$9.73'\nassert.ok(budgetWarning.includes(about))\n",
    },
  },
}

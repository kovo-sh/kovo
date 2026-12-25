/**
 * NO-CHOREOGRAPHY-SIDE-CHANNELS: what the prove host's own sends remember about a round is a field of that round
 * (`RoundState.choreography`), and a round's transcript has one writer.
 *
 * Under `src/server/verify/coding-prove`:
 *   - a choreography module (`choreography/**`, `prove-arm-sandwich.ts`, `prove-rbac-alive-send.ts`) constructs no
 *     `WeakMap` / `WeakSet`, whatever its key: `no-round-side-channel-weakmap.mts` can only see keys typed as a round;
 *   - `<round>.exchanges` is filled, appended to or edited in `choreography/transcript-overlay.ts` alone. A row written
 *     past it reaches the settling candidate's view but not the round's transcript (or the reverse), so a control one
 *     candidate sent can leak into, or be missing from, a sibling's verdict.
 *
 * Limit (syntactic): a transcript handed over as a plain array parameter (`applyProveBindCall`, script phase only) is not
 * followed.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SCOPE = 'src/server/verify/coding-prove'
const WRITER = `${SCOPE}/choreography/transcript-overlay.ts`
const CHOREOGRAPHY: readonly string[] = [
  `${SCOPE}/prove-arm-sandwich.ts`,
  `${SCOPE}/prove-rbac-alive-send.ts`,
]
const MUTATORS: ReadonlySet<string> = new Set([
  'push',
  'pop',
  'shift',
  'unshift',
  'splice',
  'sort',
  'reverse',
  'fill',
  'copyWithin',
])

const isChoreography = (rel: string): boolean =>
  rel.startsWith(`${SCOPE}/choreography/`) || CHOREOGRAPHY.includes(rel)

/** `e` without the parentheses, `!` and casts around it. */
function bare(e: ts.Expression): ts.Expression {
  while (ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e) || ts.isAsExpression(e))
    e = e.expression
  return e
}

/** `<x>.exchanges`. */
function isTranscript(e: ts.Expression): boolean {
  const target = bare(e)
  return ts.isPropertyAccessExpression(target) && target.name.text === 'exchanges'
}

/** `<x>.exchanges = ..`, `<x>.exchanges[i] = ..` or `<x>.exchanges.push(..)` (any array mutator). */
function writesTranscript(n: ts.Node): boolean {
  if (ts.isBinaryExpression(n)) {
    const { kind } = n.operatorToken
    if (kind < ts.SyntaxKind.FirstAssignment || kind > ts.SyntaxKind.LastAssignment) return false
    const target = bare(n.left)
    return isTranscript(ts.isElementAccessExpression(target) ? target.expression : target)
  }
  if (!ts.isCallExpression(n)) return false
  const callee = bare(n.expression)
  return (
    ts.isPropertyAccessExpression(callee) &&
    MUTATORS.has(callee.name.text) &&
    isTranscript(callee.expression)
  )
}

const isWeakCollection = (n: ts.Node): boolean =>
  ts.isNewExpression(n) && ['WeakMap', 'WeakSet'].includes(n.expression.getText())

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of ctx.files(SCOPE)) {
    if (!rel.endsWith('.ts')) continue
    const text = ctx.read(rel)
    const weak = isChoreography(rel) && /\bWeak(?:Map|Set)\b/.test(text)
    const writes = rel !== WRITER && text.includes('.exchanges')
    if (!weak && !writes) continue
    const sf = ctx.sourceFile(rel)
    const visit = (n: ts.Node): void => {
      const at = () => `${rel}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}`
      if (weak && isWeakCollection(n))
        out.push(
          `${at()} a choreography module keeps no identity-keyed map: put the fact on \`RoundState.choreography\``,
        )
      if (writes && writesTranscript(n))
        out.push(
          `${at()} writes a round's transcript: go through \`state.choreography.transcript\` (${WRITER})`,
        )
      n.forEachChild(visit)
    }
    visit(sf)
  }
  return out
}

const CLEAN = {
  [WRITER]: 'export const put = (round, e) => { round.exchanges.push(e); round.exchanges[0] = e }\n',
  [`${SCOPE}/prove-arm-sandwich.ts`]:
    'export const reset = (round) => round.choreography.armDemands.clear()\n',
  // Reads, a copy that is sorted, and a memo outside the choreography modules (the round-memo rule owns those).
  [`${SCOPE}/reader.ts`]:
    'const MEMO = new WeakMap<object, string>()\n' +
    'export const last = (state) => [...state.exchanges].sort((a, b) => a.seq - b.seq).at(-1)\n' +
    'export const same = (state, e) => state.exchanges[0] === e\n',
}

export const invariant: RepoInvariant = {
  id: 'no-choreography-side-channels',
  description:
    "prove choreography keeps its state on the round, and only the transcript overlay writes a round's transcript",
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [`${SCOPE}/choreography/fresh.ts`]: 'const PORTS = new WeakMap<object, string>()\n',
      [`${SCOPE}/writer.ts`]: 'export const tag = (state, i, e) => { state.exchanges[i] = e }\n',
    },
  },
}

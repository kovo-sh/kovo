/**
 * QA 7632aaa04 (WS / JSON-RPC codec split-brain): a WebSocket frame's data members are weighed in ONE place, the
 * per-frame reducer `decodeWsFrameOutcome` (`src/server/protocol/codecs/jsonrpc-ws.ts`). Every entry point (single
 * reply, multi-frame frame, tuple member, JSON-RPC batch item, request frame) reads its frame through it. Each
 * entry point used to weigh `payload ?? data ?? frame` on its own, so a bare `{type:"pong"}` was data on one path and
 * chatter on its sibling.
 *
 * Flagged in every production `.ts` file under `src/server/protocol/codecs/` outside the reducer:
 *  - one function scope reading BOTH the `payload` and the `data` member of the same receiver (`f.payload ?? f.data`,
 *    `[f.payload, f.data]`, a ternary over both, or a `{ payload, data }` destructure): alternate data-member weighing;
 *  - an `isSubstantive(..)` argument that reads a `.payload` / `.data` member: substance weighed off a frame member.
 * A codec reading one protocol member it owns (`frame.payload` of a GraphQL-over-WS frame) stays legal.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOT = 'src/server/protocol/codecs'
const REDUCER_FILE = `${ROOT}/jsonrpc-ws.ts`
const REDUCER = 'decodeWsFrameOutcome'
const DATA_MEMBERS: ReadonlySet<string> = new Set(['payload', 'data'])

interface Hit {
  readonly line: number
  readonly text: string
  readonly why: string
}

/** `x.payload` / `x['data']` -> `{ receiver: 'x', member }`; else `null`. */
function memberRead(n: ts.Node, sf: ts.SourceFile): { receiver: string; member: string } | null {
  if (ts.isPropertyAccessExpression(n) && DATA_MEMBERS.has(n.name.text))
    return { receiver: n.expression.getText(sf), member: n.name.text }
  if (
    ts.isElementAccessExpression(n) &&
    ts.isStringLiteralLike(n.argumentExpression) &&
    DATA_MEMBERS.has(n.argumentExpression.text)
  )
    return { receiver: n.expression.getText(sf), member: n.argumentExpression.text }
  return null
}

const isReducer = (n: ts.Node, rel: string): boolean =>
  rel === REDUCER_FILE && ts.isFunctionDeclaration(n) && n.name?.text === REDUCER

function readsDataMember(n: ts.Node, sf: ts.SourceFile): boolean {
  if (memberRead(n, sf) !== null) return true
  return ts.forEachChild(n, c => readsDataMember(c, sf) || undefined) === true
}

function fileHits(sf: ts.SourceFile, rel: string): Hit[] {
  const out: Hit[] = []
  const at = (n: ts.Node, why: string): void => {
    const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
    out.push({ line, text: n.getText(sf).split('\n', 1)[0]!.slice(0, 80), why })
  }
  /** One scope: receiver -> data members read (first node kept for the report). */
  const visitScope = (scope: ts.Node): void => {
    const reads = new Map<string, Map<string, ts.Node>>()
    const note = (receiver: string, member: string, n: ts.Node): void => {
      const m = reads.get(receiver) ?? new Map<string, ts.Node>()
      if (!m.has(member)) m.set(member, n)
      reads.set(receiver, m)
    }
    const visit = (n: ts.Node): void => {
      if (isReducer(n, rel)) return
      if (n !== scope && ts.isFunctionLike(n)) return visitScope(n)
      const read = memberRead(n, sf)
      if (read) note(read.receiver, read.member, n)
      if (ts.isVariableDeclaration(n) && ts.isObjectBindingPattern(n.name) && n.initializer) {
        for (const el of n.name.elements) {
          const key = el.propertyName ?? el.name
          if (ts.isIdentifier(key) && DATA_MEMBERS.has(key.text))
            note(n.initializer.getText(sf), key.text, el)
        }
      }
      if (
        ts.isCallExpression(n) &&
        ts.isIdentifier(n.expression) &&
        n.expression.text === 'isSubstantive' &&
        n.arguments.some(a => readsDataMember(a, sf))
      )
        at(n, 'weighs substance off a frame `payload` / `data` member')
      ts.forEachChild(n, visit)
    }
    ts.forEachChild(scope, visit)
    for (const members of reads.values())
      if (members.size === DATA_MEMBERS.size)
        at(members.get('payload')!, 'weighs the `payload` and `data` members of one frame')
  }
  visitScope(sf)
  return out
}

const isProductionTs = (rel: string): boolean =>
  rel.endsWith('.ts') && !rel.endsWith('.d.ts') && !rel.endsWith('.test.ts')

function check(ctx: RepoInvariantContext): string[] {
  if (!ctx.exists(ROOT)) return []
  const out: string[] = []
  for (const rel of ctx.files(ROOT)) {
    if (!isProductionTs(rel)) continue
    const raw = ctx.read(rel)
    if (!raw.includes('payload') && !raw.includes('isSubstantive')) continue
    for (const h of fileHits(ctx.sourceFile(rel), rel))
      out.push(
        `${rel}:${h.line} ${h.why} outside the per-frame reducer (${h.text}): read the frame through ` +
          `\`${REDUCER}\` (${REDUCER_FILE})`,
      )
  }
  return out
}

const REDUCER_FIXTURE = [
  'function decodeWsFrameOutcome(frame) {',
  '  const payload = frame.payload',
  '  const data = frame.data',
  '  return { substantive: isSubstantive(payload ?? data ?? frame.result) }',
  '}',
  'export const decodeWsResponse = res => decodeWsFrameOutcome(res.json)',
  '',
].join('\n')
const CLEAN_CODEC = [
  '/** A GraphQL-over-WS frame reads its own `payload` member; `d.data ?? null` is a GraphQL result, not a frame. */',
  'export const execution = frame => executionResult(frame.payload)',
  'export const rows = decoded => decoded.map(d => d.data ?? null)',
  'export const substantive = data => isSubstantive(data)',
  '',
].join('\n')
const VIOLATING_SINGLE = [
  'export function decodeWsReplyFrame(frame) {',
  '  return { hasSubstantiveData: isSubstantive(frame.payload ?? frame.data ?? frame) }',
  '}',
  '',
].join('\n')
const VIOLATING_MULTI = [
  'export function payloadErrorHit(frame) {',
  '  for (const p of [frame.payload, frame.data]) if (p) return p',
  '  return null',
  '}',
  'export function argSource(frame) {',
  '  const { payload, data } = frame',
  '  return payload ?? data',
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'no-ws-frame-payload-bypass',
  description:
    'a WebSocket frame`s `payload` / `data` members are weighed only in the per-frame reducer `decodeWsFrameOutcome`',
  check,
  fixtures: {
    clean: {
      [REDUCER_FILE]: REDUCER_FIXTURE,
      [`${ROOT}/graphql-ws.ts`]: CLEAN_CODEC,
    },
    violating: {
      [REDUCER_FILE]: `${REDUCER_FIXTURE}${VIOLATING_SINGLE}`,
      [`${ROOT}/socketio.ts`]: VIOLATING_MULTI,
    },
  },
}

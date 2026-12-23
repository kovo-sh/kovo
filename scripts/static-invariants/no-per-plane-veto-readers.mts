/**
 * QA-9D39-A: the migrated veto-polarity kernel modules read principal-chosen request planes and served response bytes
 * through the ONE shared primitive `principalPlanesOf` (`src/server/kernel/support/principal-planes.ts`), never one plane
 * at a time. Four vetoes each leaked a plane before the migration: a GraphQL upload part named like its `null` variable,
 * a credential-free request header / body, a repeated JSON `result` key hidden by the last-wins record, and GraphQL `200`
 * `data` beside a typed `FORBIDDEN`. Per migrated module:
 *  - `principal-planes-unrouted`: it never calls `principalPlanesOf`;
 *  - `ad-hoc-request-plane`: it decodes a request plane itself (`decodeMultipartEnvelope`, `extractSelectorPlanes`) or
 *    declares a local multipart framing reader (`multipartFramingValues`) instead of reading the primitive's planes;
 *  - `folded-record-read`: a module whose folded `responseJson` record is banned reads it (the primitive reads both
 *    readings of the raw wire text). `tenancy-visibility-defaults.ts` keeps its value-at-path credit reads and the
 *    union readings beside its raw sealed text, so only the plane decoders are banned there;
 *  - `query-plane-dropped` (QA-CAAB-B): a conditional whose one branch reads a `.query` plane and the other does not (a
 *    hand-picked plane subset: `r.decoded ? [...r.decoded.values] : [r.query, r.bodyText]` dropped the raw query of
 *    every decoded hop, so an owner key sent only as `?<key>` never reached the owner-sent veto);
 *  - `response-headers-dropped` (QA-CAAB-B): a function reading a response body plane (`<planes>.response.text`) that
 *    never reads `responseHeaders` (a `302 Location` names an id with no body; the primitive keeps the body only).
 *  - `step-json-plane-dropped` (c60-1f2295d7b9): in an `ImpactStep`-shaped veto module ({@link STEP_PLANE_VETOES}), a
 *    function reading a step's raw `.step.body` that never reads `.json` (a pre-parsed JSON-only step has no `body`, so
 *    the publicness veto went blind while the credit paths read `step.json`).
 *  - `unrecorded-window-dropped` (race-veto residual, 3d455e64dc sign-off): in a host veto-view module
 *    ({@link WINDOW_VETOES}), a function reading the run fact log (`.orderedExchanges()`) that never reads the dispatch
 *    ledger's `unrecordedInWindow` (a sibling write in flight at settlement has no sealed fact yet, so the veto went
 *    blind while the quiesce credit read the same window with in-flight dispatches).
 * Anywhere under `src/server/kernel/**` but the primitive, a declared `multipartFramingValues` is the deleted ad-hoc
 * reader coming back (`ad-hoc-request-plane`), and a declared sealed-request or literal-token request reader
 * (`sealedRequestOf`, `requestContainsLiteral`, `requestCarriesLiteral`, `requestPlaneTexts`) is a second implementation
 * beside the primitive's (`second-request-reader`, pmr-1f8aa17ad3d5): every kernel caller reads one answer per exchange.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const KERNEL = 'src/server/kernel'
const PRIMITIVE = `${KERNEL}/support/principal-planes.ts`
const ENTRY = 'principalPlanesOf'
/** Request-plane decoders only the primitive calls inside a migrated veto module. */
const PLANE_DECODERS: ReadonlySet<string> = new Set([
  'decodeMultipartEnvelope',
  'extractSelectorPlanes',
])
const ADHOC_READER = 'multipartFramingValues'
/** pmr-1f8aa17ad3d5: the request readers only the primitive declares (other modules import or re-export them). */
const PRIMITIVE_READERS: ReadonlySet<string> = new Set([
  'sealedRequestOf',
  'requestContainsLiteral',
  'requestCarriesLiteral',
  'requestPlaneTexts',
])

/** Whether a migrated module may still read the builder's folded `responseJson` record. */
type FoldedRecord = { readonly kind: 'banned' } | { readonly kind: 'kept'; readonly why: string }
const MIGRATED: readonly (readonly [string, FoldedRecord])[] = [
  [`${KERNEL}/support/owner-sent-capability.ts`, { kind: 'banned' }],
  [`${KERNEL}/causal/db-row-insert-stage.ts`, { kind: 'banned' }],
  [`${KERNEL}/support/clean-wire-refusal.ts`, { kind: 'banned' }],
  [
    `${KERNEL}/causal/adapters/authz-causal-bridge-cross-tenant.ts`,
    {
      kind: 'kept',
      why: 'attach-exemption leaf rewrites and codec-root projections, never a veto plane',
    },
  ],
  [
    `${KERNEL}/support/tenancy-visibility-defaults.ts`,
    { kind: 'kept', why: 'value-at-path credit reads and union readings beside raw sealed text' },
  ],
]

/** c60-1f2295d7b9: `ImpactStep`-shaped veto modules whose step reads hold `.json` beside `.step.body`. */
const STEP_PLANE_VETOES: readonly string[] = [`${KERNEL}/causal/anon-read-entitlement.ts`]

/** Host veto views over the run fact log: each fact-log read reads the same window's unrecorded dispatches. */
const WINDOW_VETOES: readonly string[] = [
  'src/server/verify/coding-prove/prove-protocol-race-settlement.ts',
]

interface Hit {
  readonly line: number
  readonly shape: string
  readonly text: string
}

const calledName = (c: ts.CallExpression): string | null => {
  const e = c.expression
  if (ts.isIdentifier(e)) return e.text
  return ts.isPropertyAccessExpression(e) ? e.name.text : null
}
/** The declared name of a function or `const x = () =>` binding, else `null`. */
function declaredName(n: ts.Node): string | null {
  if (ts.isFunctionDeclaration(n) && n.name) return n.name.text
  if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
    const init = n.initializer
    if (ts.isArrowFunction(init) || ts.isFunctionExpression(init)) return n.name.text
  }
  return null
}

/** Whether `n`'s subtree accesses a property named `name`. */
function reads(n: ts.Node, name: string): boolean {
  if (ts.isPropertyAccessExpression(n) && n.name.text === name) return true
  return ts.forEachChild(n, c => (reads(c, name) ? true : undefined)) ?? false
}
/** The innermost function-like node enclosing `n`, else the source file. */
function enclosingFunction(n: ts.Node): ts.Node {
  for (let p = n.parent; p !== undefined; p = p.parent)
    if (ts.isFunctionLike(p) || ts.isSourceFile(p)) return p
  return n.getSourceFile()
}
/** QA-CAAB-B: the hand-picked plane subsets a migrated veto module may not read (module doc). */
function planeSubset(n: ts.Node): string | null {
  if (ts.isConditionalExpression(n) && reads(n.whenTrue, 'query') !== reads(n.whenFalse, 'query'))
    return 'query-plane-dropped'
  if (
    ts.isPropertyAccessExpression(n) &&
    n.name.text === 'text' &&
    ts.isPropertyAccessExpression(n.expression) &&
    n.expression.name.text === 'response' &&
    !reads(enclosingFunction(n), 'responseHeaders')
  )
    return 'response-headers-dropped'
  return null
}

/** `<x>.step.body` / `step.body` read in a function that never reads a `.json` plane. */
function stepJsonDropped(n: ts.Node): boolean {
  if (!ts.isPropertyAccessExpression(n) || n.name.text !== 'body') return false
  const r = n.expression
  const onStep =
    (ts.isIdentifier(r) && r.text === 'step') ||
    (ts.isPropertyAccessExpression(r) && r.name.text === 'step')
  return onStep && !reads(enclosingFunction(n), 'json')
}

/** A `.orderedExchanges()` call in a function that never reads `unrecordedInWindow`. */
function unrecordedWindowDropped(n: ts.Node): boolean {
  return (
    ts.isCallExpression(n) &&
    calledName(n) === 'orderedExchanges' &&
    !reads(enclosingFunction(n), 'unrecordedInWindow')
  )
}

function scan(
  sf: ts.SourceFile,
  folded: FoldedRecord | null,
  stepVeto: boolean,
  windowVeto = false,
): { hits: Hit[]; routed: boolean } {
  const hits: Hit[] = []
  let routed = false
  const at = (n: ts.Node, shape: string): void =>
    void hits.push({
      line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
      shape,
      text: n.getText(sf).split('\n', 1)[0]!,
    })
  const visit = (n: ts.Node): void => {
    const declared = declaredName(n)
    if (declared === ADHOC_READER) at(n, 'ad-hoc-request-plane')
    if (declared !== null && PRIMITIVE_READERS.has(declared)) at(n, 'second-request-reader')
    if (folded !== null && ts.isCallExpression(n)) {
      const name = calledName(n)
      if (name === ENTRY) routed = true
      if (name !== null && PLANE_DECODERS.has(name)) at(n, 'ad-hoc-request-plane')
    }
    const subset = folded === null ? null : planeSubset(n)
    if (subset !== null) at(n, subset)
    if (stepVeto && stepJsonDropped(n)) at(n, 'step-json-plane-dropped')
    if (windowVeto && unrecordedWindowDropped(n)) at(n, 'unrecorded-window-dropped')
    if (
      folded?.kind === 'banned' &&
      ts.isPropertyAccessExpression(n) &&
      n.name.text === 'responseJson'
    )
      at(n, 'folded-record-read')
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { hits, routed }
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  if (!ctx.exists(PRIMITIVE) || !ctx.read(PRIMITIVE).includes(`export function ${ENTRY}(`))
    out.push(`${PRIMITIVE}: the shared \`${ENTRY}\` primitive is missing`)
  const migrated = new Map(MIGRATED)
  for (const rel of [...MIGRATED.map(([r]) => r), ...STEP_PLANE_VETOES, ...WINDOW_VETOES])
    if (!ctx.exists(rel)) out.push(`${rel}: migrated veto module vanished (fail closed)`)
  for (const rel of WINDOW_VETOES)
    if (ctx.exists(rel))
      for (const h of scan(ctx.sourceFile(rel), null, false, true).hits)
        out.push(
          `${rel}:${h.line} ${h.shape}: \`${h.text}\` reads the run fact log without the dispatch ledger's ` +
            '`unrecordedInWindow`; a veto reads every write of the window the credit reads, in-flight dispatches included',
        )
  for (const rel of ctx.files(KERNEL)) {
    if (!rel.endsWith('.ts') || rel === PRIMITIVE) continue
    const folded = migrated.get(rel) ?? null
    const stepVeto = STEP_PLANE_VETOES.includes(rel)
    const text = ctx.read(rel)
    if (
      folded === null &&
      !stepVeto &&
      ![ADHOC_READER, ...PRIMITIVE_READERS].some(r => text.includes(r))
    )
      continue
    const { hits, routed } = scan(ctx.sourceFile(rel), folded, stepVeto)
    if (folded !== null && !routed)
      out.push(
        `${rel}: principal-planes-unrouted: a migrated veto module reads no plane through \`${ENTRY}\` (${PRIMITIVE})`,
      )
    for (const h of hits)
      out.push(
        h.shape === 'step-json-plane-dropped'
          ? `${rel}:${h.line} ${h.shape}: \`${h.text}\` reads a step's raw body without its \`json\` plane; ` +
              'read the whole response plane (body, json and every response header)'
          : h.shape === 'second-request-reader'
            ? `${rel}:${h.line} ${h.shape}: \`${h.text}\` re-implements a request reader the primitive owns; ` +
              `import it from ${PRIMITIVE}`
            : `${rel}:${h.line} ${h.shape}: \`${h.text}\` reads one plane at a time; read every request plane, ` +
              `the raw response wire through \`${ENTRY}\` (${PRIMITIVE}) and every response header`,
      )
  }
  return out
}

const PRIMITIVE_STUB =
  'export function principalPlanesOf(f) {\n  return { request: f, response: f }\n}\n'
const routedModule = (body: string): string =>
  `import { principalPlanesOf } from './principal-planes.ts'\n${body}\n`
const HELPERS = `${KERNEL}/support/tenancy-visibility-helpers.ts`
const ANON_READ = `${KERNEL}/causal/anon-read-entitlement.ts`
const RACE = WINDOW_VETOES[0]!
const CLEAN: Readonly<Record<string, string>> = {
  [PRIMITIVE]: PRIMITIVE_STUB,
  [RACE]: [
    'export function view(log, ledger, anchorSeq) {',
    '  if (ledger.unrecordedInWindow({ anchorSeq, endSeq: Infinity }).spans.length > 0) return null',
    '  return log.orderedExchanges()',
    '}',
    '',
  ].join('\n'),
  [ANON_READ]: [
    'const plane = s => [s.body ?? "", s.json !== undefined ? JSON.stringify(s.json) : ""].join("\\n")',
    'export const entitled = (es, h) => es.find(e => containsToken(plane(e.step), h))',
    'export const raw = e => [e.step.body, e.step.json]',
    '',
  ].join('\n'),
  [HELPERS]: [
    "import { sealedRequestOf } from './principal-planes.ts'",
    "export { requestContainsLiteral, sealedRequestOf } from './principal-planes.ts'",
    'export const sameBody = (a, b) => sealedRequestOf(a)?.text === sealedRequestOf(b)?.text',
    '',
  ].join('\n'),
  [`${KERNEL}/support/owner-sent-capability.ts`]: routedModule(
    'export const sent = f => principalPlanesOf(f).request',
  ),
  [`${KERNEL}/causal/db-row-insert-stage.ts`]: routedModule(
    'export const pub = x => [principalPlanesOf(x.fact).response.text, ...Object.values(x.fact.responseHeaders)]',
  ),
  [`${KERNEL}/causal/adapters/authz-causal-bridge-cross-tenant.ts`]: routedModule(
    'const req = f => principalPlanesOf(f).request\n' +
      'export const sent = f => (req(f).decoded ? [req(f).query, ...req(f).framing] : [req(f).query])',
  ),
  [`${KERNEL}/support/clean-wire-refusal.ts`]: routedModule(
    'export const has = f => structuredResultOf(f, principalPlanesOf(f)) === "served"',
  ),
  [`${KERNEL}/support/tenancy-visibility-defaults.ts`]: routedModule(
    'export const bid = (a, b) => valueAtSamePath(a.responseJson, b.responseJson)\n' +
      'export const served = f => structuredResultOf(f, principalPlanesOf(f)) !== "none"',
  ),
}
const VIOLATING: Readonly<Record<string, string>> = {
  ...CLEAN,
  [RACE]: 'export const view = log => log.orderedExchanges().filter(f => f.seq > 0)\n',
  [ANON_READ]:
    "export const entitled = (es, h) => es.find(e => containsToken(e.step.body ?? '', h))\n",
  [HELPERS]: [
    'export function sealedRequestOf(f) {',
    '  return f.body',
    '}',
    'export const requestContainsLiteral = (f, t) => f.pathAndQuery.includes(t)',
    '',
  ].join('\n'),
  [`${KERNEL}/support/owner-sent-capability.ts`]: [
    'function multipartFramingValues(f, text) {',
    '  return decodeMultipartEnvelope(f.ct, text)?.parts ?? []',
    '}',
    'export const sent = f => [...multipartFramingValues(f, f.body), ...extractSelectorPlanes(f.args, true).values]',
    '',
  ].join('\n'),
  [`${KERNEL}/support/clean-wire-refusal.ts`]: routedModule(
    'export const has = f => principalPlanesOf(f) && f.responseJson?.result != null',
  ),
  [`${KERNEL}/causal/db-row-insert-stage.ts`]: routedModule(
    'export const pub = x => principalPlanesOf(x.fact).response.text',
  ),
  [`${KERNEL}/causal/adapters/authz-causal-bridge-cross-tenant.ts`]: routedModule(
    'const req = f => principalPlanesOf(f).request\n' +
      'export const sent = f => (req(f).decoded ? [...req(f).framing] : [req(f).query, req(f).bodyText])',
  ),
}

export const invariant: RepoInvariant = {
  id: 'no-per-plane-veto-readers',
  description:
    'migrated kernel vetoes read request planes and raw response wire through principalPlanesOf, never one plane at a time',
  check,
  fixtures: { clean: CLEAN, violating: VIOLATING },
}

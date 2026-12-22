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
 *    union readings beside its raw sealed text, so only the plane decoders are banned there.
 * Anywhere under `src/server/kernel/**` but the primitive, a declared `multipartFramingValues` is the deleted ad-hoc
 * reader coming back (`ad-hoc-request-plane`).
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

/** Whether a migrated module may still read the builder's folded `responseJson` record. */
type FoldedRecord = { readonly kind: 'banned' } | { readonly kind: 'kept'; readonly why: string }
const MIGRATED: readonly (readonly [string, FoldedRecord])[] = [
  [`${KERNEL}/support/owner-sent-capability.ts`, { kind: 'banned' }],
  [`${KERNEL}/causal/db-row-insert-stage.ts`, { kind: 'banned' }],
  [`${KERNEL}/support/clean-wire-refusal.ts`, { kind: 'banned' }],
  [
    `${KERNEL}/support/tenancy-visibility-defaults.ts`,
    { kind: 'kept', why: 'value-at-path credit reads and union readings beside raw sealed text' },
  ],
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

function scan(sf: ts.SourceFile, folded: FoldedRecord | null): { hits: Hit[]; routed: boolean } {
  const hits: Hit[] = []
  let routed = false
  const at = (n: ts.Node, shape: string): void =>
    void hits.push({
      line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
      shape,
      text: n.getText(sf).split('\n', 1)[0]!,
    })
  const visit = (n: ts.Node): void => {
    if (declaredName(n) === ADHOC_READER) at(n, 'ad-hoc-request-plane')
    if (folded !== null && ts.isCallExpression(n)) {
      const name = calledName(n)
      if (name === ENTRY) routed = true
      if (name !== null && PLANE_DECODERS.has(name)) at(n, 'ad-hoc-request-plane')
    }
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
  for (const [rel] of MIGRATED)
    if (!ctx.exists(rel)) out.push(`${rel}: migrated veto module vanished (fail closed)`)
  for (const rel of ctx.files(KERNEL)) {
    if (!rel.endsWith('.ts') || rel === PRIMITIVE) continue
    const folded = migrated.get(rel) ?? null
    if (folded === null && !ctx.read(rel).includes(ADHOC_READER)) continue
    const { hits, routed } = scan(ctx.sourceFile(rel), folded)
    if (folded !== null && !routed)
      out.push(
        `${rel}: principal-planes-unrouted: a migrated veto module reads no plane through \`${ENTRY}\` (${PRIMITIVE})`,
      )
    for (const h of hits)
      out.push(
        `${rel}:${h.line} ${h.shape}: \`${h.text}\` reads one plane at a time; read every request plane and the raw ` +
          `response wire through \`${ENTRY}\` (${PRIMITIVE})`,
      )
  }
  return out
}

const PRIMITIVE_STUB =
  'export function principalPlanesOf(f) {\n  return { request: f, response: f }\n}\n'
const routedModule = (body: string): string =>
  `import { principalPlanesOf } from './principal-planes.ts'\n${body}\n`
const CLEAN: Readonly<Record<string, string>> = {
  [PRIMITIVE]: PRIMITIVE_STUB,
  [`${KERNEL}/support/owner-sent-capability.ts`]: routedModule(
    'export const sent = f => principalPlanesOf(f).request',
  ),
  [`${KERNEL}/causal/db-row-insert-stage.ts`]: routedModule(
    'export const pub = x => principalPlanesOf(x.fact).response',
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
}

export const invariant: RepoInvariant = {
  id: 'no-per-plane-veto-readers',
  description:
    'migrated kernel vetoes read request planes and raw response wire through principalPlanesOf, never one plane at a time',
  check,
  fixtures: { clean: CLEAN, violating: VIOLATING },
}

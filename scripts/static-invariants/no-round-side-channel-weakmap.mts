/**
 * NO-ROUND-SIDE-CHANNEL-WEAKMAP: a fact about a prove round or a recorded exchange lives on that record, never in a
 * `WeakMap` keyed on its object identity. A sub-round clone, `{ ...ex }` or array slice silently drops such an entry.
 *
 * Every `new WeakMap` under `src/server/verify/coding-prove` is a violation when its key is
 *   - `RoundState` / `RecordedProveExchange` (or a view: `Pick<..>`, an import or type alias of either), or an array;
 *   - an opaque type (`object`), while the same file reads or writes it with a function parameter typed as above.
 *
 * Two shrink-only lists hold the maps that predate the rule (entry ceilings: check-zero-contention-registries.ts); a
 * pinned map that is gone must leave its list in the same diff:
 *   - RETIRING: the core side channels being moved onto the round / exchange record;
 *   - ROUND_MEMOS: one family's module-private memo, kept out of `RoundState` so it does not become a shared hub.
 * Realm-membrane, provenance-brand and run / fact cache maps key on other identities: they never match, so need no pin.
 *
 * Limit (syntactic, one file at a time): an opaque key whose accessor parameters are opaque too, or an alias exported by
 * another module, is not resolved.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SCOPE = 'src/server/verify/coding-prove'

/** Shrink-only `file:map` pins of the core side channels being retired (target: empty). */
const RETIRING: readonly string[] = [
  'prove-cross-site-round-records.ts:exchangeHostSpans',
  'prove-host-gap.ts:GAP_OF_ROUND',
  'prove-host-order.ts:ORDER_OF_ROUND',
  'prove-read-observe.ts:preProbeObserve',
  'prove-round-exchange-ledger.ts:JAR_ROTATION_LISTENERS',
  'prove-round-probe.ts:ADJUDICATED',
  'prove-round-runner.ts:confirmedRound1',
  'prove-secret-placeholders.ts:ROUND_SECRET_CUSTODY',
  'prove-wire-body.ts:WIRE_BODY_OF_EXCHANGE',
  'prove-ws-dispatch.ts:wsInputsByRound',
  'prove-ws-dispatch.ts:wsOrdinalByRound',
  'unsat-callsite-table.ts:CAPTURES',
]

/** Shrink-only `file:map` pins of the round-keyed, module-private family memos. */
const ROUND_MEMOS: readonly string[] = [
  'auto-armer/csrf-surface.ts:SURFACES',
  'prove-actor-surface.ts:activeTwinByRound',
  'prove-actor-surface.ts:releasedArmsByRound',
  'prove-arm-sandwich.ts:LEDGER_BY_ROUND',
  'prove-auth-jar-transition.ts:ROUND_AUTH_JARS',
  'prove-blind-exec-mints.ts:CHALLENGES',
  'prove-browser-exec-live-witness.ts:PAGES_OF_ROUND',
  'prove-browser-exec-settlement.ts:prewriteTwinsByRound',
  'prove-burst.ts:burstOrdinalByRound',
  'prove-burst.ts:releasesByRound',
  'prove-cross-site-round-records.ts:roundDiffInputs',
  'prove-cross-site-round-records.ts:roundPages',
  'prove-cross-site-round-records.ts:roundRecords',
  'prove-fork-cross-site.ts:refusedHops',
  'prove-host-mints-nonauthz.ts:NONAUTHZ_SLOTS',
  'prove-live-nav-arms.ts:PAGES_OF_ROUND',
  'prove-live-page-write-seal.ts:withheldWrites',
  'prove-membership-decoy-mint.ts:DECOY_SLOTS',
  'prove-page-create-span.ts:QUEUED_LANDINGS',
  'prove-rbac-alive-send.ts:PORT_BY_ROUND',
  'prove-stream-controls.ts:hostReplayedProbes',
]

const PINS: readonly string[] = [...RETIRING, ...ROUND_MEMOS]
const CARRIERS = ['RoundState', 'RecordedProveExchange'] as const
/** Utility types whose value is (a view of) their first argument's object. */
const VIEWS: ReadonlySet<string> = new Set(['Pick', 'Omit', 'Readonly', 'Partial', 'Required'])
const ARRAYS: ReadonlySet<string> = new Set(['Array', 'ReadonlyArray'])
const ACCESSORS: ReadonlySet<string> = new Set(['get', 'set', 'has', 'delete'])

const isOpaque = (t: ts.TypeNode | undefined): boolean =>
  t === undefined ||
  t.kind === ts.SyntaxKind.ObjectKeyword ||
  t.kind === ts.SyntaxKind.UnknownKeyword ||
  t.kind === ts.SyntaxKind.AnyKeyword ||
  (ts.isTypeReferenceNode(t) && t.typeName.getText() === 'WeakKey')

/** True when a value of type `t` is a round, a recorded exchange, or an array (a round's transcript). */
function carries(t: ts.TypeNode | undefined, names: ReadonlySet<string>): boolean {
  if (t === undefined) return false
  if (ts.isArrayTypeNode(t) || ts.isTupleTypeNode(t)) return true
  if (ts.isTypeOperatorNode(t) || ts.isParenthesizedTypeNode(t)) return carries(t.type, names)
  if (ts.isUnionTypeNode(t) || ts.isIntersectionTypeNode(t))
    return t.types.some(m => carries(m, names))
  if (ts.isIndexedAccessTypeNode(t)) {
    // `RoundState['exchanges']` is the transcript; `[number]` of a carrier is an exchange; another member is neither.
    const index = t.indexType
    if (index.kind === ts.SyntaxKind.NumberKeyword) return carries(t.objectType, names)
    return ts.isLiteralTypeNode(index) && index.literal.getText().slice(1, -1) === 'exchanges'
  }
  if (!ts.isTypeReferenceNode(t)) return false
  const name = t.typeName.getText()
  return (
    names.has(name) || ARRAYS.has(name) || (VIEWS.has(name) && carries(t.typeArguments?.[0], names))
  )
}

/** The carrier type names of one file: the two bedrock types, their import aliases and local type aliases. */
function carrierNames(sf: ts.SourceFile): ReadonlySet<string> {
  const names = new Set<string>(CARRIERS)
  const aliases: (ts.TypeAliasDeclaration | ts.InterfaceDeclaration)[] = []
  for (const s of sf.statements) {
    if (ts.isTypeAliasDeclaration(s) || ts.isInterfaceDeclaration(s)) aliases.push(s)
    const bound = ts.isImportDeclaration(s) ? s.importClause?.namedBindings : undefined
    if (bound === undefined || !ts.isNamedImports(bound)) continue
    for (const e of bound.elements)
      if (e.propertyName !== undefined && names.has(e.propertyName.text)) names.add(e.name.text)
  }
  const isCarrier = (d: ts.TypeAliasDeclaration | ts.InterfaceDeclaration): boolean =>
    ts.isTypeAliasDeclaration(d)
      ? carries(d.type, names)
      : (d.heritageClauses ?? []).some(h => h.types.some(x => names.has(x.expression.getText())))
  for (let size = -1; size !== names.size;) {
    size = names.size
    for (const d of aliases) if (isCarrier(d)) names.add(d.name.text)
  }
  return names
}

/** True when `key` is a parameter of an enclosing function whose declared type (or generic bound) is a carrier. */
function carrierParameter(key: ts.Expression, names: ReadonlySet<string>): boolean {
  if (!ts.isIdentifier(key)) return false
  for (let p: ts.Node | undefined = key.parent; p !== undefined; p = p.parent) {
    if (!ts.isFunctionLike(p)) continue
    const param = p.parameters.find(x => ts.isIdentifier(x.name) && x.name.text === key.text)
    if (param === undefined) continue
    const type = param.type
    const bound =
      type !== undefined && ts.isTypeReferenceNode(type)
        ? p.typeParameters?.find(x => x.name.text === type.typeName.getText())?.constraint
        : undefined
    return carries(bound ?? type, names)
  }
  return false
}

interface WeakMapSite {
  readonly name: string
  readonly line: number
  readonly banned: boolean
}

function weakMapSites(sf: ts.SourceFile): WeakMapSite[] {
  const names = carrierNames(sf)
  const maps: { name: string; node: ts.NewExpression; key: ts.TypeNode | undefined }[] = []
  const carrierKeyed = new Set<string>()
  const visit = (n: ts.Node): void => {
    if (ts.isNewExpression(n) && n.expression.getText() === 'WeakMap') {
      const p = n.parent
      const owner = ts.isVariableDeclaration(p) || ts.isPropertyDeclaration(p) ? p : undefined
      const declared = owner?.type
      const annotation =
        declared !== undefined && ts.isTypeReferenceNode(declared) ? declared : undefined
      const key = n.typeArguments?.[0] ?? annotation?.typeArguments?.[0]
      maps.push({ name: owner?.name.getText() ?? '<anonymous>', node: n, key })
    }
    if (
      ts.isCallExpression(n) &&
      ts.isPropertyAccessExpression(n.expression) &&
      ACCESSORS.has(n.expression.name.text) &&
      n.arguments[0] !== undefined &&
      carrierParameter(n.arguments[0], names)
    ) {
      const target = n.expression.expression
      carrierKeyed.add(ts.isPropertyAccessExpression(target) ? target.name.text : target.getText())
    }
    n.forEachChild(visit)
  }
  visit(sf)
  return maps.map(({ name, node, key }) => ({
    name,
    line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1,
    banned: carries(key, names) || (isOpaque(key) && carrierKeyed.has(name)),
  }))
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const unseen = new Set(PINS)
  const pinned = new Set(PINS)
  for (const rel of ctx.files(SCOPE)) {
    if (!rel.endsWith('.ts') || !ctx.read(rel).includes('WeakMap')) continue
    for (const site of weakMapSites(ctx.sourceFile(rel))) {
      const id = `${rel.slice(SCOPE.length + 1)}:${site.name}`
      // Each pin covers one declaration: a second map of the same name in the file is a new one.
      if (unseen.delete(id) || !(site.banned || pinned.has(id))) continue
      out.push(
        `${rel}:${site.line} \`${site.name}\` is a WeakMap keyed on a round, a recorded exchange or its array: a clone, ` +
          'spread or slice drops the entry. Put the fact on the record itself as a field',
      )
    }
  }
  for (const id of unseen)
    out.push(
      `stale pin: ${SCOPE}/${id} is no longer a WeakMap: drop it from RETIRING / ROUND_MEMOS (shrink-only)`,
    )
  return out
}

/** Every pinned map, declared once in its own file. */
function pinnedTree(): Record<string, string> {
  const files: Record<string, string> = {}
  for (const pin of PINS) {
    const [file, name] = pin.split(':') as [string, string]
    const rel = `${SCOPE}/${file}`
    files[rel] = `${files[rel] ?? ''}const ${name} = new WeakMap<RoundState, string>()\n`
  }
  return files
}

const CLEAN = {
  ...pinnedTree(),
  // Kept bedrock shapes: a realm membrane, a provenance brand, a clock-keyed memo and a non-identity round member.
  [`${SCOPE}/kept.ts`]:
    'const HOST_OF_SHIM = new WeakMap<object, object>()\n' +
    'export const hostOf = (shim: object) => HOST_OF_SHIM.get(shim)\n' +
    'const JUDGMENT = new WeakMap<RoundExecutionResult, string>()\n' +
    'const BY_CLOCK = new WeakMap<RoundOrderClock, string>()\n' +
    'export const memo = (state: RoundState) => BY_CLOCK.get(state.hostClock)\n' +
    "const SLOTS = new WeakMap<RoundState['deferred'], number>()\n",
}

export const invariant: RepoInvariant = {
  id: 'no-round-side-channel-weakmap',
  description:
    'no new WeakMap keyed on RoundState, RecordedProveExchange or an exchange array in coding-prove (pins shrink-only)',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [`${SCOPE}/fresh.ts`]: 'const SPANS = new WeakMap<RecordedProveExchange, string>()\n',
    },
  },
}

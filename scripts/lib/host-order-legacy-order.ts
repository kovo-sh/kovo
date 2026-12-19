/**
 * QA-B5CBADA71 / QA-55351BC6B: the legacy-order axis of `scripts/check-host-order-window.ts` (syntax-only, fed by its
 * ONE pre-order walk). A host-clock legacy order (`legacyClockBefore` / `legacyClockStrictlyBefore`, under any import
 * alias) only ever guards an untimed pair as a host-order primitive's legacy / base argument; used as an ordering
 * decision itself it orders a straddling writer by completion alone. A reference is allowed when it is
 *   - the primitive's legacy argument itself (`strictlyBeforeByHostOrder(a, b, legacyClockBefore)`), or
 *   - inside a function literal passed as that argument (`(x, y) => legacyClockBefore(x, y) && view(x, y)`), or
 *   - inside a non-exported named local helper (`const legacy = (a, b) => ...`) whose every reference is one of the two.
 * A seq-only seal literal (`{ seq, sent: null, done: null }`) is a site too. Pins live in `LEGACY_ORDER_PINS` (shrink-only,
 * in-script: lower a pin in the same change that removes a site; a new file or a grown count fails).
 */
import ts from 'typescript-v6'

export interface HostOrderSite {
  readonly file: string
  readonly line: number
  readonly detail: string
}

/** The host-order primitives taking a legacy / base order, by that argument's index. */
const LEGACY_ORDER_SINKS: ReadonlyMap<string, number> = new Map([
  ['strictlyBeforeByHostOrder', 2],
  ['withinExclusiveHostWindow', 3],
  ['compareHostOrder', 2],
])
/** The host-clock legacy orders exported by `kernel/support/host-order.ts`. */
const LEGACY_ORDERS: ReadonlySet<string> = new Set([
  'legacyClockBefore',
  'legacyClockStrictlyBefore',
])

const calleeName = (e: ts.Expression): string | null =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null

/** `chain` (ancestors outermost first, then `ref`) passes `ref` into a legacy argument (directly or via a function literal). */
function inLegacyArgument(chain: readonly ts.Node[]): boolean {
  const ref = chain.at(-1)
  for (let i = chain.length - 2; i >= 0; i--) {
    const [p, child] = [chain[i]!, chain[i + 1]!]
    if (!ts.isCallExpression(p)) continue
    const at = LEGACY_ORDER_SINKS.get(calleeName(p.expression) ?? '')
    if (
      at !== undefined &&
      p.arguments[at] === child &&
      (child === ref || ts.isFunctionLike(child))
    )
      return true
  }
  return false
}

/** A declaration / specifier / member-name position: never a reference of the identifier. */
function isDeclarationName(n: ts.Identifier, parent: ts.Node | undefined): boolean {
  if (parent === undefined) return true
  if (ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent) || ts.isImportClause(parent))
    return true
  if (ts.isPropertyAccessExpression(parent)) return parent.name === n
  return (
    (ts.isVariableDeclaration(parent) ||
      ts.isFunctionDeclaration(parent) ||
      ts.isParameter(parent) ||
      ts.isBindingElement(parent) ||
      ts.isPropertyAssignment(parent) ||
      ts.isPropertySignature(parent) ||
      ts.isMethodDeclaration(parent)) &&
    parent.name === n
  )
}

/** The nearest enclosing named local helper (`function f` / `const f = () => ...`): its name and whether it is exported. */
function enclosingHelper(scopes: readonly ts.Node[]): { name: string; exported: boolean } | null {
  const exported = (n: ts.Node) =>
    ts.canHaveModifiers(n) &&
    (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
  for (let i = scopes.length - 1; i >= 0; i--) {
    const p = scopes[i]!
    if (ts.isFunctionDeclaration(p) && p.name) return { name: p.name.text, exported: exported(p) }
    if (
      ts.isVariableDeclaration(p) &&
      ts.isIdentifier(p.name) &&
      p.initializer !== undefined &&
      (ts.isArrowFunction(p.initializer) || ts.isFunctionExpression(p.initializer))
    ) {
      const stmt = scopes[i - 2] // VariableDeclaration -> VariableDeclarationList -> VariableStatement
      return { name: p.name.text, exported: stmt !== undefined && exported(stmt) }
    }
  }
  return null
}

/** One file's legacy-order axis: `visit` every node in the walk's pre-order, then read `sites()`. */
export interface LegacyOrderScan {
  readonly visit: (n: ts.Node, scopes: readonly ts.Node[], line: () => number) => void
  readonly sites: () => HostOrderSite[]
}

export function legacyOrderScanner(file: string, sf: ts.SourceFile): LegacyOrderScan {
  // Import aliases of the legacy orders (`import { legacyClockBefore as before }`).
  const names = new Set<string>()
  for (const st of sf.statements) {
    const b = ts.isImportDeclaration(st) ? st.importClause?.namedBindings : undefined
    if (b && ts.isNamedImports(b))
      for (const el of b.elements)
        if (LEGACY_ORDERS.has((el.propertyName ?? el.name).text)) names.add(el.name.text)
  }
  const sites: HostOrderSite[] = []
  const pending: { readonly helper: string; readonly line: number }[] = []
  /** Per identifier name: every reference so far was a legacy argument (and how many references there were). */
  const refs = new Map<string, { asArg: boolean; n: number }>()
  const visit = (n: ts.Node, scopes: readonly ts.Node[], line: () => number): void => {
    if (ts.isObjectLiteralExpression(n)) {
      const props = new Map(
        n.properties.flatMap(p =>
          (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) &&
          ts.isIdentifier(p.name)
            ? [
                [
                  p.name.text,
                  ts.isPropertyAssignment(p) && p.initializer.kind === ts.SyntaxKind.NullKeyword,
                ] as const,
              ]
            : [],
        ),
      )
      if (props.has('seq') && props.get('sent') === true && props.get('done') === true)
        sites.push({
          file,
          line: line(),
          detail: "seq-only seal literal '{ seq, sent: null, done: null }'",
        })
      return
    }
    if (!ts.isIdentifier(n)) return
    const parent = scopes.at(-1)
    const isMember =
      parent !== undefined && ts.isPropertyAccessExpression(parent) && parent.name === n
    if (!isMember && isDeclarationName(n, parent)) return
    const chain = isMember ? scopes : [...scopes, n]
    if (!isMember) {
      const r = refs.get(n.text) ?? { asArg: true, n: 0 }
      refs.set(n.text, { asArg: r.asArg && inLegacyArgument(chain), n: r.n + 1 })
    }
    if (!(isMember ? LEGACY_ORDERS.has(n.text) : names.has(n.text))) return
    if (inLegacyArgument(chain)) return
    const helper = enclosingHelper(scopes)
    if (helper !== null && !helper.exported) pending.push({ helper: helper.name, line: line() })
    else sites.push({ file, line: line(), detail: 'completion-only legacy clock order' })
  }
  return {
    visit,
    sites: () => {
      const out = [...sites]
      for (const p of pending) {
        const r = refs.get(p.helper)
        if (r === undefined || r.n === 0 || !r.asArg)
          out.push({
            file,
            line: p.line,
            detail: `completion-only legacy clock order (in '${p.helper}')`,
          })
      }
      return out.sort((a, b) => a.line - b.line)
    },
  }
}

/**
 * Legacy-order axis pins (shrink-only, in-script). Order through `strictlyBeforeByHostOrder` / `compareHostOrder` with
 * the legacy clock order only as their legacy / base argument.
 */
export const LEGACY_ORDER_PINS: Readonly<Record<string, number>> = {
  // `hydratable_entries` stays seq-only: span stamps turn a same-ms back-to-back pair `concurrent`, which silently skips
  // the strict-order vetoes (`isStrictlyAfter` anchors); span-licensing consumers read the clock directly (`spanBefore`).
  'src/server/kernel/evidence-view/seal.ts': 1,
  'src/server/kernel/invariants/crypto-forgery.ts': 2,
  'src/server/kernel/invariants/victim-setup-idor.ts': 3,
  'src/server/kernel/oracles/anti-abuse-parity.ts': 4,
  'src/server/kernel/support/oob-custody-trigger.ts': 2,
}

/** Legacy-axis ratchet errors over the scanned files: a file above its pin, or a stale pin. */
export function judgeLegacy(
  sites: readonly HostOrderSite[],
  scanned: ReadonlySet<string>,
): string[] {
  const counts: Record<string, number> = {}
  for (const s of sites) counts[s.file] = (counts[s.file] ?? 0) + 1
  const files = new Set([
    ...Object.keys(counts),
    ...Object.keys(LEGACY_ORDER_PINS).filter(f => scanned.has(f)),
  ])
  return [...files].sort().flatMap(f => {
    const [now, pin] = [counts[f] ?? 0, LEGACY_ORDER_PINS[f] ?? 0]
    if (now < pin)
      return [
        `${f}: legacy-order pin ${pin} is stale (now ${now}); lower LEGACY_ORDER_PINS (shrink-only)`,
      ]
    if (now === pin) return []
    const where = sites.filter(x => x.file === f).map(x => `${x.file}:${x.line} ${x.detail}`)
    return [
      `${f}: ${now} completion-only legacy clock order(s) / seq-only seal literal(s) > pin ${pin}; order through ` +
        `strictlyBeforeByHostOrder / compareHostOrder (a legacy clock order only as their legacy / base argument) and ` +
        `seal real host spans:\n  ${where.join('\n  ')}`,
    ]
  })
}

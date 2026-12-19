/**
 * Broker body truncation union (stage 3), static consumer guard migrated from
 * `tests/broker-body-truncation-union-guard.test.ts` (the capture / replay fail-closed behaviour stays a runtime test
 * there): remediation + replay broker consumers narrow a brokered capture (`BrokerExchangeResult`, the host-only
 * `onRawResponse` capture) via `readCompleteBrokerBody` / `bodyTruncatedMark` / a `.bodyTruncated` check before
 * reading its `.body` as whole. Pre-existing sites are pinned by exact count (ratchet down only). The scanner shapes
 * are pinned in `tests/static-invariants-runner.test.ts`.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const SCAN_DIRS = ['src/server/remediation', 'src/server/verify/replay'] as const
const HOP_TARGETS = 'src/server/remediation/patch-workflow-hop-targets.ts'

/** Type text naming a brokered capture: the exchange result or the host-only raw `onRawResponse` capture. */
const BROKER_CAPTURE_TYPE = /\bBrokerExchangeResult\b(?!\s*\[)|\bonRawResponse\b/
/** Source text any flagged read needs (the binding sources the scanner tracks). */
const CAPTURE_SOURCE = /\bBrokerExchangeResult\b|\bonRawResponse\b|\bexecuteHttp\b/
const NARROWING_CALLS = new Set(['readCompleteBrokerBody', 'bodyTruncatedMark'])
/**
 * Pre-existing un-narrowed whole-body reads outside this stream's lease (exact counts, ratchet down only): the pre-chain
 * control / readback replays read a possibly cut body for drift and signed transcript evidence. Follow-up: migrate
 * them onto `readCompleteBrokerBody` and fail closed like `replayHopTarget`.
 */
const BASELINE: Readonly<Record<string, number>> = {
  'src/server/remediation/patch-workflow-composite.ts': 1,
  'src/server/remediation/patch-workflow-replay-state.ts': 4,
}

export interface BrokerBodyRead {
  readonly line: number
  readonly path: string
}

/** Un-narrowed `.body` reads of brokered captures in one source file (syntactic; type annotations + broker calls). */
export function scanBrokerBodyReads(sf: ts.SourceFile): BrokerBodyRead[] {
  const paths = new Set<string>()
  const membersOf = new Map<string, Set<string>>()
  const isCaptureType = (t: ts.TypeNode | undefined): boolean =>
    t !== undefined && !ts.isArrayTypeNode(t) && BROKER_CAPTURE_TYPE.test(t.getText(sf))
  const bindName = (name: ts.BindingName, type: ts.TypeNode | undefined): void => {
    if (!ts.isIdentifier(name) || !type) return
    if (ts.isTypeLiteralNode(type)) {
      for (const m of type.members) {
        if (ts.isPropertySignature(m) && m.name && isCaptureType(m.type)) {
          const member = m.name.getText(sf)
          paths.add(`${name.text}.${member}`)
          const set = membersOf.get(name.text) ?? new Set<string>()
          set.add(member)
          membersOf.set(name.text, set)
        }
      }
    } else if (isCaptureType(type)) paths.add(name.text)
  }
  const isBrokerCall = (e: ts.Expression | undefined): boolean => {
    const call = e && ts.isAwaitExpression(e) ? e.expression : e
    return (
      call !== undefined &&
      ts.isCallExpression(call) &&
      ts.isPropertyAccessExpression(call.expression) &&
      call.expression.name.text === 'executeHttp'
    )
  }
  // Pass 1 (declarations in source order, so aliases resolve after their source binding).
  const declare = (node: ts.Node): void => {
    if (ts.isParameter(node)) bindName(node.name, node.type)
    if (ts.isVariableDeclaration(node)) {
      bindName(node.name, node.type)
      const init = node.initializer
      if (
        ts.isIdentifier(node.name) &&
        (isBrokerCall(init) || (init && paths.has(init.getText(sf))))
      )
        paths.add(node.name.text)
      if (ts.isObjectBindingPattern(node.name) && init && ts.isIdentifier(init)) {
        const members = membersOf.get(init.text)
        for (const el of node.name.elements) {
          const prop = (el.propertyName ?? el.name).getText(sf)
          if (members?.has(prop) && ts.isIdentifier(el.name)) paths.add(el.name.text)
        }
      }
    }
    // `onRawResponse: capture => …`: the hook's parameter is a raw broker capture.
    if (ts.isPropertyAssignment(node) && node.name.getText(sf) === 'onRawResponse') {
      const fn = node.initializer
      if ((ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && fn.parameters[0])
        paths.add(fn.parameters[0].name.getText(sf))
    }
    ts.forEachChild(node, declare)
  }
  declare(sf)
  const enclosingFn = (node: ts.Node): ts.Node => {
    let cur: ts.Node = node.parent
    while (cur && !ts.isFunctionLike(cur) && !ts.isSourceFile(cur)) cur = cur.parent
    return cur
  }
  const narrows = (scope: ts.Node, path: string): boolean => {
    let found = false
    const visit = (n: ts.Node): void => {
      if (found) return
      if (
        ts.isCallExpression(n) &&
        ts.isIdentifier(n.expression) &&
        NARROWING_CALLS.has(n.expression.text) &&
        n.arguments.some(a => a.getText(sf) === path)
      )
        found = true
      if (
        ts.isPropertyAccessExpression(n) &&
        n.name.text === 'bodyTruncated' &&
        n.expression.getText(sf) === path
      )
        found = true
      ts.forEachChild(n, visit)
    }
    visit(scope)
    return found
  }
  const out: BrokerBodyRead[] = []
  const flag = (node: ts.Node, path: string): void => {
    if (!paths.has(path) || narrows(enclosingFn(node), path)) return
    out.push({ line: sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1, path })
  }
  const reads = (node: ts.Node): void => {
    if (ts.isPropertyAccessExpression(node) && node.name.text === 'body')
      flag(node, node.expression.getText(sf))
    if (
      ts.isElementAccessExpression(node) &&
      ts.isStringLiteral(node.argumentExpression) &&
      node.argumentExpression.text === 'body'
    )
      flag(node, node.expression.getText(sf))
    if (
      ts.isVariableDeclaration(node) &&
      ts.isObjectBindingPattern(node.name) &&
      node.initializer
    ) {
      const reads = node.name.elements.some(
        el => (el.propertyName ?? el.name).getText(sf) === 'body',
      )
      if (reads) flag(node, node.initializer.getText(sf))
    }
    ts.forEachChild(node, reads)
  }
  reads(sf)
  return out
}

const NARROWED = `import type { BrokerExchangeResult } from './broker.ts'
export function f(r: BrokerExchangeResult) { const c = readCompleteBrokerBody(r); return r.body }
`
const UNNARROWED = `export async function a(ctx: any) { const res = await ctx.broker.executeHttp({}); return res.body }\n`
const unnarrowed = (n: number): string => UNNARROWED.repeat(n)

export const invariant: RepoInvariant = {
  id: 'broker-body-truncation-union-guard',
  description:
    'remediation + replay broker consumers narrow a capture before reading its body as whole',
  check(ctx) {
    const out: string[] = []
    const counts = new Map<string, number>()
    for (const dir of SCAN_DIRS)
      for (const file of ctx.files(dir)) {
        if (!file.endsWith('.ts') || file.endsWith('.test.ts')) continue
        // A read is flagged only on a path bound to a capture type, `onRawResponse` or `executeHttp`: skip parsing the rest.
        if (!CAPTURE_SOURCE.test(ctx.read(file))) continue
        const found = scanBrokerBodyReads(ctx.sourceFile(file))
        if (found.length === 0) continue
        counts.set(file, found.length)
        if (BASELINE[file] === undefined)
          for (const v of found)
            out.push(
              `${file}:${v.line}: un-narrowed ${v.path}.body read (narrow via readCompleteBrokerBody)`,
            )
      }
    for (const [file, n] of Object.entries(BASELINE))
      if ((counts.get(file) ?? 0) !== n)
        out.push(
          `${file}: ${counts.get(file) ?? 0} un-narrowed read(s), baseline ${n} (lower it, never raise it)`,
        )
    if (counts.has(HOP_TARGETS)) out.push(`${HOP_TARGETS} must stay fully narrowed`)
    return out
  },
  fixtures: {
    clean: {
      ...Object.fromEntries(Object.entries(BASELINE).map(([f, n]) => [f, unnarrowed(n)])),
      [HOP_TARGETS]: NARROWED,
      'src/server/verify/replay/replay.ts': NARROWED,
    },
    violating: {
      ...Object.fromEntries(Object.entries(BASELINE).map(([f, n]) => [f, unnarrowed(n + 1)])),
      [HOP_TARGETS]: NARROWED,
      'src/server/verify/replay/replay.ts': UNNARROWED,
    },
  },
}

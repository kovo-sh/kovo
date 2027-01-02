/**
 * The phase-shape check of the `--prove` preflight (`layer: verify`): the block orders and malformed inline options
 * (`prove-ts-block-options-lint.ts`) `prove-fork-blocks.ts` always refuses, read off the script AST `prove-ts-check.ts`
 * already parsed, so they cost no fork checkout. Two awaited calls are compared only when they are in different statements
 * of ONE block, the earlier runs whenever its statement does, and a throw at the later one fails the round (`failsRound`).
 * Branches, loops, helpers, a `catch` or an early `return` therefore prove nothing here and stay the round's own run-time
 * check. A named control may repeat and may follow the probe; a control whose first argument is not provably a function may
 * be a named one.
 */
import type ts from 'typescript-v6'
import { AFTER_PROBE, ONE_CONTROL, ONE_PROBE } from './prove-sdk-misuse-hints.ts'
import { blockOptionErrorOf } from './prove-ts-block-options-lint.ts'
import { compiler } from './ts-compiler.ts'

/** What the type check knows about a node of the script. */
export interface PhaseShapeFacts {
  readonly checker: ts.TypeChecker
  readonly declaredInSdk: (symbol: ts.Symbol | undefined) => boolean
  /** The `await` directly on a promise expression, else `null`. */
  readonly awaitOf: (e: ts.Expression) => ts.AwaitExpression | null
  /** `n` under parent `p` runs only on some paths, or a throw there is caught. */
  readonly isConditionalOrCaught: (p: ts.Node, n: ts.Node) => boolean
  /** A throw at the node fails every round of the script. */
  readonly failsRound: (n: ts.Node) => boolean
}

/** What a refused block got wrong: its place among the blocks, or the options it was handed. */
export type PhaseShapeFault = 'order' | 'options'

export interface PhaseShapeError {
  readonly call: ts.CallExpression
  readonly message: string
  readonly fault: PhaseShapeFault
}

type Phase = 'control' | 'probe'

interface PhaseCall {
  readonly phase: Phase
  readonly call: ts.CallExpression
  /** The statement of the block that runs the call. */
  readonly statement: ts.Node
}

const SECOND_PROBE =
  `kovo.probe: ${ONE_PROBE} (keep a single kovo.probe(fn), and prove another ` +
  'request in its own kovo-run)'
const SECOND_CONTROL =
  `kovo.control: ${ONE_CONTROL} (keep a single kovo.control(fn), or fill distinct ` +
  "slots by name: kovo.control('baseline', fn))"
const CONTROL_AFTER_PROBE =
  `kovo.control: ${AFTER_PROBE} (move kovo.control(fn) above kovo.probe; to ` +
  "read state after the probe use kovo.probe(fn, { observe }) or kovo.control('afterRead', fn))"

/** The SDK block `call` runs (a named control is one too). */
function blockOf(facts: PhaseShapeFacts, call: ts.CallExpression): Phase | null {
  const ts = compiler()
  const callee = call.expression
  if (!ts.isPropertyAccessExpression(callee) || ts.isOptionalChain(call)) return null
  if (!ts.isIdentifier(callee.expression) || callee.expression.text !== 'kovo') return null
  if (!facts.declaredInSdk(facts.checker.getSymbolAtLocation(callee.name))) return null
  const { text } = callee.name
  return text === 'probe' || text === 'control' ? text : null
}

/** The phase `call` always takes: `kovo.probe(...)`, or `kovo.control(fn)` whose first argument is provably a function. */
function phaseOf(facts: PhaseShapeFacts, block: Phase, call: ts.CallExpression): Phase | null {
  if (block === 'probe') return block
  const [first] = call.arguments
  if (first === undefined || compiler().isSpreadElement(first)) return null
  return facts.checker.getTypeAtLocation(first).getCallSignatures().length > 0 ? 'control' : null
}

/** The statement of the nearest block that runs `call` whenever it runs itself; `null`: only some paths reach the call. */
function statementOf(facts: PhaseShapeFacts, call: ts.CallExpression): ts.Node | null {
  const ts = compiler()
  let n: ts.Node = call
  for (let p = n.parent; p !== undefined; p = n.parent) {
    if (ts.isBlock(p)) return n
    if (ts.isFunctionLike(p) || facts.isConditionalOrCaught(p, n)) return null
    n = p
  }
  return null
}

/** Why the blocks refuse `at` after the `earlier` calls of its own block, if they always do. */
function refusalOf(earlier: readonly PhaseCall[], at: PhaseCall): string | null {
  const ran = (phase: Phase): boolean =>
    earlier.some(e => e.phase === phase && e.statement !== at.statement)
  if (at.phase === 'probe') return ran('probe') ? SECOND_PROBE : null
  if (ran('probe')) return CONTROL_AFTER_PROBE
  return ran('control') ? SECOND_CONTROL : null
}

/** Every `kovo.probe` / `kovo.control` call of `sf` its round always refuses for its place or options, in source order. */
export function phaseShapeErrorsOf(
  sf: ts.SourceFile,
  facts: PhaseShapeFacts,
): readonly PhaseShapeError[] {
  const ts = compiler()
  const byBlock = new Map<ts.Node, PhaseCall[]>()
  const errors: PhaseShapeError[] = []
  /** Why the place of `call` among the earlier blocks refuses it; an accepted one is an earlier block of the next. */
  const orderErrorOf = (block: Phase, call: ts.CallExpression): string | null => {
    const phase = phaseOf(facts, block, call)
    const statement = phase === null ? null : statementOf(facts, call)
    if (phase === null || statement === null) return null
    const earlier = byBlock.get(statement.parent) ?? []
    const at = { phase, call, statement }
    byBlock.set(statement.parent, [...earlier, at])
    return refusalOf(earlier, at)
  }
  const add = (call: ts.CallExpression): void => {
    const block = blockOf(facts, call)
    if (block === null || facts.awaitOf(call) === null) return
    const order = orderErrorOf(block, call)
    const message = order ?? blockOptionErrorOf(block, call)
    if (message === null || !facts.failsRound(call)) return
    errors.push({ call, message, fault: order === null ? 'options' : 'order' })
  }
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) add(n)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return errors
}

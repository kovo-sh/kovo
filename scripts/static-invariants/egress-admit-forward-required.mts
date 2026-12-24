/**
 * Every forwarded egress hop has a judge. `LoopbackProxyPolicy.admitForward` is a required member (an optional one let a
 * proxy skip admission silently), and no `coding-prove` module opens a browser page `unguarded` or behind a guard that
 * admits everything: a proof round's pages carry the round's live principal-write seal (`prove-live-page-write-seal.ts`).
 *
 * An auth browser's sockets are judged too: under `boundary/auth` the one admit-all guard is the relay of an operator's own
 * sign-in, declared as {@link SIGN_IN_RELAY}; an unattended refresh never gets one of its own.
 *
 * An admit-all guard is a function whose whole body answers one constant: a guard verdict (`'proceed'`,
 * `{ kind: 'allow' }`) wherever it stands, or `undefined` / `true` / nothing in a guard's own slot ({@link GUARD_SLOTS}),
 * inline or through a name the same file declares.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const GATEWAY = 'src/server/boundary/egress/gateway.ts'
const PROVE_DIR = 'src/server/verify/coding-prove'
const AUTH_DIR = 'src/server/boundary/auth'
const SIGN_IN_RELAY = 'SIGN_IN_WS_RELAY'
const UNGUARDED = 'UNGUARDED_REQUESTS'
/** Textual pre-filter (a superset of both page checks): only a file naming a guard or a verdict is parsed. */
const GUARD_HINT = /guard|admit|consult|proceed|allow/i

const admitsUndefined = (type: ts.TypeNode | undefined): boolean =>
  type === undefined ||
  type.kind === ts.SyntaxKind.UndefinedKeyword ||
  (ts.isParenthesizedTypeNode(type) && admitsUndefined(type.type)) ||
  (ts.isUnionTypeNode(type) && type.types.some(admitsUndefined))

/** Why the gateway's policy does not require `admitForward` (`null`: it does). */
function policyViolation(sf: ts.SourceFile): string | null {
  const policy = sf.statements.find(
    (s): s is ts.InterfaceDeclaration =>
      ts.isInterfaceDeclaration(s) && s.name.text === 'LoopbackProxyPolicy',
  )
  if (policy === undefined) return 'interface LoopbackProxyPolicy is missing'
  const member = policy.members.find(
    (m): m is ts.PropertySignature =>
      ts.isPropertySignature(m) && ts.isIdentifier(m.name) && m.name.text === 'admitForward',
  )
  if (member === undefined) return 'LoopbackProxyPolicy.admitForward is missing'
  return member.questionToken !== undefined || admitsUndefined(member.type)
    ? 'LoopbackProxyPolicy.admitForward must be required: a proxy without it forwards unjudged hops'
    : null
}

/** An `unguarded` page guard: the shared constant by any import path or alias, or its literal. */
function isUnguarded(node: ts.Node): boolean {
  if (ts.isIdentifier(node)) return node.text === UNGUARDED
  return (
    ts.isPropertyAssignment(node) &&
    node.name.getText() === 'kind' &&
    ts.isStringLiteralLike(node.initializer) &&
    node.initializer.text === 'unguarded'
  )
}

/** The members a hop's judge is passed in: the request guard's own and the proxy's. */
const GUARD_SLOTS: ReadonlySet<string> = new Set([
  'guard',
  'requestGuard',
  'consult',
  'admit',
  'admitTunnel',
  'admitClientMessage',
  'admitForward',
  'admitRepeatedWrite',
])

type Answer = 'verdict' | 'neutral' | null

/** The admitting constant `raw` is: a guard `verdict`, a `neutral` value only a guard slot reads as one, or neither. */
function admittingConstant(raw: ts.Expression): Answer {
  const node = unwrapExpression(raw)
  if (ts.isStringLiteralLike(node)) return node.text === 'proceed' ? 'verdict' : null
  if (node.kind === ts.SyntaxKind.TrueKeyword || ts.isVoidExpression(node)) return 'neutral'
  if (ts.isIdentifier(node)) return node.text === 'undefined' ? 'neutral' : null
  if (ts.isCallExpression(node) && node.expression.getText() === 'Promise.resolve') {
    const [value] = node.arguments
    return value === undefined ? 'neutral' : admittingConstant(value)
  }
  if (!ts.isObjectLiteralExpression(node)) return null
  const allows = node.properties.some(
    p =>
      ts.isPropertyAssignment(p) &&
      p.name.getText() === 'kind' &&
      ts.isStringLiteralLike(unwrapExpression(p.initializer)) &&
      (unwrapExpression(p.initializer) as ts.StringLiteralLike).text === 'allow',
  )
  return allows ? 'verdict' : null
}

type Fn = ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration | ts.MethodDeclaration

const isFn = (node: ts.Node): node is Fn =>
  ts.isArrowFunction(node) ||
  ts.isFunctionExpression(node) ||
  ts.isFunctionDeclaration(node) ||
  ts.isMethodDeclaration(node)

/** What `fn` answers whatever it is asked (`null`: it decides, or its body is more than one constant). */
function constantAnswer(fn: Fn): Answer {
  const { body } = fn
  if (body === undefined) return null
  if (!ts.isBlock(body)) return admittingConstant(body)
  const [only, ...rest] = body.statements
  if (only === undefined) return 'neutral'
  if (rest.length > 0 || !ts.isReturnStatement(only)) return null
  return only.expression === undefined ? 'neutral' : admittingConstant(only.expression)
}

/** Every function `sf` declares under a name. */
function namedFns(sf: ts.SourceFile): ReadonlyMap<string, Fn> {
  const out = new Map<string, Fn>()
  const visit = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.name) out.set(node.name.text, node)
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
      const value = unwrapExpression(node.initializer)
      if (isFn(value)) out.set(node.name.text, value)
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** The function `node` puts in a guard slot (`null`: it fills none, or with a value this file does not declare). */
function slottedFn(node: ts.Node, named: ReadonlyMap<string, Fn>): Fn | null {
  if (ts.isMethodDeclaration(node)) return GUARD_SLOTS.has(node.name.getText()) ? node : null
  if (ts.isShorthandPropertyAssignment(node))
    return GUARD_SLOTS.has(node.name.text) ? (named.get(node.name.text) ?? null) : null
  if (!ts.isPropertyAssignment(node) || !GUARD_SLOTS.has(node.name.getText())) return null
  const value = unwrapExpression(node.initializer)
  if (isFn(value)) return value
  return ts.isIdentifier(value) ? (named.get(value.text) ?? null) : null
}

/** The functions of `sf` that admit every hop they judge. */
function admitAllGuards(sf: ts.SourceFile): ReadonlySet<Fn> {
  const named = namedFns(sf)
  const out = new Set<Fn>()
  const visit = (node: ts.Node): void => {
    if (isFn(node) && constantAnswer(node) === 'verdict') out.add(node)
    const slotted = slottedFn(node, named)
    if (slotted !== null && constantAnswer(slotted) !== null) out.add(slotted)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

/** Whether `node` sits inside the declaration of {@link SIGN_IN_RELAY}. */
function inSignInRelay(node: ts.Node): boolean {
  for (let at: ts.Node | undefined = node; at !== undefined; at = at.parent)
    if (ts.isVariableDeclaration(at) && at.name.getText() === SIGN_IN_RELAY) return true
  return false
}

const GATEWAY_CLEAN =
  'export interface LoopbackProxyPolicy {\n  admitForward: (hop: Hop) => Promise<void>\n}\n'
const PAGE_CLEAN =
  '// never UNGUARDED_REQUESTS\nexport const open = (port, seal) => port.openLivePage({ requestGuard: seal.requestGuard })\n'

/** One planted module per admit-all shape: each must be reported by name (`egress-admit-all-invariant.test.ts`). */
const ADMIT_ALL_PLANTED: Readonly<Record<string, string>> = {
  verdict:
    "const REPLAY = (): Verdict => 'proceed'\nexport const open = port => port.visit(REPLAY)\n",
  undefined: 'export const guard = { kind: KIND, admit: async () => undefined }\n',
  empty: 'export const open = port => port.visit({ requestGuard: { admitTunnel() {} } })\n',
  true: 'function pass() {\n  return true\n}\nexport const open = port => port.visit({ guard: pass })\n',
  allow: "export const judge = () => ({ kind: 'allow' } as const)\n",
}

/** Constant callbacks that guard nothing, and guards that decide. */
const DECIDING_CLEAN = `export const io = { onEvent: () => undefined, isOpen: () => true, close() {} }
const judge = event => (event.method === 'GET' ? 'proceed' : 'abort')
export const open = (port, seal) => port.visit({ guard: judge, admit: hop => seal.admit(hop) })
`

const AUTH_RELAY_CLEAN =
  'export const SIGN_IN_WS_RELAY = Object.freeze({ tap: TAP, admitClientMessage: async () => undefined })\n'
const AUTH_RELAY_PLANTED =
  'export const REFRESH_RELAY = { tap: TAP, admitClientMessage: async () => undefined }\n'

const planted = (name: string): string => `${PROVE_DIR}/planted-admit-${name}.ts`

export const invariant: RepoInvariant = {
  id: 'egress-admit-forward-required',
  description:
    'LoopbackProxyPolicy requires admitForward, no coding-prove page guard is absent or admits every request, and no auth relay but the sign-in one does',
  check(ctx) {
    const out: string[] = []
    const policy = policyViolation(ctx.sourceFile(GATEWAY))
    if (policy !== null) out.push(`${GATEWAY}: ${policy}`)
    for (const file of ctx.files(PROVE_DIR)) {
      if (!file.endsWith('.ts') || !GUARD_HINT.test(ctx.read(file))) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        if (isUnguarded(node))
          out.push(
            `${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}: unguarded page requests; ` +
              "open the page with the round's write seal (openLivePageWriteSeal)",
          )
        ts.forEachChild(node, visit)
      }
      visit(sf)
      for (const fn of admitAllGuards(sf))
        out.push(
          `${file}:${sf.getLineAndCharacterOfPosition(fn.getStart(sf)).line + 1}: a guard that admits everything; ` +
            "judge the page's requests with the round's write seal (openLivePageWriteSeal)",
        )
    }
    for (const file of ctx.files(AUTH_DIR)) {
      if (!file.endsWith('.ts') || !GUARD_HINT.test(ctx.read(file))) continue
      const sf = ctx.sourceFile(file)
      for (const fn of admitAllGuards(sf))
        if (!inSignInRelay(fn))
          out.push(
            `${file}:${sf.getLineAndCharacterOfPosition(fn.getStart(sf)).line + 1}: an auth relay that admits everything; ` +
              `only ${SIGN_IN_RELAY} may, judge a refresh with authWsRelayOf`,
          )
    }
    return out
  },
  fixtures: {
    clean: {
      [GATEWAY]: GATEWAY_CLEAN,
      [`${PROVE_DIR}/page.ts`]: PAGE_CLEAN,
      [`${PROVE_DIR}/deciding.ts`]: DECIDING_CLEAN,
      [`${AUTH_DIR}/relay.ts`]: AUTH_RELAY_CLEAN,
    },
    violating: {
      [GATEWAY]: GATEWAY_CLEAN.replace('admitForward:', 'admitForward?:'),
      [`${PROVE_DIR}/page.ts`]: PAGE_CLEAN,
      [`${PROVE_DIR}/planted.ts`]:
        "import { UNGUARDED_REQUESTS as G } from '../guard.ts'\nexport const open = port => port.openLivePage({ requestGuard: G })\n",
      [`${AUTH_DIR}/planted-relay.ts`]: AUTH_RELAY_PLANTED,
      ...Object.fromEntries(
        Object.entries(ADMIT_ALL_PLANTED).map(([name, text]) => [planted(name), text]),
      ),
    },
  },
}

/**
 * QA c60-79ae91156f: a GraphQL / JSON-RPC request's read-ness and identity come from the ONE protocol codec over the
 * whole request (path + URL carriers + headers + body), never from its body alone. The browser request policy and the
 * kernel read-only invariant each asked "is this a read?" of the raw body (`isReadOnlyGraphqlPayload`), so a
 * `POST /graphql?query=mutation{...}` beside a read-only JSON body passed as a read on both planes while the codec
 * (`decodeProtocolRequest(...).isReadOperation`) already refused it. Outside `src/server/protocol/`:
 *  - `body-only-classifier`: any reference to the body-only GraphQL read classifier `isReadOnlyGraphqlPayload`. It is
 *    protocol-private (`graphql-document-ops.ts` never exports it); callers take `isReadOnlyGraphqlPost`;
 *  - `constant-url-plane`: a `decodeProtocolRequest(..)` / `isReadOnlyGraphqlPost(..)` call that carries a body beside
 *    a constant `path`, or no `path` and no opaque spread: a body-only reader that drops every URL carrier;
 *  - `url-plane-fallback`: its `path` falls back to a constant (`x ?? '/'`, `opt || '/'`, `x ? x : '/'`, a parameter or
 *    destructuring default `{ path = '/' }`), so a request whose URL plane is missing is silently read from its body alone;
 *  - `query-dropped`: its `path` is built from a `pathname`, or is the head of a `split('?')`, with neither `search` nor
 *    a `query` member beside it;
 *  - `body-query-parse`: `parseGraphqlExecutableDocument` over a `.query` envelope member (the hand-rolled codec), also
 *    behind a string method or a fallback (`env.query.trim()`, `env.query ?? ''`).
 * Import aliases (`x as y`), `const` / destructured / computed (`codec['decodeProtocolRequest']`) callee aliases, request
 * objects / paths held in variables and object spreads are followed inside one file; a request built by a helper function
 * or a parameter is opaque to this rule.
 * Kept call sites ({@link KEPT}) are pinned one hit each to their function: a second hit, a stale entry or a deleted /
 * renamed kept file fails.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const SRC = 'src/server'
const PROTOCOL = `${SRC}/protocol/`
const PRIMITIVE_FILE = `${SRC}/protocol/graphql-document-ops.ts`
const PRIMITIVE = 'isReadOnlyGraphqlPost'
const BODY_ONLY = 'isReadOnlyGraphqlPayload'
const DOCUMENT_PARSER = 'parseGraphqlExecutableDocument'
/** Protocol entry points that take the whole request; their URL plane must be the request's own. */
const REQUEST_READERS: ReadonlySet<string> = new Set(['decodeProtocolRequest', PRIMITIVE])
const WATCHED: readonly string[] = [...REQUEST_READERS, BODY_ONLY, DOCUMENT_PARSER]

type Shape =
  | 'body-only-classifier'
  | 'constant-url-plane'
  | 'url-plane-fallback'
  | 'query-dropped'
  | 'body-query-parse'

/** One pinned call site: the function that holds it and the one shape it may show there. */
interface Kept {
  readonly file: string
  readonly fn: string
  readonly shape: Shape
  readonly why: string
}
const KERNEL_DEBT =
  'kernel-lane debt: a sealed step without `pathAndQuery` is read at `/`; fix under R3-05 review and delete this entry'
const kernelDebt = (file: string, fn: string): Kept => ({
  file: `${SRC}/${file}`,
  fn,
  shape: 'url-plane-fallback',
  why: KERNEL_DEBT,
})
const KEPT: readonly Kept[] = [
  {
    file: `${SRC}/approval-lease-carriers.ts`,
    fn: 'readJsonRpcCarrier',
    shape: 'constant-url-plane',
    why: 'JSON-RPC framing of admission and leases is mutation-polarity only (a JSON-RPC body never decodes as a read)',
  },
  {
    file: `${SRC}/approval-lease-carriers.ts`,
    fn: 'graphqlDocumentMayMutate',
    shape: 'body-query-parse',
    why: 'lease refusal is mutation-polarity only (a parse can only refuse a lease); `classifyGraphqlBodyForLease` judges the URL carriers first',
  },
  {
    file: `${SRC}/host-fact-log.ts`,
    fn: 'decodeRequestFields',
    shape: 'url-plane-fallback',
    why: 'decodes body arguments only: neither read-ness nor operation identity is taken from this call',
  },
  kernelDebt('kernel/invariants/crypto-forgery.ts', 'decodeReq'),
  kernelDebt('kernel/invariants/impact-step-binding.ts', 'wireRequest'),
  kernelDebt('kernel/invariants/state-witness.ts', 'decodedRequest'),
  kernelDebt('kernel/oracles/family-2.ts', 'decodeReq'),
  kernelDebt('kernel/support/econ-binding.ts', 'transportOf'),
  kernelDebt('kernel/support/non-public-wire-stage.ts', 'stepWireBody'),
]

interface Hit {
  readonly line: number
  readonly shape: Shape
  readonly fn: string
  readonly text: string
}

function nameText(n: ts.PropertyName | ts.BindingName | undefined): string | null {
  if (n === undefined) return null
  if (ts.isComputedPropertyName(n))
    return ts.isStringLiteralLike(n.expression) ? n.expression.text : null
  return ts.isIdentifier(n) || ts.isStringLiteral(n) ? n.text : null
}

/**
 * What a name is bound to: an initializer, the member or array slot it destructures, or a defaulted parameter; `null`
 * when opaque (plain parameter, import). `fallback` is the default an absent value takes.
 */
type Binding =
  | { readonly kind: 'value'; readonly value: ts.Expression }
  | {
      readonly kind: 'member'
      readonly member: string
      readonly fallback: ts.Expression | undefined
    }
  | {
      readonly kind: 'slot'
      readonly of: ts.Expression | undefined
      readonly index: number
      readonly fallback: ts.Expression | undefined
    }
  | { readonly kind: 'param'; readonly fallback: ts.Expression }

function bindingIn(
  name: ts.BindingName,
  init: ts.Expression | undefined,
  id: string,
): { readonly hit: Binding | null } | null {
  if (ts.isIdentifier(name))
    return name.text === id ? { hit: init ? { kind: 'value', value: init } : null } : null
  const isArray = ts.isArrayBindingPattern(name)
  for (const [index, el] of name.elements.entries()) {
    if (!ts.isBindingElement(el) || !ts.isIdentifier(el.name) || el.name.text !== id) continue
    if (el.dotDotDotToken) return { hit: null }
    const fallback = el.initializer
    if (isArray) return { hit: { kind: 'slot', of: init, index, fallback } }
    const member = nameText(el.propertyName ?? el.name)
    return { hit: member === null ? null : { kind: 'member', member, fallback } }
  }
  return null
}

function parameterBinding(p: ts.ParameterDeclaration, id: string) {
  const found = bindingIn(p.name, undefined, id)
  if (found === null || !ts.isIdentifier(p.name) || !p.initializer) return found
  return { hit: { kind: 'param', fallback: p.initializer } satisfies Binding }
}

/** Lexically nearest declaration of `id` seen from `from`. */
function bindingOf(id: string, from: ts.Node): Binding | null {
  for (let scope: ts.Node | undefined = from.parent; scope; scope = scope.parent) {
    if (ts.isFunctionLike(scope))
      for (const p of scope.parameters) {
        const found = parameterBinding(p, id)
        if (found) return found.hit
      }
    if (!ts.isBlock(scope) && !ts.isSourceFile(scope) && !ts.isCaseOrDefaultClause(scope)) continue
    for (const st of scope.statements) {
      if (!ts.isVariableStatement(st)) continue
      for (const d of st.declarationList.declarations) {
        const found = bindingIn(d.name, d.initializer, id)
        if (found) return found.hit
      }
    }
  }
  return null
}

/** Follow variables to the expression they hold (`seen` breaks `const a = a` cycles). */
function resolve(e: ts.Expression, seen: ReadonlySet<ts.Node> = new Set()): ts.Expression {
  const x = unwrapExpression(e)
  if (!ts.isIdentifier(x) || seen.has(x)) return x
  const b = bindingOf(x.text, x)
  return b?.kind === 'value' ? resolve(b.value, new Set([...seen, x])) : x
}

const isConstant = (e: ts.Expression): boolean => {
  const x = resolve(e)
  return ts.isStringLiteral(x) || ts.isNoSubstitutionTemplateLiteral(x)
}

/** A bare variable or member read may be absent; a computed string is merely empty, and an empty target is `/`. */
const mayBeAbsent = (e: ts.Expression): boolean => {
  const x = unwrapExpression(e)
  return ts.isIdentifier(x) || ts.isPropertyAccessExpression(x) || ts.isElementAccessExpression(x)
}

/** Every member name an expression reads, through the variables it mentions. */
function membersRead(e: ts.Node, out: Set<string>, seen: Set<ts.Node>): Set<string> {
  if (seen.has(e)) return out
  seen.add(e)
  if (ts.isPropertyAccessExpression(e)) {
    out.add(e.name.text)
    return membersRead(e.expression, out, seen)
  }
  if (ts.isIdentifier(e)) {
    const b = bindingOf(e.text, e)
    if (b?.kind === 'member') out.add(b.member)
    else if (b?.kind === 'value') membersRead(b.value, out, seen)
    else if (b?.kind === 'slot' && b.of) membersRead(b.of, out, seen)
    return out
  }
  ts.forEachChild(e, c => void membersRead(c, out, seen))
  return out
}

/** `x.split('?')` / `x.split('?', 1)`. */
function isQuerySplit(e: ts.Expression): boolean {
  const x = resolve(e)
  if (!ts.isCallExpression(x)) return false
  const callee = unwrapExpression(x.expression)
  const by = x.arguments[0]
  return (
    ts.isPropertyAccessExpression(callee) &&
    callee.name.text === 'split' &&
    by !== undefined &&
    ts.isStringLiteralLike(by) &&
    by.text === '?'
  )
}

/** Whether an expression reads the head of a `split('?')` (`split('?')[0]`, `const [p] = x.split('?')`). */
function readsQuerySplitHead(e: ts.Node, seen: Set<ts.Node>): boolean {
  if (seen.has(e)) return false
  seen.add(e)
  if (ts.isElementAccessExpression(e)) {
    const at = unwrapExpression(e.argumentExpression)
    if (ts.isNumericLiteral(at) && at.text === '0' && isQuerySplit(e.expression)) return true
  }
  if (ts.isIdentifier(e)) {
    const b = bindingOf(e.text, e)
    if (b?.kind === 'slot') return b.index === 0 && b.of !== undefined && isQuerySplit(b.of)
    return b?.kind === 'value' && readsQuerySplitHead(b.value, seen)
  }
  // A member name is no variable read.
  if (ts.isPropertyAccessExpression(e)) return readsQuerySplitHead(e.expression, seen)
  return ts.forEachChild(e, c => readsQuerySplitHead(c, seen)) ?? false
}

/** Whether a name takes a constant default when its source is absent (`{ path = '/' }`, `(path = '/') =>`). */
function hasConstantDefault(x: ts.Expression): boolean {
  if (!ts.isIdentifier(x)) return false
  const b = bindingOf(x.text, x)
  return b !== null && b.kind !== 'value' && b.fallback !== undefined && isConstant(b.fallback)
}

interface RequestMembers {
  path: ts.Expression | null
  body: boolean
  query: boolean
  /** A spread whose members this file does not show. */
  opaque: boolean
}

/** Fold an object literal's members in order, inlining spreads of visible literals (conditional ones included). */
function foldMembers(obj: ts.ObjectLiteralExpression, m: RequestMembers): void {
  for (const p of obj.properties) {
    if (ts.isSpreadAssignment(p)) {
      foldSpread(p.expression, m)
      continue
    }
    const name = nameText(p.name)
    if (name === 'body') m.body = true
    if (name === 'query') m.query = true
    if (name !== 'path') continue
    if (ts.isPropertyAssignment(p)) m.path = p.initializer
    else if (ts.isShorthandPropertyAssignment(p)) m.path = p.name
    else m.opaque = true
  }
}

function foldSpread(e: ts.Expression, m: RequestMembers): void {
  const x = resolve(e)
  if (ts.isObjectLiteralExpression(x)) foldMembers(x, m)
  else if (ts.isConditionalExpression(x)) {
    foldSpread(x.whenTrue, m)
    foldSpread(x.whenFalse, m)
  } else m.opaque = true
}

function pathShape(e: ts.Expression, m: RequestMembers): Shape | null {
  const x = resolve(e)
  if (isConstant(x)) return 'constant-url-plane'
  if (hasConstantDefault(x)) return 'url-plane-fallback'
  if (ts.isBinaryExpression(x)) {
    const op = x.operatorToken.kind
    if (op === ts.SyntaxKind.QuestionQuestionToken && isConstant(x.right))
      return 'url-plane-fallback'
    if (op === ts.SyntaxKind.BarBarToken && isConstant(x.right) && mayBeAbsent(x.left))
      return 'url-plane-fallback'
  }
  if (ts.isConditionalExpression(x) && (isConstant(x.whenTrue) || isConstant(x.whenFalse)))
    return 'url-plane-fallback'
  if (m.query) return null
  const read = membersRead(x, new Set(), new Set())
  const carriesQuery = ['search', 'searchParams', 'href'].some(k => read.has(k))
  if (carriesQuery) return null
  return read.has('pathname') || readsQuerySplitHead(x, new Set()) ? 'query-dropped' : null
}

/** The URL-plane defect of one request-reader argument, or `null` (sound, or not visible in this file). */
function requestShape(arg: ts.Expression | undefined): Shape | null {
  if (arg === undefined) return null
  const obj = resolve(arg)
  if (!ts.isObjectLiteralExpression(obj)) return null
  const m: RequestMembers = { path: null, body: false, query: false, opaque: false }
  foldMembers(obj, m)
  // A request without a body has no body to be read alone.
  if (!m.body && !m.opaque) return null
  if (m.path === null) return m.opaque ? null : 'constant-url-plane'
  return pathShape(m.path, m)
}

/** String methods whose result is still the document text they were called on. */
const TEXT_METHODS: ReadonlySet<string> = new Set([
  'trim',
  'trimStart',
  'trimEnd',
  'toString',
  'valueOf',
  'normalize',
  'replace',
  'replaceAll',
  'slice',
  'substring',
  'concat',
])

/** The operands an expression may evaluate to: fallback and conditional arms, a string method's receiver. */
function textOperands(x: ts.Expression): readonly ts.Expression[] {
  if (ts.isBinaryExpression(x)) {
    const op = x.operatorToken.kind
    return op === ts.SyntaxKind.QuestionQuestionToken || op === ts.SyntaxKind.BarBarToken
      ? [x.left, x.right]
      : []
  }
  if (ts.isConditionalExpression(x)) return [x.whenTrue, x.whenFalse]
  if (!ts.isCallExpression(x)) return []
  const callee = unwrapExpression(x.expression)
  if (ts.isPropertyAccessExpression(callee))
    return TEXT_METHODS.has(callee.name.text) ? [callee.expression] : []
  return ts.isIdentifier(callee) && callee.text === 'String' ? x.arguments : []
}

/** Whether `e` is an envelope's `query` member, followed through variables and the parameters of a local function. */
function isQueryMember(e: ts.Expression, sf: ts.SourceFile, seen: Set<ts.Node>): boolean {
  const x = resolve(e)
  if (seen.has(x)) return false
  seen.add(x)
  if (ts.isPropertyAccessExpression(x)) return x.name.text === 'query'
  if (ts.isElementAccessExpression(x))
    return ts.isStringLiteralLike(x.argumentExpression) && x.argumentExpression.text === 'query'
  if (!ts.isIdentifier(x)) return textOperands(x).some(o => isQueryMember(o, sf, seen))
  const b = bindingOf(x.text, x)
  if (b !== null && b.kind !== 'param') return b.kind === 'member' && b.member === 'query'
  for (let f: ts.Node | undefined = x.parent; f; f = f.parent) {
    if (!ts.isFunctionLike(f)) continue
    const at = f.parameters.findIndex(p => nameText(p.name) === x.text)
    if (at < 0) continue
    const fn = functionName(f)
    return (
      fn !== null &&
      callsOf(sf, fn).some(c => {
        const arg = c.arguments[at]
        return arg !== undefined && isQueryMember(arg, sf, seen)
      })
    )
  }
  return false
}

function functionName(n: ts.Node): string | null {
  if (ts.isFunctionDeclaration(n) || ts.isMethodDeclaration(n)) return nameText(n.name)
  if (!ts.isArrowFunction(n) && !ts.isFunctionExpression(n)) return null
  return ts.isVariableDeclaration(n.parent) ? nameText(n.parent.name) : null
}

/** Nearest named function around a node (`<module>` at top level). */
function enclosing(n: ts.Node): string {
  for (let p: ts.Node | undefined = n.parent; p; p = p.parent) {
    const name = functionName(p)
    if (name !== null) return name
  }
  return '<module>'
}

function callsOf(sf: ts.SourceFile, fn: string): ts.CallExpression[] {
  const out: ts.CallExpression[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === fn)
      out.push(n)
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** Local import aliases: `import { decodeProtocolRequest as d }` -> `d` reads as `decodeProtocolRequest`. */
function importAliases(sf: ts.SourceFile): ReadonlyMap<string, string> {
  const out = new Map<string, string>()
  for (const st of sf.statements) {
    const named = ts.isImportDeclaration(st) ? st.importClause?.namedBindings : undefined
    if (!named || !ts.isNamedImports(named)) continue
    for (const el of named.elements)
      if (el.propertyName) out.set(el.name.text, el.propertyName.text)
  }
  return out
}

function scan(sf: ts.SourceFile): Hit[] {
  const hits: Hit[] = []
  const aliases = importAliases(sf)
  const calledName = (c: ts.CallExpression): string | null => {
    const e = resolve(c.expression)
    if (ts.isIdentifier(e)) {
      const b = bindingOf(e.text, e)
      return b?.kind === 'member' ? b.member : (aliases.get(e.text) ?? e.text)
    }
    if (ts.isElementAccessExpression(e)) {
      const key = resolve(e.argumentExpression)
      return ts.isStringLiteralLike(key) ? key.text : null
    }
    return ts.isPropertyAccessExpression(e) ? e.name.text : null
  }
  const at = (n: ts.Node, shape: Shape): void =>
    void hits.push({
      line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
      shape,
      fn: enclosing(n),
      text: n.getText(sf).split('\n', 1)[0]!.slice(0, 100),
    })
  const visit = (n: ts.Node): void => {
    if ((ts.isIdentifier(n) || ts.isStringLiteralLike(n)) && n.text === BODY_ONLY)
      at(n, 'body-only-classifier')
    if (ts.isCallExpression(n)) {
      const name = calledName(n)
      const arg = n.arguments[0]
      if (name !== null && REQUEST_READERS.has(name)) {
        const shape = requestShape(arg)
        if (shape !== null) at(n, shape)
      } else if (name === DOCUMENT_PARSER && arg && isQueryMember(arg, sf, new Set()))
        at(n, 'body-query-parse')
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return hits
}

/** Whether the primitive file exports the body-only classifier (declaration modifier or export specifier). */
function exportsBodyOnly(sf: ts.SourceFile): boolean {
  for (const st of sf.statements) {
    if (
      ts.isFunctionDeclaration(st) &&
      st.name?.text === BODY_ONLY &&
      st.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)
    )
      return true
    if (
      ts.isExportDeclaration(st) &&
      st.exportClause &&
      ts.isNamedExports(st.exportClause) &&
      st.exportClause.elements.some(e => (e.propertyName ?? e.name).text === BODY_ONLY)
    )
      return true
  }
  return false
}

const isProductionTs = (rel: string): boolean =>
  rel.endsWith('.ts') && !rel.endsWith('.d.ts') && !rel.endsWith('.test.ts')

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  if (
    !ctx.exists(PRIMITIVE_FILE) ||
    !ctx.read(PRIMITIVE_FILE).includes(`export function ${PRIMITIVE}(`)
  )
    out.push(
      `${PRIMITIVE_FILE}: the shared \`${PRIMITIVE}\` request-level read verdict is missing (fail closed)`,
    )
  else if (exportsBodyOnly(ctx.sourceFile(PRIMITIVE_FILE)))
    out.push(
      `${PRIMITIVE_FILE}: body-only-classifier: \`${BODY_ONLY}\` is exported; keep it protocol-private and export ` +
        `only the request-level \`${PRIMITIVE}\``,
    )
  // A deleted or renamed kept file takes its pin with it: never a silent pass.
  for (const file of new Set(KEPT.map(k => k.file)))
    if (!ctx.exists(file)) out.push(`${file}: kept file vanished; move or delete its KEPT entries`)
  if (!ctx.exists(SRC)) return out
  for (const rel of ctx.files(SRC)) {
    if (!isProductionTs(rel) || rel.startsWith(PROTOCOL)) continue
    const kept = KEPT.filter(k => k.file === rel)
    const text = ctx.read(rel)
    if (kept.length === 0 && !WATCHED.some(w => text.includes(w))) continue
    for (const h of scan(ctx.sourceFile(rel))) {
      const pin = kept.findIndex(k => k.fn === h.fn && k.shape === h.shape)
      if (pin >= 0) kept.splice(pin, 1)
      else out.push(`${rel}:${h.line} ${h.shape}: \`${h.text}\` ${ADVICE[h.shape]}`)
    }
    for (const k of kept)
      out.push(`${rel}: kept ${k.shape} call site in \`${k.fn}\` vanished; delete its KEPT entry`)
  }
  return out
}

const OWN_PLANE =
  "pass the request's own path + query so URL `?query=` / `?extensions=` carriers fold"
const ADVICE: Readonly<Record<Shape, string>> = {
  'body-only-classifier': `reads GraphQL read-ness from the body alone; call \`${PRIMITIVE}\` (${PRIMITIVE_FILE}) with the request's path, headers and body`,
  'constant-url-plane': `decodes a request with a constant URL plane (body-only reader in disguise); ${OWN_PLANE}`,
  'url-plane-fallback': `reads a request with a missing URL plane as if it had none; fail closed instead, or ${OWN_PLANE}`,
  'query-dropped': `decodes a bare pathname; ${OWN_PLANE}`,
  'body-query-parse': `hand-parses a body envelope's \`query\`; call \`decodeProtocolRequest\` / \`${PRIMITIVE}\` with the whole request`,
}

const PRIMITIVE_CLEAN = [
  'function isReadOnlyGraphqlPayload(body) {',
  '  return typeof body === "string"',
  '}',
  'export function isReadOnlyGraphqlPost(req) {',
  '  return isReadOnlyGraphqlPayload(req.body) && decodeProtocolRequest({ ...req, method: "POST" }).isReadOperation',
  '}',
  '',
].join('\n')
const BROWSER = `${SRC}/boundary/browser/scoped-browser-request-policy.ts`
const ORACLE = `${SRC}/verify/step-read.ts`
/** One pinned call site as its kept file shows it. */
const keptSource = (k: Kept): string => {
  switch (k.shape) {
    case 'body-query-parse':
      return `export const ${k.fn} = body => parseGraphqlExecutableDocument(JSON.parse(body).query, null).ok\n`
    case 'constant-url-plane':
      return `export const ${k.fn} = body => !decodeProtocolRequest({ method: 'POST', path: '/', body }).isReadOperation\n`
    case 'url-plane-fallback':
      return `export const ${k.fn} = step => decodeProtocolRequest({ path: step.pathAndQuery ?? '/', body: step.body })\n`
    case 'body-only-classifier':
    case 'query-dropped':
      throw new Error(`no kept call site may show ${k.shape}`)
  }
}
const KEPT_FILES: Readonly<Record<string, string>> = Object.fromEntries(
  KEPT.map(({ file }) => [
    file,
    KEPT.filter(k => k.file === file)
      .map(keptSource)
      .join(''),
  ]),
)
const CLEAN: Readonly<Record<string, string>> = {
  ...KEPT_FILES,
  [PRIMITIVE_FILE]: PRIMITIVE_CLEAN,
  [BROWSER]: [
    "import { isReadOnlyGraphqlPost } from '../../protocol/graphql-document-ops.ts'",
    'export const readPost = input =>',
    '  isReadOnlyGraphqlPost({ path: `${input.url.pathname}${input.url.search}`, headers: input.headers, body: input.body })',
    'export const decodeHop = hop => decodeProtocolRequest({ path: hop.url.pathname, query: hop.query, body: hop.body })',
    '',
  ].join('\n'),
  [ORACLE]: [
    "import { isReadOnlyGraphqlPost as read } from '../../protocol/graphql-document-ops.ts'",
    'export const isRead = step => step.pathAndQuery !== undefined && read({ path: step.pathAndQuery, body: step.body })',
    'export const decodeStep = step => decodeProtocolRequest({ ...step, method: "POST" })',
    'export const own = ({ path, body }) => decodeProtocolRequest({ path, body })',
    "export const noFragment = step => decodeProtocolRequest({ path: step.target.split('#')[0], body: step.body })",
    "export const split = (step, query) => decodeProtocolRequest({ path: step.target.split('?')[0], query, body: step.body })",
    "export const viaMember = (codec, step) => codec['decodeProtocolRequest']({ path: step.pathAndQuery, body: step.body })",
    'export const document = text => parseGraphqlExecutableDocument(text.trim(), null).ok',
    '',
  ].join('\n'),
}
const VIOLATING: Readonly<Record<string, string>> = {
  ...CLEAN,
  [PRIMITIVE_FILE]: PRIMITIVE_CLEAN.replace(
    'function isReadOnlyGraphqlPayload',
    'export function isReadOnlyGraphqlPayload',
  ),
  [BROWSER]: [
    "import { isReadOnlyGraphqlPayload } from '../../protocol/graphql-document-ops.ts'",
    'export const readPost = input => typeof input.body === "string" && isReadOnlyGraphqlPayload(input.body)',
    'export const bare = input => isReadOnlyGraphqlPost({ path: input.url.pathname, body: input.body })',
    '',
  ].join('\n'),
  [ORACLE]: [
    "import { decodeProtocolRequest as decode } from '../../protocol/operation-ir.ts'",
    "export const isRead = step => isReadOnlyGraphqlPost({ path: step.pathAndQuery ?? '/', body: step.body })",
    'export const noPath = body => decode ({ method: "POST", body }).isReadOperation',
    "export const held = body => { const req = { path: '/graphql', body }; return decode(req).isReadOperation }",
    'export const hand = body => parseGraphqlExecutableDocument(JSON.parse(body).query, null).ok',
    "export const splitHead = step => decode({ path: step.target.split('?')[0], body: step.body })",
    "export const splitSlot = step => { const [path] = step.target.split('?', 1); return decode({ path, body: step.body }) }",
    "export const defaulted = step => { const { path = '/', body } = step; return decode({ path, body }) }",
    "export const defaultedParam = ({ path = '/', body }) => decode({ path, body })",
    'export const trimmed = env => parseGraphqlExecutableDocument(env.query.trim(), null).ok',
    "export const orEmpty = env => parseGraphqlExecutableDocument(env.query ?? '', null).ok",
    "export const destructured = (codec, body) => { const { decodeProtocolRequest: d } = codec; return d({ path: '/', body }) }",
    "export const computed = (codec, body) => codec['decodeProtocolRequest']({ path: '/', body })",
    '',
  ].join('\n'),
}

export const invariant: RepoInvariant = {
  id: 'no-body-only-protocol-readers',
  description:
    'GraphQL / JSON-RPC read-ness and identity come from the protocol codec over the whole request, never the body alone',
  check,
  fixtures: { clean: CLEAN, violating: VIOLATING },
}

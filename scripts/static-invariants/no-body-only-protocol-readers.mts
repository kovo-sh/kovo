/**
 * QA c60-79ae91156f: a GraphQL / JSON-RPC request's read-ness and identity come from the ONE protocol codec over the
 * whole request (path + URL carriers + headers + body), never from its body alone. The browser request policy and the
 * kernel read-only invariant each asked "is this a read?" of the raw body (`isReadOnlyGraphqlPayload`), so a
 * `POST /graphql?query=mutation{...}` beside a read-only JSON body passed as a read on both planes while the codec
 * (`decodeProtocolRequest(...).isReadOperation`) already refused it. Outside `src/server/protocol/`:
 *  - `body-only-classifier`: any reference to the body-only GraphQL read classifier `isReadOnlyGraphqlPayload`. It is
 *    protocol-private (`graphql-document-ops.ts` never exports it); callers take `isReadOnlyGraphqlPost`;
 *  - `constant-url-plane`: a `decodeProtocolRequest(..)` / `isReadOnlyGraphqlPost(..)` call whose object-literal
 *    argument carries a constant `path` (string literal or substitution-free template) or no `path` and no spread: a
 *    body-only reader in disguise that drops every URL carrier.
 * Kept constant-path callers ({@link KEPT}) name why the URL plane cannot grant a read or rename an operation there.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SRC = 'src/server'
const PROTOCOL = `${SRC}/protocol/`
const PRIMITIVE_FILE = `${SRC}/protocol/graphql-document-ops.ts`
const PRIMITIVE = 'isReadOnlyGraphqlPost'
const BODY_ONLY = 'isReadOnlyGraphqlPayload'
/** Protocol entry points that take the whole request; their URL plane must be the request's own. */
const REQUEST_READERS: ReadonlySet<string> = new Set(['decodeProtocolRequest', PRIMITIVE])

/** A constant-path caller kept on purpose: the URL plane can neither grant a read nor rename an operation there. */
type Kept = { readonly kind: 'kept'; readonly why: string }
const KEPT: ReadonlyMap<string, Kept> = new Map([
  [
    `${SRC}/boundary/transport/request-admission-mutation.ts`,
    {
      kind: 'kept',
      why: 'JSON-RPC admission framing is mutation-polarity only (`hasMutationMethod: !decoded.isReadOperation`; a JSON-RPC body never decodes as a read)',
    },
  ],
])

interface Hit {
  readonly line: number
  readonly shape: 'body-only-classifier' | 'constant-url-plane'
  readonly text: string
}

const calledName = (c: ts.CallExpression): string | null => {
  const e = c.expression
  if (ts.isIdentifier(e)) return e.text
  return ts.isPropertyAccessExpression(e) ? e.name.text : null
}

/** The `path` member of an object-literal request argument: constant, dynamic, or absent with no spread to carry it. */
function constantUrlPlane(arg: ts.Expression | undefined): boolean {
  if (arg === undefined || !ts.isObjectLiteralExpression(arg)) return false
  let spread = false
  for (const p of arg.properties) {
    if (ts.isSpreadAssignment(p)) spread = true
    const name =
      p.name && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) ? p.name.text : null
    if (name !== 'path') continue
    if (!ts.isPropertyAssignment(p)) return false
    return ts.isStringLiteral(p.initializer) || ts.isNoSubstitutionTemplateLiteral(p.initializer)
  }
  return !spread
}

function scan(sf: ts.SourceFile, checkCalls: boolean): Hit[] {
  const hits: Hit[] = []
  const at = (n: ts.Node, shape: Hit['shape']): void =>
    void hits.push({
      line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
      shape,
      text: n.getText(sf).split('\n', 1)[0]!.slice(0, 100),
    })
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && n.text === BODY_ONLY) at(n, 'body-only-classifier')
    if (checkCalls && ts.isCallExpression(n)) {
      const name = calledName(n)
      if (name !== null && REQUEST_READERS.has(name) && constantUrlPlane(n.arguments[0]))
        at(n, 'constant-url-plane')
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
  for (const rel of KEPT.keys())
    if (!ctx.exists(rel))
      out.push(`${rel}: kept constant-path caller vanished; delete its KEPT entry`)
  if (!ctx.exists(SRC)) return out
  for (const rel of ctx.files(SRC)) {
    if (!isProductionTs(rel) || rel.startsWith(PROTOCOL)) continue
    const text = ctx.read(rel)
    const calls = [...REQUEST_READERS].some(r => text.includes(`${r}(`))
    if (!calls && !text.includes(BODY_ONLY)) continue
    for (const h of scan(ctx.sourceFile(rel), calls && !KEPT.has(rel)))
      out.push(
        h.shape === 'body-only-classifier'
          ? `${rel}:${h.line} ${h.shape}: \`${h.text}\` reads GraphQL read-ness from the body alone; call ` +
              `\`${PRIMITIVE}\` (${PRIMITIVE_FILE}) with the request's path, headers and body`
          : `${rel}:${h.line} ${h.shape}: \`${h.text}\` decodes a request with a constant URL plane (body-only ` +
              "reader in disguise); pass the request's own path + query so URL `?query=` / `?extensions=` carriers fold",
      )
  }
  return out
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
const KERNEL = `${SRC}/kernel/invariants/oracle-invariants-1.ts`
const ADMISSION = [...KEPT.keys()][0]!
const CLEAN: Readonly<Record<string, string>> = {
  [PRIMITIVE_FILE]: PRIMITIVE_CLEAN,
  [BROWSER]: [
    "import { isReadOnlyGraphqlPost } from '../../protocol/graphql-document-ops.ts'",
    'export const readPost = input =>',
    '  isReadOnlyGraphqlPost({ path: `${input.url.pathname}${input.url.search}`, headers: input.headers, body: input.body })',
    '',
  ].join('\n'),
  [KERNEL]: [
    "import { isReadOnlyGraphqlPost } from '../../protocol/graphql-document-ops.ts'",
    "export const isReadOnlyGraphqlRequest = step => isReadOnlyGraphqlPost({ path: step.pathAndQuery ?? '/', body: step.body })",
    'export const decodeStep = step => decodeProtocolRequest({ ...step, method: "POST" })',
    '',
  ].join('\n'),
  [ADMISSION]:
    "export const rpc = body => !decodeProtocolRequest({ method: 'POST', path: '/', body }).isReadOperation\n",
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
    '',
  ].join('\n'),
  [KERNEL]: [
    "export const isReadOnlyGraphqlRequest = step => isReadOnlyGraphqlPost({ path: '/graphql', body: step.body })",
    'export const isRead = body => decodeProtocolRequest({ method: "POST", body }).isReadOperation',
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

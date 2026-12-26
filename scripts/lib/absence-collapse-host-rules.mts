/**
 * The host-side half of `no-absence-collapse`: what a producer could not read, decode or join never reaches its reader as
 * "there was none". Each rule locks one landed fix:
 *   - `premise-absent-unattached` (prove outcome classifier): a `not_attached` / null reading is never `premise_absent`;
 *   - `nullable-decode-to-empty` (codecs, `core/http`): `parseX(...) ?? []` needs the null read elsewhere in the function,
 *     or a typed `bodyRead` beside it;
 *   - `request-leaf-to-empty` (prove host): a request-leaf read never falls back to `''`;
 *   - `unrecorded-status-accepted` (prove host): `x.status === undefined ||` is no acceptance test;
 *   - `dangling-claim-dropped` (replay): a persisted claim id its map lacks is never flat-mapped away;
 *   - `faulted-leads-to-empty` (orchestration): `step?.leads ?? []` reads a thrown close step as a run without leads;
 *   - `orphan-row-dropped` (storage, export, orchestration): a joined row without its partner is a typed arm, not `[]`;
 *   - `engine-document-to-empty`, `unreadable-container-dropped` (lab): an engine answer of the wrong shape is no empty list,
 *     and a caller of `inspectContainerMeta` reads its `unreadable` arm;
 *   - `stream-end-unjudged` (LLM): a signal snapshot goes through `classifyStreamEnd`, or its `null` is tested;
 *   - `engine-from-unanswered`, `missing-mount-as-unset` (sandbox): an unanswered probe names no engine and is not kept, and
 *     a missing mount root is not an unset one;
 *   - `unresolved-origin-to-primary`, `declared-security-to-empty`, `server-mount-to-null` (discovery, review intake): an
 *     unread origin, `security` value or server entry keeps its own arm.
 */
import ts from 'typescript-v6'
import type { FixtureFiles } from '../check-repo-invariants.mts'
import {
  clauseBody,
  equality,
  isEmptyArray,
  isNullish,
  isNullishFallback,
  names,
  nonArrayToEmpty,
  operands,
  type Outcome,
  propName,
  reaches,
  readName,
  returned,
  type Rule,
  type ScopedRule,
  some,
  testsArray,
  unseenLeaf,
  yields,
} from './ast-branch-reads.mts'
import { unwrapExpression } from './ts-unwrap-expression.mts'

const PROTOCOL = 'src/server/protocol'
const PROVE_HOST = 'src/server/verify/coding-prove'
const CLASSIFIER = 'src/server/core/coverage/prove-outcome-classifier.ts'
const LAB = 'src/server/runtime/lab'
const LLM = 'src/server/runtime/llm'
const SANDBOX = 'src/server/runtime/sandbox'
const DISCOVERY = 'src/server/discovery'
const INTAKE = 'src/server/verify/policy-corroboration'
const REPLAY = 'src/server/verify/replay'
const ORCHESTRATION = 'src/server/orchestration'
const EXPORT = 'src/server/app/export'
const REPOS = 'src/server/storage/repos'

const calleeName = (e: ts.Node): string => (ts.isCallExpression(e) ? readName(e.expression) : '')
const isEmptyString = (e: ts.Expression): boolean => {
  const x = unwrapExpression(e)
  return ts.isStringLiteralLike(x) && x.text === ''
}
const isEmptyObject = (e: ts.Expression): boolean => {
  const x = unwrapExpression(e)
  return ts.isObjectLiteralExpression(x) && x.properties.length === 0
}
const functionsAround = (n: ts.Node): readonly ts.Node[] => {
  const out: ts.Node[] = []
  for (let up = n.parent; up; up = up.parent) if (ts.isFunctionLike(up)) out.push(up)
  return out
}
/** The nearest function around `n`, else its file. */
const scopeOf = (n: ts.Node): ts.Node => functionsAround(n)[0] ?? n.getSourceFile()
/** What `e` was bound to, when it names a variable `scope` initializes; else `e` itself. */
function boundValue(e: ts.Expression, scope: ts.Node): ts.Expression {
  const x = unwrapExpression(e)
  if (!ts.isIdentifier(x)) return x
  let value: ts.Expression = x
  some(scope, d => {
    if (!ts.isVariableDeclaration(d) || !d.initializer || !ts.isIdentifier(d.name)) return false
    if (d.name.text !== x.text) return false
    value = unwrapExpression(d.initializer)
    return true
  })
  return value
}
/** Whether `scope` tests the variable `id` for null (`id === null`, `!id`, `if (id)`). */
const testsNull = (scope: ts.Node, id: string): boolean => {
  const is = (e: ts.Expression): boolean => {
    const x = unwrapExpression(e)
    return ts.isIdentifier(x) && x.text === id
  }
  return some(scope, n => {
    if (ts.isBinaryExpression(n) && equality(n) !== null)
      return operands(n).some(is) && operands(n).some(isNullish)
    if (ts.isPrefixUnaryExpression(n)) return is(n.operand)
    return (
      (ts.isIfStatement(n) && is(n.expression)) ||
      (ts.isConditionalExpression(n) && is(n.condition))
    )
  })
}
const kindLeaf =
  (kind: string) =>
  (e: ts.Expression): Outcome => {
    const eq = equality(e)
    if (eq === null) return null
    const named = operands(eq.of).some(s => ts.isStringLiteral(s) && s.text === kind)
    return named ? (eq.same ? 'then' : 'else') : unseenLeaf(e)
  }

const isPremiseAbsent = (n: ts.Node): boolean =>
  ts.isPropertyAssignment(n) &&
  propName(n) === 'kind' &&
  some(n.initializer, x => ts.isStringLiteral(x) && x.text === 'premise_absent')
const premiseAbsentUnattached: Rule = n => {
  let reading: readonly ts.Node[] = yields(n, c => reaches(c, kindLeaf('not_attached')))
  if (
    ts.isCaseClause(n) &&
    ts.isStringLiteral(n.expression) &&
    n.expression.text === 'not_attached'
  )
    reading = [...clauseBody(n)]
  return reading.some(v => some(v, isPremiseAbsent))
    ? 'reads a gap fact the round never attached as `premise_absent` (not applicable); keep it `premise_unobserved`'
    : null
}

const DECODERS = ['parse', 'decode', 'read']
const nullableDecodeToEmpty: Rule = n => {
  if (!isNullishFallback(n) || !(isEmptyArray(n.right) || isEmptyObject(n.right))) return null
  const scope = scopeOf(n)
  const callee = calleeName(boundValue(n.left, scope))
  if (!DECODERS.some(d => callee.startsWith(d))) return null
  const id = unwrapExpression(n.left)
  const told = names(scope, 'bodyRead') || (ts.isIdentifier(id) && testsNull(scope, id.text))
  return told
    ? null
    : `reads what \`${callee}\` could not decode as empty; keep a typed unread / malformed arm`
}

const REQUEST_LEAVES = ['requestJson', 'requestJsonOf', 'requestBody', 'rawRequestBody']
const requestLeafToEmpty: Rule = n => {
  if (!isNullishFallback(n) || !isEmptyString(n.right)) return null
  const read = unwrapExpression(n.left)
  return ts.isCallExpression(read) &&
    read.arguments.some(a => REQUEST_LEAVES.some(leaf => names(a, leaf)))
    ? "hands the kernel `''` for a request leaf that is absent; return the param gap (`settledLeafAt`)"
    : null
}

const unrecordedStatusAccepted: Rule = n => {
  if (!ts.isBinaryExpression(n) || n.operatorToken.kind !== ts.SyntaxKind.BarBarToken) return null
  const eq = equality(unwrapExpression(n.left))
  const other = equality(unwrapExpression(n.right))
  // `x.status === undefined || x.status === null` only spells "unrecorded" twice.
  if (other !== null && operands(other.of).some(isNullish)) return null
  return eq?.same === true &&
    operands(eq.of).some(s => ts.isPropertyAccessExpression(s) && s.name.text === 'status') &&
    operands(eq.of).some(isNullish)
    ? 'accepts a send whose status was never recorded; switch on its `WriteAcceptance` arm'
    : null
}

const danglingClaimDropped: Rule = n =>
  ts.isConditionalExpression(n) &&
  calleeName(unwrapExpression(n.condition)) === 'has' && // a negated or joined test is a set difference, no lookup
  isEmptyArray(n.whenFalse) &&
  functionsAround(n)
    .slice(0, 1)
    .some(f => calleeName(f.parent) === 'flatMap')
    ? 'drops a persisted claim id no recorded fact answers; look it up and refuse the capsule'
    : null

const faultedLeadsToEmpty: Rule = n => {
  if (!isNullishFallback(n) || !isEmptyArray(n.right)) return null
  const read = unwrapExpression(n.left)
  return ts.isPropertyAccessExpression(read) && read.questionDotToken && read.name.text === 'leads'
    ? 'reads a close step that threw as a run without leads; pass its `ReviewLeadSet` arm on'
    : null
}

/** `m.get(k)`, or a variable bound to it. */
const isLookup = (e: ts.Expression): boolean => {
  return calleeName(boundValue(e, scopeOf(e))) === 'get'
}
const orphanRowDropped: Rule = n => {
  if (!ts.isConditionalExpression(n)) return null
  const eq = equality(unwrapExpression(n.condition))
  if (eq === null || !operands(eq.of).some(isNullish) || !operands(eq.of).some(isLookup))
    return null
  return isEmptyArray(eq.same ? n.whenTrue : n.whenFalse)
    ? 'drops a stored row whose joined row is gone; answer a typed orphan arm (`lead_retracted`)'
    : null
}

/** Engine inspect documents spell their members in PascalCase: a lower-case one is another file's (compose). */
const readsForeignMember = (n: ts.Node): boolean =>
  ts.isCallExpression(n) &&
  testsArray(n) &&
  n.arguments.some(a => {
    const x = unwrapExpression(a)
    return ts.isPropertyAccessExpression(x) && x.name.text[0] === x.name.text[0]?.toLowerCase()
  })
const engineDocumentToEmpty: Rule = n =>
  !nonArrayToEmpty(n) ||
  some(n.condition, readsForeignMember) ||
  // A tuple pulled apart: every element is `undefined` then, and its reader tests each one.
  (ts.isVariableDeclaration(n.parent) && ts.isArrayBindingPattern(n.parent.name))
    ? null
    : 'reads an engine document of an unexpected shape as `[]` (declares none); throw, or name it unreadable'
const unreadableContainerDropped: Rule = n =>
  calleeName(n) === 'inspectContainerMeta' &&
  !some(
    functionsAround(n).at(-1) ?? n.getSourceFile(),
    x =>
      (ts.isStringLiteral(x) && x.text === 'unreadable') ||
      (ts.isIdentifier(x) && x.text === 'dbUnreachable'),
  )
    ? 'never reads the `unreadable` arm of `inspectContainerMeta`; record a transient gap for that container'
    : null

const TRACKER = 'SseResponseSignalTracker'
const streamEndUnjudged: Rule = n => {
  if (!ts.isCallExpression(n) || !ts.isPropertyAccessExpression(n.expression)) return null
  if (n.expression.name.text !== 'snapshot') return null
  const on = boundValue(n.expression.expression, n.getSourceFile())
  if (!ts.isNewExpression(on) || readName(on.expression) !== TRACKER) return null
  for (let up = n.parent; up && !ts.isFunctionLike(up); up = up.parent) {
    if (calleeName(up) === 'classifyStreamEnd') return null
    if (ts.isBinaryExpression(up) && equality(up) && operands(up).some(isNullish)) return null
    if (ts.isVariableDeclaration(up) && ts.isIdentifier(up.name))
      if (testsNull(scopeOf(n), up.name.text)) return null
  }
  return 'ignores the `null` (no finish frame) arm of the stream signals; judge it through `classifyStreamEnd`'
}

/** Whether same-file function `name` takes a nullable first parameter. */
const takesNull = (sf: ts.SourceFile, name: string): boolean =>
  sf.statements.some(
    s =>
      ts.isFunctionDeclaration(s) &&
      s.name?.text === name &&
      s.parameters[0]?.type !== undefined &&
      some(s.parameters[0].type, t => t.kind === ts.SyntaxKind.NullKeyword),
  )
const namesEngine = (e: ts.Node): boolean =>
  some(e, x => ts.isPropertyAssignment(x) && propName(x) === 'engine')
const isModuleLet = (e: ts.Expression): boolean => {
  const x = unwrapExpression(e)
  return (
    ts.isIdentifier(x) &&
    x
      .getSourceFile()
      .statements.some(
        s =>
          ts.isVariableStatement(s) &&
          s.declarationList.declarations.some(
            d => ts.isIdentifier(d.name) && d.name.text === x.text,
          ),
      )
  )
}
const PROBE_ARMS: ReadonlySet<string> = new Set([
  'answered',
  'unanswered',
  'classified',
  'unclassified',
])
const engineFromUnanswered: Rule = n => {
  if (yields(n, c => reaches(c, kindLeaf('unanswered'))).some(namesEngine))
    return 'names a container engine for a probe that never answered; return `unclassified`'
  if (ts.isPropertyAssignment(n) && propName(n) === 'engine') {
    const value = unwrapExpression(n.initializer)
    const asked = ts.isConditionalExpression(value)
      ? calleeName(unwrapExpression(value.condition))
      : ''
    return asked !== '' && takesNull(n.getSourceFile(), asked)
      ? `lets \`${asked}\` pick an engine from a null document; classify only an answered probe`
      : null
  }
  if (!ts.isBinaryExpression(n) || !isModuleLet(n.left)) return null
  const op = n.operatorToken.kind
  if (op !== ts.SyntaxKind.EqualsToken && op !== ts.SyntaxKind.QuestionQuestionEqualsToken)
    return null
  const scope = scopeOf(n)
  const probed = some(boundValue(n.right, scope), x => calleeName(x).startsWith('probe'))
  return probed && !some(scope, x => ts.isStringLiteral(x) && PROBE_ARMS.has(x.text))
    ? 'keeps a daemon probe for the process without asking whether it answered; keep only a classified one'
    : null
}

const nullishBranch = (n: ts.IfStatement): boolean =>
  returned(n.thenStatement).some(isNullish) ||
  (ts.isReturnStatement(n.thenStatement) && n.thenStatement.expression === undefined)
const asksExists = (n: ts.IfStatement): boolean =>
  some(n.expression, x => calleeName(x) === 'existsSync')
const missingMountAsUnset: Rule = n => {
  if (!ts.isIfStatement(n) || !asksExists(n) || !nullishBranch(n)) return null
  const merged = ts.isBinaryExpression(unwrapExpression(n.expression))
  const alsoUnset = some(
    scopeOf(n),
    x => ts.isIfStatement(x) && x !== n && !asksExists(x) && nullishBranch(x),
  )
  return merged || alsoUnset
    ? 'answers one null for an unset mount and a missing directory; throw when the requested one is missing'
    : null
}

const unresolvedOriginToPrimary: Rule = n => {
  if (!isNullishFallback(n) || isNullish(n.right) || isEmptyString(n.right)) return null
  const read = unwrapExpression(n.left)
  return ts.isPropertyAccessExpression(read) && read.questionDotToken && read.name.text === 'origin'
    ? 'turns an origin no route resolved into a definite one; keep the `ambiguous` / `none` arm (`boardOriginOf`)'
    : null
}
const declaredSecurityToEmpty: Rule = n =>
  nonArrayToEmpty(n) &&
  some(
    n.condition,
    x =>
      calleeName(x) === 'isArray' &&
      readName((x as ts.CallExpression).arguments[0]!) === 'security',
  )
    ? 'reads an undeclared `security` as an empty one (public); keep `undeclared` apart (`declaredSecurityOf`)'
    : null
const serverMountToNull: Rule = n =>
  ts.isFunctionLike(n) &&
  n.type !== undefined &&
  ts.isUnionTypeNode(n.type) &&
  n.type.types.some(t => ts.isLiteralTypeNode(t) && t.literal.kind === ts.SyntaxKind.NullKeyword) &&
  some(n.type, t => ts.isIdentifier(t) && t.text.endsWith('ServerMount'))
    ? 'answers null for a declared server it could not read; return a `ServerMountReading` with its gap'
    : null

export const HOST_RULES: readonly ScopedRule[] = [
  { id: 'premise-absent-unattached', roots: [CLASSIFIER], rule: premiseAbsentUnattached },
  {
    id: 'nullable-decode-to-empty',
    roots: [`${PROTOCOL}/codecs`, 'src/server/core/http'],
    rule: nullableDecodeToEmpty,
  },
  { id: 'request-leaf-to-empty', roots: [PROVE_HOST], rule: requestLeafToEmpty },
  { id: 'unrecorded-status-accepted', roots: [PROVE_HOST], rule: unrecordedStatusAccepted },
  { id: 'dangling-claim-dropped', roots: [REPLAY], rule: danglingClaimDropped },
  { id: 'faulted-leads-to-empty', roots: [ORCHESTRATION], rule: faultedLeadsToEmpty },
  { id: 'orphan-row-dropped', roots: [REPOS, EXPORT, ORCHESTRATION], rule: orphanRowDropped },
  { id: 'engine-document-to-empty', roots: [LAB], rule: engineDocumentToEmpty },
  { id: 'unreadable-container-dropped', roots: [LAB], rule: unreadableContainerDropped },
  { id: 'stream-end-unjudged', roots: [LLM], rule: streamEndUnjudged },
  { id: 'engine-from-unanswered', roots: [SANDBOX], rule: engineFromUnanswered },
  { id: 'missing-mount-as-unset', roots: [SANDBOX], rule: missingMountAsUnset },
  {
    id: 'unresolved-origin-to-primary',
    roots: [DISCOVERY, INTAKE],
    rule: unresolvedOriginToPrimary,
  },
  { id: 'declared-security-to-empty', roots: [DISCOVERY], rule: declaredSecurityToEmpty },
  { id: 'server-mount-to-null', roots: [DISCOVERY], rule: serverMountToNull },
]

export const HOST_CLEAN: FixtureFiles = {
  [`${PROVE_HOST}/settled-leaf.ts`]: [
    'export const leaf = (ex: Ex, path: Path) => settledLeafAt(requestJsonOf(ex), path)',
    "export const text = (f: Fact) => f.rawResponseBody ?? ''",
    'export const accepted = (s: Sent) => s.status !== undefined && isHttp2xx(s.status)',
    'export const unrecorded = (s: Sent) => s.status === undefined || s.status === null',
  ].join('\n'),
  [CLASSIFIER]: [
    'export function missOf(r: Reading) {',
    '  switch (r.kind) {',
    "    case 'not_attached':",
    "      return { kind: 'premise_unobserved' }",
    "    case 'counted':",
    "      return { kind: r.count > 0 ? 'premise_absent' : 'premise_unobserved' }",
    '  }',
    '}',
  ].join('\n'),
  [`${PROTOCOL}/codecs/multipart.ts`]: [
    'export function rest(req: Req) {',
    '  const parts = parseMultipartFields(req)',
    '  return { bodyRead: bodyReadOf(req), fields: fieldsOf(parts ?? []) }',
    '}',
    'export function action(req: Req) {',
    '  const fields = parseMultipartFields(req)',
    '  const ids = idsOf(fields ?? [])',
    '  return fields ? { ids, fields } : { ids }',
    '}',
    'export const vars = (env: Env) => env.variables ?? {}',
  ].join('\n'),
  [`${REPLAY}/resolver.ts`]:
    'export const facts = (ids: string[], byId: Facts) => ids.map(id => requiredFact(byId, id))\n' +
    'export const siblings = (ids: string[], round: Ids) => ids.flatMap(id => (!round.has(id) ? [id] : []))',
  [`${ORCHESTRATION}/close.ts`]: [
    'export const plan = (set: ReviewLeadSet) => reviewableLeadsOf(set)',
    'export function standing(row: Row, leads: Leads) {',
    '  const lead = leads.get(row.leadId)',
    "  return lead === undefined ? { kind: 'lead_retracted' } : { kind: 'standing', lead }",
    '}',
  ].join('\n'),
  [`${LAB}/template.ts`]: [
    'export function mounts(value: unknown) {',
    "  if (!Array.isArray(value)) throw new Error('.Mounts is not an array')",
    '  return value.map(mountOf)',
    '}',
    'export const volumes = (config: Compose) => (Array.isArray(config.volumes) ? config.volumes : [])',
    'export function surface(raw: unknown) {',
    '  const [readOnly] = Array.isArray(raw) ? raw : []',
    "  if (typeof readOnly !== 'boolean') throw new Error('no write surface')",
    '  return readOnly',
    '}',
    'export async function metas(exec: Exec, ids: string[]) {',
    '  const reads = await Promise.all(ids.map(id => inspectContainerMeta(exec, id)))',
    '  return reads.map(r => (r.kind === "unreadable" ? gapOf(r.detail) : r.meta))',
    '}',
  ].join('\n'),
  [`${LLM}/transport.ts`]: [
    'const signals = new SseResponseSignalTracker()',
    'export const end = (sawDone: boolean) => classifyStreamEnd({ signals: signals.snapshot(), sawDone })',
    'export function finish() {',
    '  const seen = signals.snapshot()',
    '  if (seen === null) return dropped()',
    '  return seen',
    '}',
  ].join('\n'),
  [`${SANDBOX}/profile.ts`]: [
    'let kept: Probe | undefined',
    'export function classify(version: ProbeDoc) {',
    "  if (version.kind === 'unanswered') return { kind: 'unclassified' }",
    "  return { engine: isPodman(version.doc) ? 'podman' : 'docker' }",
    '}',
    'export function cached(env: Env) {',
    '  const probe = probeDaemon(env)',
    "  if (probe.kind === 'classified') kept = probe",
    '  return probe',
    '}',
    'function isPodman(doc: Doc): boolean { return doc.podman }',
    'export function repos(dir?: string) {',
    '  if (dir === undefined) return null',
    '  if (!existsSync(dir)) throw new ReposMountMissingError(dir)',
    '  return dir',
    '}',
  ].join('\n'),
  [`${DISCOVERY}/openapi.ts`]: [
    'export function securityOf(security: unknown) {',
    "  if (!Array.isArray(security)) return { kind: 'undeclared' }",
    '  return security.length === 0 ? PUBLIC : requiredOf(security)',
    '}',
    'export const mountOf = (s: Server): ServerMountReading => read(s)',
    "export const key = (m?: Mount) => `${m?.origin ?? ''} /`",
  ].join('\n'),
}

/** One violating shape per file (`tests/no-absence-collapse.test.ts`). */
export const HOST_VIOLATING: FixtureFiles = {
  [CLASSIFIER]: [
    'export function missOf(r: Reading) {',
    '  switch (r.kind) {',
    "    case 'not_attached':",
    "    case 'zero':",
    "      return { kind: 'premise_absent' }",
    '  }',
    '}',
  ].join('\n'),
  [`${PROTOCOL}/codecs/nullable-parts.ts`]: [
    'export function rest(req: Req) {',
    '  const parts = parseMultipartFields(req)',
    '  return { args: fieldsOf(parts ?? []) }',
    '}',
  ].join('\n'),
  'src/server/core/http/nullable-links.ts':
    'export const targets = (v: string) => (parseLinkHeader(v) ?? []).map(l => l.href)',
  [`${PROVE_HOST}/leaf-empty.ts`]:
    "export const benign = (ex: Ex, path: Path) => settledValueAt(requestJsonOf(ex), path) ?? ''",
  [`${PROVE_HOST}/status-accepted.ts`]:
    'export const accepted = (s: Sent) => s.status === undefined || isHttp2xx(s.status)',
  [`${REPLAY}/dangling-claim.ts`]:
    'export const facts = (ids: string[], byId: Facts) => ids.flatMap(id => (byId.has(id) ? [byId.get(id)] : []))',
  [`${ORCHESTRATION}/faulted-leads.ts`]:
    'export const plan = (settled?: Settled) => reviewOf(settled?.leads ?? [])',
  [`${ORCHESTRATION}/orphan-join.ts`]: [
    'export const facts = (rows: Row[], leads: Leads) =>',
    '  rows.flatMap(row => {',
    '    const lead = leads.get(row.leadId)',
    '    return lead === undefined ? [] : [{ row, lead }]',
    '  })',
  ].join('\n'),
  [`${EXPORT}/orphan-inline.ts`]:
    'export const of = (id: string, leads: Leads) => (leads.get(id) === undefined ? [] : [id])',
  [`${LAB}/document-strings.ts`]:
    'export const strings = (v: unknown) => (Array.isArray(v) ? v.map(String) : [])',
  [`${LAB}/container-null.ts`]: [
    'export async function metas(exec: Exec, ids: string[]) {',
    '  const reads = await Promise.all(ids.map(id => inspectContainerMeta(exec, id)))',
    '  return reads.filter(meta => meta !== null)',
    '}',
  ].join('\n'),
  [`${LLM}/stream-end.ts`]: [
    'const signals = new SseResponseSignalTracker()',
    'export const finalize = () => record(signals.snapshot()?.finishReason)',
  ].join('\n'),
  [`${SANDBOX}/engine-null-doc.ts`]: [
    'function isPodman(version: Doc | null): boolean { return version?.podman === true }',
    "export const profile = (version: Doc | null) => ({ engine: isPodman(version) ? 'podman' : 'docker' })",
  ].join('\n'),
  [`${SANDBOX}/engine-unanswered.ts`]: [
    'export function classify(version: ProbeDoc) {',
    "  if (version.kind === 'unanswered') return { engine: 'docker' }",
    '  return engineOf(version.doc)',
    '}',
  ].join('\n'),
  [`${SANDBOX}/engine-cache.ts`]: [
    'let kept: Docs | undefined',
    "export const docs = (env: Env) => (kept ??= { info: probeDoc('info', env) })",
  ].join('\n'),
  [`${SANDBOX}/mount-merged.ts`]: [
    'export function repos(dir?: string) {',
    '  if (dir === undefined || !existsSync(dir)) return null',
    '  return dir',
    '}',
  ].join('\n'),
  [`${SANDBOX}/mount-twice.ts`]: [
    'export function repos(dir?: string) {',
    '  if (!dir) return null',
    '  if (!existsSync(dir)) return null',
    '  return dir',
    '}',
  ].join('\n'),
  [`${INTAKE}/origin-primary.ts`]:
    'export const originOf = (known: Route | undefined, primary: string) => known?.origin ?? primary',
  [`${DISCOVERY}/security-empty.ts`]:
    'export const schemes = (security: unknown) => (Array.isArray(security) ? security : []).flatMap(namesOf)',
  [`${DISCOVERY}/server-mount.ts`]:
    'export function serverMount(v: unknown): OpenApiServerMount | null { return read(v) }',
}

/**
 * Swallowed host custody failure guard (type-safety migration wave A). A browser, sign-in, lab-sensor or host-send
 * step that failed must reach its reader as a typed arm: an empty answer reads as "clean", and a silent twin on a page
 * the attestation binding never reached is a false confirmation. Zero baseline, six shapes:
 *  1. `attachToPage(...)` / `attachToCdp(...)` whose receipt nobody reads, or a browser witness `drain(...)` whose
 *     `settled | deadline` outcome nobody reads (a cut wait would pass for a settled page);
 *  2. a hardcoded `bindingInstalled: true` in `verify/**` (it is a host observation: read the install receipt);
 *  3. an empty `catch {}`, or a rejection handler that only answers `undefined`, `null`, `''`, `[]` or `{}`;
 *     An isolated-login file (`ISOLATED_MINT`) may not answer an empty value from a `catch` block either: that `null`
 *     once read as "static persona" and sent the shared session;
 *  4. an argument-less `socket.destroy()` outside the one `finish` that settles the typed outcome;
 *  5. a bare `if (!parsed.success) continue` in an export reader: a damaged persisted receipt vanishes unreported.
 *
 *  6. a `catch` without a binding that returns in a target-log module: the cause of an unreadable log is lost.
 *
 * Rule 3 skips functions serialized into the page (`page.evaluate(...)`): they hold no host custody and cannot report.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const SERVER = 'src/server/'
const KERNEL = 'src/server/kernel/'
const VERIFY = 'src/server/verify/'
/** Browser, sign-in and host-send custody, by path prefix (a new sibling file is covered on arrival). */
const HOST_CUSTODY = [
  'src/server/boundary/auth/',
  'src/server/boundary/browser/',
  'src/server/boundary/custody/',
  'src/server/boundary/identity/',
  'src/server/broker-session-isolation.ts',
  'src/server/verify/coding-prove/oob/',
  'src/server/verify/coding-prove/prove-anti-abuse-',
  'src/server/verify/coding-prove/prove-browser',
  'src/server/verify/coding-prove/prove-causal-',
]
/** Isolated logins: rule 3 also covers a `catch` block that only answers an empty value. */
const ISOLATED_MINT = [
  'src/server/broker-session-isolation.ts',
  'src/server/boundary/auth/isolated-mint-',
]
/** Lab sensors: rule 3 only (their streams already settle a typed outcome in the function that destroys). */
const LAB_SENSORS = [
  'src/server/runtime/lab/lab-db-tap',
  'src/server/runtime/lab/lab-ebpf-',
  'src/server/runtime/lab/lab-runner-sensors',
]
/** Target log custody: rule 6 only. */
const TARGET_LOGS = ['src/server/runtime/lab/target-log-']
/** Readers of persisted receipts: rule 5 only. */
const RECEIPT_READERS = ['src/server/app/export/']
const ATTACH: ReadonlySet<string> = new Set(['attachToPage', 'attachToCdp'])
/** Browser witness custody, whose `drain` answers how the wait ended (other subsystems' `drain` answers nothing). */
const WITNESS_DRAIN = [
  'src/server/boundary/browser/',
  'src/server/verify/coding-prove/prove-browser',
]
const IN_PAGE: ReadonlySet<string> = new Set(['evaluate', 'evaluateHandle', 'addInitScript'])

const under = (file: string, prefixes: readonly string[]): boolean =>
  prefixes.some(p => file.startsWith(p))

const memberCall = (node: ts.Node): { name: string; receiver: ts.Expression } | null =>
  ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)
    ? { name: node.expression.name.text, receiver: node.expression.expression }
    : null

/** Nothing reads the call's settled value: only `await` / `void` / wrappers / a `.catch` chain up to a statement. */
function isDiscarded(call: ts.Node): boolean {
  const { parent } = call
  if (ts.isExpressionStatement(parent)) return true
  if (ts.isAwaitExpression(parent) || ts.isVoidExpression(parent)) return isDiscarded(parent)
  if (
    ts.isExpression(parent) &&
    unwrapExpression(parent) === unwrapExpression(call as ts.Expression)
  )
    return isDiscarded(parent)
  if (ts.isPropertyAccessExpression(parent) && ts.isCallExpression(parent.parent))
    return ['catch', 'finally'].includes(parent.name.text) && isDiscarded(parent.parent)
  return false
}

function isEmptyAnswer(expr: ts.Expression): boolean {
  const e = unwrapExpression(expr)
  return (
    (ts.isIdentifier(e) && e.text === 'undefined') ||
    e.kind === ts.SyntaxKind.NullKeyword ||
    ts.isVoidExpression(e) ||
    (ts.isStringLiteralLike(e) && e.text === '') ||
    (ts.isArrayLiteralExpression(e) && e.elements.length === 0) ||
    (ts.isObjectLiteralExpression(e) && e.properties.length === 0)
  )
}

/** A handler that drops the rejection: an empty body, or one that only answers an empty value. */
function isSwallowingHandler(handler: ts.Expression | undefined): boolean {
  if (handler === undefined) return false
  const fn = unwrapExpression(handler)
  if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return false
  if (!ts.isBlock(fn.body)) return isEmptyAnswer(fn.body)
  return isSwallowingBlock(fn.body)
}

/** An empty block, or one whose only statement returns an empty value. */
function isSwallowingBlock(block: ts.Block): boolean {
  const [only, ...rest] = block.statements
  if (only === undefined) return true
  if (rest.length > 0 || !ts.isReturnStatement(only)) return false
  return only.expression === undefined || isEmptyAnswer(only.expression)
}

/** `if (!x.success) continue`, with or without a block: the decode failure is recorded nowhere. */
function isSkippedDecode(node: ts.Node): node is ts.IfStatement {
  if (!ts.isIfStatement(node)) return false
  const cond = unwrapExpression(node.expression)
  if (!ts.isPrefixUnaryExpression(cond) || cond.operator !== ts.SyntaxKind.ExclamationToken)
    return false
  const tested = unwrapExpression(cond.operand)
  if (!ts.isPropertyAccessExpression(tested) || tested.name.text !== 'success') return false
  const then = node.thenStatement
  const only = ts.isBlock(then) && then.statements.length === 1 ? then.statements[0]! : then
  return ts.isContinueStatement(only)
}

/** Name of the nearest named function around `node` (an anonymous callback belongs to its owner). */
function owningFunction(node: ts.Node): string | null {
  for (let cur = node.parent; cur && !ts.isSourceFile(cur); cur = cur.parent) {
    if (!ts.isFunctionLike(cur)) continue
    if (cur.name !== undefined) return cur.name.getText()
    if (ts.isVariableDeclaration(cur.parent) || ts.isPropertyAssignment(cur.parent))
      return cur.parent.name.getText()
  }
  return null
}

function isSocketDestroy(node: ts.CallExpression): boolean {
  const call = memberCall(node)
  if (call?.name !== 'destroy' || node.arguments.length > 0) return false
  const receiver = unwrapExpression(call.receiver)
  const name = ts.isPropertyAccessExpression(receiver) ? receiver.name.text : receiver.getText()
  return name.toLowerCase().endsWith('socket')
}

function violationsOf(file: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const custody = under(file, HOST_CUSTODY)
  const swallowScoped = custody || under(file, LAB_SENSORS)
  const witnessDrain = under(file, WITNESS_DRAIN)
  const receiptReader = under(file, RECEIPT_READERS)
  const flag = (node: ts.Node, message: string): void => {
    const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf))
    out.push(`${file}:${line + 1}: ${message}`)
  }
  const visit = (node: ts.Node, inPage: boolean): void => {
    if (ts.isCatchClause(node) && swallowScoped && !inPage) {
      if (node.block.statements.length === 0)
        flag(
          node,
          'empty `catch {}` swallows a host custody failure; report or return its typed arm',
        )
      else if (under(file, ISOLATED_MINT) && isSwallowingBlock(node.block))
        flag(node, '`catch` answers an empty value for a failed isolated login; return its `fault`')
    }
    if (
      ts.isCatchClause(node) &&
      node.variableDeclaration === undefined &&
      under(file, TARGET_LOGS) &&
      node.block.statements.some(ts.isReturnStatement)
    )
      flag(node, '`catch` answers without its cause; bind the error and report it (redacted)')
    if (receiptReader && isSkippedDecode(node))
      flag(
        node,
        'undecodable persisted receipt skipped silently; return it as an `undecodable` arm',
      )
    if (
      ts.isPropertyAssignment(node) &&
      file.startsWith(VERIFY) &&
      (ts.isIdentifier(node.name) || ts.isStringLiteralLike(node.name)) &&
      node.name.text === 'bindingInstalled' &&
      unwrapExpression(node.initializer).kind === ts.SyntaxKind.TrueKeyword
    )
      flag(
        node,
        'hardcoded `bindingInstalled: true`; carry the host install receipt (`binding.kind`)',
      )
    if (!ts.isCallExpression(node)) return ts.forEachChild(node, c => visit(c, inPage))
    const call = memberCall(node)
    if (call !== null && ATTACH.has(call.name) && isDiscarded(node))
      flag(node, `discarded \`${call.name}(...)\` receipt; switch on its \`attached | failed\` arm`)
    if (witnessDrain && call?.name === 'drain' && isDiscarded(node))
      flag(node, 'discarded `drain(...)` outcome; switch on its `settled | deadline` arm')
    const handler =
      call?.name === 'catch'
        ? node.arguments[0]
        : call?.name === 'then'
          ? node.arguments[1]
          : undefined
    if (swallowScoped && !inPage && isSwallowingHandler(handler))
      flag(
        node,
        'rejection handler answers an empty value; report the failure or return its typed arm',
      )
    if (custody && isSocketDestroy(node) && owningFunction(node) !== 'finish')
      flag(node, 'bare `socket.destroy()` outside `finish`; settle the typed outcome there')
    const serialized = inPage || (call !== null && IN_PAGE.has(call.name))
    visit(node.expression, inPage)
    for (const arg of node.arguments) visit(arg, serialized)
  }
  visit(sf, false)
  return out
}

const CLEAN: Readonly<Record<string, string>> = {
  'src/server/boundary/browser/visit.ts': [
    'export async function open(attestor, page, report) {',
    '  const receipt = await attestor.attachToPage(page)',
    "  if (receipt.kind === 'failed') report(receipt)",
    '  const drained = await page.drain(signal)',
    "  if (drained.kind === 'deadline') report(drained)",
    "  await page.close().catch(report('handle_close'))",
    '  await page.evaluate(() => {',
    '    try { return document.cookie } catch {}',
    '  })',
    '  return attestor.attachToCdp(page).then(r => r.kind)',
    '}',
    'export function relay(socket, resolve) {',
    '  const finish = outcome => { socket.destroy(); resolve(outcome) }',
    "  socket.on('error', err => finish({ kind: 'failed', detail: String(err) }))",
    '}',
    '',
  ].join('\n'),
  'src/server/app/export/reader.ts': [
    'export function read(rows, schema, undecodable) {',
    '  for (const row of rows) {',
    '    const parsed = schema.safeParse(row)',
    '    if (!parsed.success) { undecodable.push(parsed.error); continue }',
    '  }',
    '}',
    '',
  ].join('\n'),
  'src/server/runtime/lab/target-log-arm.ts':
    'export async function arm(sql, warn) {\n  try { await sql() } catch (err) { warn(err); return FAILED }\n}\n',
  'src/server/verify/coding-prove/prove-browser-nav.ts':
    "export const nav = rec => ({ bindingInstalled: rec.binding.kind === 'attached' })\n",
}

export const invariant: RepoInvariant = {
  id: 'no-swallowed-host-failure',
  description:
    'browser, sign-in, lab-sensor, host-send and stored-receipt failures surface as typed arms (no dropped attach ' +
    'receipt, assumed binding, empty catch, bare socket teardown or skipped receipt decode)',
  check(ctx) {
    return ctx
      .files('src/server')
      .filter(f => f.startsWith(SERVER) && f.endsWith('.ts') && !f.startsWith(KERNEL))
      .filter(f => {
        if (under(f, [...HOST_CUSTODY, ...LAB_SENSORS, ...TARGET_LOGS, ...RECEIPT_READERS]))
          return true
        const text = ctx.read(f)
        return text.includes('attachTo') || text.includes('bindingInstalled')
      })
      .flatMap(f => violationsOf(f, ctx.sourceFile(f)))
  },
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      'src/server/boundary/browser/planted.ts': [
        'export async function open(attestor, page, socket) {',
        '  await attestor.attachToPage(page)',
        '  void attestor.attachToCdp(page).catch(err => console.warn(err))',
        '  await page.drain(signal)',
        '  try { page.url() } catch { /* ignore */ }',
        '  await page.close().catch(() => undefined)',
        '  const rows = await page.rows().catch(() => [])',
        '  const jar = await page.jar().then(j => j, () => ({}))',
        '  socket.destroy()',
        '  return { rows, jar }',
        '}',
        '',
      ].join('\n'),
      'src/server/boundary/auth/isolated-mint-planted.ts':
        'export function find(store, id) {\n  try { return store.run(id) } catch { return null }\n}\n',
      'src/server/app/export/planted.ts':
        'export function read(ps) { for (const p of ps) { if (!p.success) continue; use(p.data) } }\n',
      'src/server/runtime/lab/target-log-planted.ts':
        'export async function arm(sql) {\n  try { await sql() } catch { return FAILED }\n}\n',
      'src/server/boundary/custody/planted.ts':
        'export const drop = path => { try { unlinkSync(path) } catch { /* no sidecar */ } }\n',
      'src/server/verify/coding-prove/planted.ts':
        'export const nav = { bindingInstalled: true as const }\n',
    },
  },
}

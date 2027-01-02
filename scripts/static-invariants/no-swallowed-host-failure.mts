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
 * Scoped shapes, each from one landed fix ({@link STEP_RULES}, {@link gapProjections}):
 *  7. review: a `catch` around an awaited host call answers a model outcome (`failed`, `decode_failed`);
 *  8. lab: a `catch` answers a `LabDbGap` that is not `transient`, so a passing fault is kept for the run;
 *  9. LLM transport: an unreadable `Response` body reads as `''`;
 *  10. prove host: a `Promise<void>` send whose `catch` only counts, so its caller never retries (not a send whose own
 *     outcome is only counted too: {@link countsSendOutcome});
 *  11. sandbox: a container removal that maps a rejection to `false` and returns nothing, and `.ids` of a label listing
 *     whose failure arm nobody reads;
 *  12. browser: a warn-only `catch` around arming or witnessing a popup (the root page's binding receipt tells its own);
 *  13. a `{ saved: false }` result built by a function that returns no value;
 *  14. discovery: one member taken off a result that also carries `unread`, `unresolved*` or `truncated`.
 *
 * Rule 3 skips functions serialized into the page (`page.evaluate(...)`): they hold no host custody and cannot report.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'
import { propName, type ScopedRule, some } from '../lib/ast-branch-reads.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const SERVER = 'src/server/'
const KERNEL = 'src/server/kernel/'
const VERIFY = 'src/server/verify/'
const REVIEW = 'src/server/verify/policy-corroboration/'
const PROVE_HOST = 'src/server/verify/coding-prove/'
const LAB = 'src/server/runtime/lab/'
const LLM = 'src/server/runtime/llm/'
const SANDBOX = 'src/server/runtime/sandbox/'
const DISCOVERY = 'src/server/discovery/'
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
  REVIEW,
  'src/server/runtime/lab/target-log-',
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
/**
 * Container label listings and removals: rule 3 only (their proxy sockets are force-closed after a grace period). The
 * removal in `worker-backend-portability.ts` is locked by rule 11; its other `catch` only skips a `PATH` entry.
 */
const CONTAINER_REMOVAL = [
  'src/server/runtime/sandbox/container-supervisor-forwarders.ts',
  'src/server/runtime/sandbox/container-supervisor-reaper.ts',
  'src/server/runtime/sandbox/container-supervisor-vm-reap.ts',
  'src/server/runtime/sandbox/worker-backend-exec.ts',
]
/** Target log custody: rule 6 only. */
const TARGET_LOGS = ['src/server/runtime/lab/target-log-']
/** Readers of persisted receipts: rule 5 only. */
const RECEIPT_READERS = [
  'src/server/app/export/',
  'src/server/receipt-export.ts',
  'src/server/report-export.ts',
  'src/server/sarif-export.ts',
]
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

const calleeName = (n: ts.Node): string => {
  if (!ts.isCallExpression(n)) return ''
  const on = unwrapExpression(n.expression)
  return ts.isIdentifier(on) ? on.text : ts.isPropertyAccessExpression(on) ? on.name.text : ''
}
const functionAround = (n: ts.Node): ts.SignatureDeclaration | null => {
  for (let up = n.parent; up; up = up.parent) if (ts.isFunctionLike(up)) return up
  return null
}
const returnsVoidPromise = (fn: ts.SignatureDeclaration | null): boolean =>
  fn?.type?.getText() === 'Promise<void>'
/** The string `name:` of object literal `o` holds, `null` when it has none. */
function stringMember(o: ts.ObjectLiteralExpression, name: string): string | null {
  const member = o.properties.find(p => propName(p) === name)
  if (member === undefined || !ts.isPropertyAssignment(member)) return null
  const value = unwrapExpression(member.initializer)
  return ts.isStringLiteralLike(value) ? value.text : null
}
const has = (o: ts.ObjectLiteralExpression, name: string): boolean =>
  o.properties.some(p => propName(p) === name)
const rejectionHandlerOf = (n: ts.Node): ts.Expression | undefined => {
  const call = memberCall(n)
  if (call === null) return undefined
  const { arguments: args } = n as ts.CallExpression
  return call.name === 'catch' ? args[0] : call.name === 'then' ? args[1] : undefined
}
/** Every statement of `block` is a call of one of `sinks` (declarations aside), and at least one is. */
function onlyCalls(block: ts.Node, sinks: ReadonlySet<string>): boolean {
  const isSink = (e: ts.Expression): boolean => sinks.has(calleeName(unwrapExpression(e)))
  if (!ts.isBlock(block)) return ts.isExpression(block) && isSink(block)
  const acts = block.statements.filter(s => !ts.isVariableStatement(s))
  return acts.length > 0 && acts.every(s => ts.isExpressionStatement(s) && isSink(s.expression))
}

/**
 * `onCounter(`x.${await send()}`)` and nothing else: an optional pre-probe step whose every outcome, sent or failed, goes to
 * one counter. No caller loses anything on failure it learns on success; the kernel judges the missing arm fail-closed.
 */
const countsSendOutcome = (tried: ts.Block): boolean =>
  onlyCalls(tried, COUNTERS) &&
  tried.statements.every(
    s =>
      ts.isExpressionStatement(s) &&
      some(s, x => ts.isAwaitExpression(x) && calleeName(unwrapExpression(x.expression)) !== ''),
  )

const MODEL_OUTCOMES: ReadonlySet<string> = new Set(['failed', 'decode_failed'])
const GAP_MEMBERS: ReadonlySet<string> = new Set(['permanence', 'reason', 'detail'])
const COUNTERS: ReadonlySet<string> = new Set(['onCounter'])
const WARNINGS: ReadonlySet<string> = new Set(['emitWarning', 'warn'])
const POPUP_STEPS: ReadonlySet<string> = new Set([
  'attachCrossSiteCdpWitness',
  'armPage',
  'armSession',
])
const isPopupStep = (n: ts.Node): boolean =>
  POPUP_STEPS.has(calleeName(n)) &&
  !(n as ts.CallExpression).arguments.some(a => ts.isStringLiteral(a) && a.text === 'page')

/** Rules 7 to 13; `roots` are path prefixes. */
const STEP_RULES: readonly ScopedRule[] = [
  {
    id: 'fault-as-model-outcome',
    roots: [REVIEW],
    rule: n =>
      ts.isCatchClause(n) &&
      some(n.parent.tryBlock, ts.isAwaitExpression) &&
      some(
        n.block,
        x => ts.isObjectLiteralExpression(x) && MODEL_OUTCOMES.has(stringMember(x, 'kind') ?? ''),
      )
        ? '`catch` answers a model outcome for a host failure; return `hostReviewFaultOf(...)`'
        : null,
  },
  {
    id: 'standing-gap-from-catch',
    roots: [LAB],
    rule: n =>
      ts.isObjectLiteralExpression(n) &&
      has(n, 'reason') &&
      has(n, 'detail') &&
      n.properties.every(p => GAP_MEMBERS.has(propName(p) ?? '')) && // another subject's skip record has its own members
      stringMember(n, 'permanence') !== 'transient' &&
      isInCatch(n)
        ? "`catch` answers a lab DB gap without `permanence: 'transient'`; the next discovery must ask again"
        : null,
  },
  {
    id: 'unread-body-as-empty',
    roots: [LLM],
    rule: n => {
      const readsText = (x: ts.Node): boolean => some(x, y => memberCall(y)?.name === 'text')
      const swallowed = ts.isCatchClause(n)
        ? isSwallowingBlock(n.block) && readsText(n.parent.tryBlock)
        : isSwallowingHandler(rejectionHandlerOf(n)) && readsText(memberCall(n)!.receiver)
      return swallowed
        ? 'an unreadable response body reads as empty; return its `unreadable` arm (`readProviderErrorBody`)'
        : null
    },
  },
  {
    id: 'send-failure-only-counted',
    roots: [PROVE_HOST],
    rule: n =>
      ts.isCatchClause(n) &&
      onlyCalls(n.block, COUNTERS) &&
      !countsSendOutcome(n.parent.tryBlock) &&
      some(n.parent.tryBlock, x => calleeName(x).toLowerCase().includes('send')) &&
      returnsVoidPromise(functionAround(n))
        ? 'a failed host send is only counted; return a typed outcome so the caller may retry'
        : null,
  },
  {
    id: 'removal-unconfirmed',
    roots: [SANDBOX],
    rule: n => {
      const answersFalse = (x: ts.Node): boolean => {
        const handler = rejectionHandlerOf(x)
        const fn = handler && unwrapExpression(handler)
        return (
          fn !== undefined &&
          ts.isArrowFunction(fn) &&
          !ts.isBlock(fn.body) &&
          unwrapExpression(fn.body).kind === ts.SyntaxKind.FalseKeyword
        )
      }
      return ts.isFunctionLike(n) &&
        returnsVoidPromise(n) &&
        some(n, x => ts.isStringLiteral(x) && x.text === 'rm') &&
        some(n, answersFalse)
        ? 'a failed container removal is lost; return `gone | retained` (`WorkerRemoval`)'
        : null
    },
  },
  {
    id: 'listing-failure-dropped',
    roots: [SANDBOX],
    rule: n => {
      if (!ts.isPropertyAccessExpression(n) || n.name.text !== 'ids') return null
      const listing = unwrapExpression(n.expression).getText()
      const judged = some(
        functionAround(n) ?? n.getSourceFile(),
        x =>
          ts.isPropertyAccessExpression(x) &&
          (x.name.text === 'kind' || x.name.text === 'failure') &&
          unwrapExpression(x.expression).getText() === listing,
      )
      return judged
        ? null
        : 'takes `.ids` of a label listing that may have failed; read its `unlisted` arm'
    },
  },
  {
    id: 'popup-attach-only-warned',
    roots: WITNESS_DRAIN,
    rule: n => {
      if (ts.isCatchClause(n))
        return onlyCalls(n.block, WARNINGS) && some(n.parent.tryBlock, isPopupStep)
          ? POPUP_FIX
          : null
      const call = memberCall(n)
      const handler = call?.name === 'catch' ? rejectionHandlerOf(n) : undefined
      const fn = handler && unwrapExpression(handler)
      return fn &&
        ts.isArrowFunction(fn) &&
        onlyCalls(fn.body, WARNINGS) &&
        some(call!.receiver, isPopupStep)
        ? POPUP_FIX
        : null
    },
  },
  {
    id: 'lost-save-result',
    roots: [SERVER],
    rule: n => {
      if (!ts.isObjectLiteralExpression(n)) return null
      const lost = n.properties.some(
        p =>
          ts.isPropertyAssignment(p) &&
          propName(p) === 'saved' &&
          unwrapExpression(p.initializer).kind === ts.SyntaxKind.FalseKeyword,
      )
      const fn = lost ? functionAround(n) : null
      return fn !== null && !answersValue(fn)
        ? 'builds a `{ saved: false }` result its caller never gets; return it'
        : null
    },
  },
]
const POPUP_FIX = 'a popup that could not be armed is only warned about; record it as `unwitnessed`'

function isInCatch(n: ts.Node): boolean {
  for (let up = n.parent; up && !ts.isFunctionLike(up); up = up.parent)
    if (ts.isCatchClause(up)) return true
  return false
}
/** Whether `fn` itself (no nested function) returns a value. */
function answersValue(fn: ts.SignatureDeclaration): boolean {
  if (ts.isArrowFunction(fn) && !ts.isBlock(fn.body)) return true
  const visit = (n: ts.Node): boolean =>
    ts.forEachChild(n, c => {
      if (ts.isFunctionLike(c)) return undefined
      return (ts.isReturnStatement(c) && c.expression !== undefined) || visit(c) || undefined
    }) === true
  return visit(fn)
}

const isGapMember = (name: string): boolean =>
  name === 'unread' || name === 'truncated' || name.startsWith('unresolved')
/** Rule 14: discovery functions whose declared result carries a gap member, and every projection that leaves it out. */
function gapProjections(files: readonly string[], parse: (rel: string) => ts.SourceFile): string[] {
  const partialTypes = new Set<string>()
  const partial = new Set<string>()
  const hasGap = (members: ts.NodeArray<ts.TypeElement>): boolean =>
    members.some(m => m.name !== undefined && ts.isIdentifier(m.name) && isGapMember(m.name.text))
  const declared = files.flatMap(f => [...parse(f).statements])
  for (const s of declared) {
    if (ts.isInterfaceDeclaration(s) && hasGap(s.members)) partialTypes.add(s.name.text)
    if (ts.isTypeAliasDeclaration(s) && ts.isTypeLiteralNode(s.type) && hasGap(s.type.members))
      partialTypes.add(s.name.text)
  }
  const isPartial = (t: ts.TypeNode | undefined): boolean => {
    if (t === undefined) return false
    if (ts.isTypeLiteralNode(t)) return hasGap(t.members)
    if (!ts.isTypeReferenceNode(t) || !ts.isIdentifier(t.typeName)) return false
    if (t.typeName.text === 'Promise') return isPartial(t.typeArguments?.[0])
    return partialTypes.has(t.typeName.text)
  }
  for (const s of declared)
    if (ts.isFunctionDeclaration(s) && s.name && isPartial(s.type)) partial.add(s.name.text)
  const readsPartial = (e: ts.Expression): boolean => {
    const x = unwrapExpression(e)
    return partial.has(calleeName(ts.isAwaitExpression(x) ? unwrapExpression(x.expression) : x))
  }
  const leavesGap = (n: ts.Node): boolean => {
    if (ts.isPropertyAccessExpression(n))
      return !isGapMember(n.name.text) && readsPartial(n.expression)
    if (!ts.isVariableDeclaration(n) || !n.initializer || !ts.isObjectBindingPattern(n.name))
      return false
    const kept = n.name.elements.some(
      e => e.dotDotDotToken !== undefined || isGapMember((e.propertyName ?? e.name).getText()),
    )
    return !kept && readsPartial(n.initializer)
  }
  return files.flatMap(f => {
    const sf = parse(f)
    const out: string[] = []
    const visit = (n: ts.Node): void => {
      if (leavesGap(n))
        out.push(
          `${f}:${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}: ` +
            '[partial-read-projected] keeps one member of a partial read; carry its `unread` / `unresolved*` / `truncated` too',
        )
      ts.forEachChild(n, visit)
    }
    visit(sf)
    return out
  })
}

function violationsOf(file: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const steps = STEP_RULES.filter(r => under(file, r.roots))
  const custody = under(file, HOST_CUSTODY)
  const swallowScoped = custody || under(file, [...LAB_SENSORS, ...CONTAINER_REMOVAL])
  const witnessDrain = under(file, WITNESS_DRAIN)
  const receiptReader = under(file, RECEIPT_READERS)
  const flag = (node: ts.Node, message: string): void => {
    const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf))
    out.push(`${file}:${line + 1}: ${message}`)
  }
  const visit = (node: ts.Node, inPage: boolean): void => {
    for (const { id, rule } of steps) {
      const why = rule(node)
      if (why !== null) flag(node, `[${id}] ${why}`)
    }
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
  'src/server/verify/policy-corroboration/runner.ts': [
    'export async function argue(attorney, brief) {',
    "  try { return await attorney.argue(brief) } catch (err) { return hostReviewFaultOf('attorney', err) }",
    '}',
    'export function decode(text) {',
    "  try { return JSON.parse(text) } catch (err) { return { kind: 'decode_failed', detail: String(err) } }",
    '}',
    '',
  ].join('\n'),
  'src/server/runtime/lab/anchor.ts': [
    'export async function neighbours(run) {',
    '  try { return await run() } catch (err) {',
    "    return { permanence: 'transient', reason: 'neighbours_unread', detail: String(err) }",
    '  }',
    '}',
    "export const refused = detail => ({ permanence: 'standing', reason: 'secret_file_refused', detail })",
    '',
  ].join('\n'),
  'src/server/runtime/llm/error-body.ts': [
    'export async function read(response) {',
    "  try { return { kind: 'read', text: await response.text() } }",
    "  catch (cause) { return { kind: 'unreadable', cause } }",
    '}',
    '',
  ].join('\n'),
  'src/server/verify/coding-prove/ws-replay.ts': [
    'export async function replay(core, send): Promise<Outcome> {',
    "  try { return { kind: 'recorded', exchange: await send() } }",
    "  catch (err) { core.onCounter?.('failed'); return { kind: 'failed', code: codeOf(err) } }",
    '}',
    '',
  ].join('\n'),
  'src/server/verify/coding-prove/optional-pre-probe.ts': [
    'export async function brokerReads(deps, probe): Promise<void> {',
    '  try { deps.onCounter(`pre_probe.${await sendReads(deps, probe)}`) }',
    "  catch { deps.onCounter('pre_probe.send_failed') }",
    '}',
    '',
  ].join('\n'),
  'src/server/runtime/sandbox/worker-backend-removal.ts': [
    'export const remove = (docker, name): Promise<WorkerRemoval> =>',
    "  docker(['rm', name]).then(() => GONE, error => ({ kind: 'retained', name, error }))",
    'export async function sweep(list) {',
    '  const listing = await list()',
    "  return listing.kind === 'unlisted' ? { kind: 'unproven' } : removeAll(listing.ids)",
    '}',
    '',
  ].join('\n'),
  'src/server/boundary/browser/popup.ts': [
    'export async function attach(popup, bus) {',
    "  try { await armSession(popup, 'popup') } catch (err) { warn(err); popups.push(unwitnessed(err)) }",
    "  await session(root).then(s => armSession(s, 'page')).catch(err => warn(err))",
    '}',
    '',
  ].join('\n'),
  'src/server/verify/adjudicator/persist.ts': [
    'export function persist(sink, oracle) {',
    "  const result = { saved: false, oracle, reason: 'persist_failed' }",
    '  sink.onResult(result)',
    '  return result',
    '}',
    '',
  ].join('\n'),
  'src/server/discovery/sdl.ts': [
    'export interface SdlRead { readonly documents: readonly string[]; readonly unread: number }',
    'export function readSdl(dir: string): SdlRead { return walk(dir) }',
    'const { documents, unread } = readSdl(root)',
    'const { documents: some, ...gaps } = readSdl(root)',
    'export const missed = readSdl(root).unread',
    '',
  ].join('\n'),
}

export const invariant: RepoInvariant = {
  id: 'no-swallowed-host-failure',
  description:
    'browser, sign-in, lab-sensor, host-send and stored-receipt failures surface as typed arms (no dropped attach ' +
    'receipt, assumed binding, empty catch, bare socket teardown or skipped receipt decode)',
  check(ctx) {
    const files = ctx
      .files('src/server')
      .filter(f => f.startsWith(SERVER) && f.endsWith('.ts') && !f.startsWith(KERNEL))
    const scoped = [
      ...[...HOST_CUSTODY, ...LAB_SENSORS, ...TARGET_LOGS, ...RECEIPT_READERS],
      ...STEP_RULES.flatMap(r => r.roots).filter(root => root !== SERVER),
    ]
    const judged = files.filter(f => {
      if (under(f, scoped)) return true
      const text = ctx.read(f)
      return ['attachTo', 'bindingInstalled', 'saved: false'].some(t => text.includes(t))
    })
    return [
      ...judged.flatMap(f => violationsOf(f, ctx.sourceFile(f))),
      ...gapProjections(
        files.filter(f => f.startsWith(DISCOVERY)),
        f => ctx.sourceFile(f),
      ),
    ]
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
      'src/server/verify/policy-corroboration/planted.ts': [
        'export async function argue(attorney, brief) {',
        "  try { return await attorney.argue(brief) } catch (err) { return { kind: 'failed', detail: String(err) } }",
        '}',
        '',
      ].join('\n'),
      'src/server/runtime/lab/planted-gap.ts': [
        'export async function neighbours(run) {',
        '  try { return await run() } catch (err) {',
        "    return { reason: 'alias_ambiguous', detail: String(err) }",
        '  }',
        '}',
        '',
      ].join('\n'),
      'src/server/runtime/llm/planted-body.ts':
        "export const errText = response => response.text().catch(() => '')\n",
      'src/server/runtime/llm/planted-body-block.ts':
        "export async function read(r) { try { return await r.text() } catch { return '' } }\n",
      'src/server/verify/coding-prove/planted-send.ts': [
        'export async function replay(core, wsSend): Promise<void> {',
        '  try { await wsSend() } catch (err) { const code = codeOf(err); core.onCounter?.(`failed.${code}`) }',
        '}',
        '',
      ].join('\n'),
      'src/server/verify/coding-prove/planted-send-counted.ts': [
        'export async function replay(core, wsSend): Promise<void> {',
        "  try { await wsSend(); core.onCounter('sent') } catch { core.onCounter('failed') }",
        '}',
        '',
      ].join('\n'),
      'src/server/runtime/sandbox/planted-removal.ts': [
        'export async function remove(docker, name): Promise<void> {',
        "  const rm = () => docker(['container', 'rm', name]).then(() => true, () => false)",
        '  if (!(await rm())) await rm()',
        '}',
        '',
      ].join('\n'),
      'src/server/runtime/sandbox/planted-listing.ts':
        'export async function names(list) { const listing = await list(); return listing.ids }\n',
      'src/server/boundary/browser/planted-popup.ts': [
        'export async function attach(popup, bus) {',
        '  try { await attachCrossSiteCdpWitness(bus) } catch (err) { process.emitWarning(String(err)) }',
        '}',
        '',
      ].join('\n'),
      'src/server/boundary/browser/planted-popup-chain.ts':
        "export const attach = popup => armSession(popup, 'popup').catch(err => process.emitWarning(String(err)))\n",
      'src/server/verify/adjudicator/planted.ts': [
        'export function persist(sink, oracle) {',
        '  if (!sink) return',
        "  sink.onResult({ saved: false, oracle, reason: 'persist_failed' })",
        '}',
        '',
      ].join('\n'),
      'src/server/discovery/planted.ts': 'export const documents = readSdl(root).documents\n',
      'src/server/discovery/planted-binding.ts': 'export const { documents } = readSdl(root)\n',
    },
  },
}

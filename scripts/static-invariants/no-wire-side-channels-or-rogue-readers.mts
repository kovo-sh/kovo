/**
 * NO-WIRE-SIDE-CHANNELS-OR-ROGUE-READERS: one HTTP pipe, and every fact about a hop travels on it as an explicit field.
 *
 *   side-channel        a `WeakMap` keyed on a `URL` or on a brokered exchange / wire record. A `new URL(..)`, spread or
 *                       clone silently drops the entry (a raw request-target, a pre-redaction capture). Pass the fact as
 *                       a field or an argument beside the object;
 *   rogue-reader        a `'data'` / `'readable'` listener in the transport layers outside its registered owner. Response
 *                       bodies are read by `readWireBody` / `openPullWireReadableStream` (`egress/wire-body-reader.ts`)
 *                       alone: bodiless statuses, codings, ceilings and stream cuts have one meaning;
 *   raw-header-getter   `message.headers.x` on a Node `IncomingMessage` in the transport layers. Node folds repeated
 *                       lines and answers inherited names; read `parseRawHeadersNullProto(message.rawHeaders)`;
 *   optional-truncation an optional `bodyTruncated?:` under `boundary/`, whose absence reads as "whole". Make it required, or use the
 *                       `WireBodyCapture` / `CapturedResponseBody` unions;
 *   retired-path        a deleted dual path, or the `byteBodies` text-transport switch, is back.
 *
 * `PINS` holds the sites that predate the rule, each with an exact count (shrink-only: a site that is gone must lower or
 * drop its pin in the same diff). `no-round-side-channel-weakmap.mts` owns maps keyed on prove rounds and their records.
 *
 * Limit (syntactic, one file at a time): a map typed only through an alias of a listed type, or a message whose type is
 * neither annotated nor given by a known Node callback, is not resolved.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SERVER = 'src/server'
const BOUNDARY = `${SERVER}/boundary/`
const EGRESS = `${BOUNDARY}egress`
const TRANSPORT = `${BOUNDARY}transport`
const BROWSER = `${BOUNDARY}browser`
/** The kernel holds no wire objects, and its files are not this rule's to pin. */
const UNSCANNED = [`${SERVER}/kernel/`, `${SERVER}/proof-kernel/`] as const

type Rule = 'side-channel' | 'rogue-reader' | 'raw-header-getter' | 'optional-truncation'

const FIX: Readonly<Record<Rule, string>> = {
  'side-channel':
    'a WeakMap keyed on a URL or wire record drops its entry on a copy: pass the fact as a field or argument',
  'rogue-reader':
    'read a response body through `readWireBody` / `openPullWireReadableStream` (egress/wire-body-reader.ts)',
  'raw-header-getter':
    'read headers through `parseRawHeadersNullProto(message.rawHeaders)` (egress/gateway-headers.ts)',
  'optional-truncation':
    'an absent `bodyTruncated` reads as whole: make it required, or use WireBodyCapture / CapturedResponseBody',
}

/** Shrink-only `file -> rule -> sites` pins (target: only the owners that read raw sockets and streams). */
const PINS: Readonly<Record<string, Partial<Record<Rule, number>>>> = {
  // The two readers every response body goes through, and the decoder and SSE capture they drive.
  [`${EGRESS}/wire-body-reader.ts`]: { 'rogue-reader': 3 },
  [`${EGRESS}/gateway-headers.ts`]: { 'rogue-reader': 1 },
  [`${EGRESS}/gateway-sse.ts`]: { 'rogue-reader': 1 },
  // The loopback proxy streams bodies to Chromium and keeps none.
  [`${EGRESS}/gateway-loopback-handlers.ts`]: { 'rogue-reader': 1 },
  // Raw sockets, not HTTP bodies: tunnels, proxy handshakes, WebSocket frames, protocol sentinels.
  [`${EGRESS}/connect-tunnel-cargo.ts`]: { 'rogue-reader': 3 },
  [`${EGRESS}/lab-vendor-route.ts`]: { 'rogue-reader': 1 },
  [`${EGRESS}/plaintext-ws-tunnel-gate.ts`]: { 'rogue-reader': 2 },
  [`${EGRESS}/wire-stream.ts`]: { 'rogue-reader': 1 },
  [`${TRANSPORT}/canary-broker-internal-sentinel.ts`]: { 'rogue-reader': 1 },
  [`${TRANSPORT}/transport-websocket.ts`]: { 'rogue-reader': 1 },
  // The out-of-band listener is a server: it reads the request a target sent to it.
  [`${TRANSPORT}/canary-broker-listeners.ts`]: { 'rogue-reader': 1, 'raw-header-getter': 5 },
  // Debt: facts still bound to an exchange by identity.
  [`${BROWSER}/wire-tap-dispatch-span.ts`]: { 'side-channel': 1 },
  [`${BROWSER}/browser-session-hydration.ts`]: { 'side-channel': 2 },
  [`${SERVER}/engine/engine-contracts.ts`]: { 'side-channel': 1 },
  // Debt: injected transports may still omit the flag.
  [`${TRANSPORT}/broker-types.ts`]: { 'optional-truncation': 1 },
}

const RETIRED_FILES: readonly string[] = [
  `${SERVER}/verify/coding-prove/prove-wire-body.ts`,
  `${TRANSPORT}/broker-origin-remap.ts`,
  `${TRANSPORT}/broker-captured-body.ts`,
  `${TRANSPORT}/broker-octet-text.ts`,
  `${BROWSER}/wire-tap-raw-custody.ts`,
]
const RETIRED_SWITCH = 'byteBodies'

/** Objects of one hop: the address it is sent to and the records its wire produced. */
const WIRE_KEYS: ReadonlySet<string> = new Set([
  'URL',
  'BrokerExchangeResult',
  'BrokerWebsocketResult',
  'EngineHttpResponse',
  'IncomingMessage',
  'RawHttpResponse',
  'WireRequest',
])
const LISTEN: ReadonlySet<string> = new Set([
  'on',
  'once',
  'addListener',
  'prependListener',
  'prependOnceListener',
])
const BODY_EVENTS: ReadonlySet<string> = new Set(['data', 'readable'])
/** Node calls and events whose callback receives an `IncomingMessage`. */
const MESSAGE_CALLS: ReadonlySet<string> = new Set([
  'createServer',
  'get',
  'httpRequest',
  'httpsRequest',
  'request',
])
const MESSAGE_EVENTS: ReadonlySet<string> = new Set([
  'checkContinue',
  'connect',
  'request',
  'response',
  'upgrade',
])

interface Site {
  readonly rule: Rule
  readonly line: number
}

const inTransport = (rel: string): boolean =>
  rel.startsWith(`${EGRESS}/`) || rel.startsWith(`${TRANSPORT}/`)

const typeNameOf = (t: ts.TypeNode | undefined): string | undefined =>
  t !== undefined && ts.isTypeReferenceNode(t) ? t.typeName.getText().split('.').at(-1) : undefined

/** The key type of a `new WeakMap`: its own type argument, else the one of its declaration's annotation. */
function weakMapKey(n: ts.NewExpression): string | undefined {
  const p = n.parent
  const declared = ts.isVariableDeclaration(p) || ts.isPropertyDeclaration(p) ? p.type : undefined
  const annotated =
    declared !== undefined && ts.isTypeReferenceNode(declared)
      ? declared.typeArguments?.[0]
      : undefined
  return typeNameOf(n.typeArguments?.[0] ?? annotated)
}

const calleeNameOf = (call: ts.CallExpression): string | undefined => {
  const callee = call.expression
  if (ts.isIdentifier(callee)) return callee.text
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : undefined
}

const eventOf = (call: ts.CallExpression): string | undefined => {
  const [event] = call.arguments
  const name = calleeNameOf(call)
  return name !== undefined && LISTEN.has(name) && event && ts.isStringLiteralLike(event)
    ? event.text
    : undefined
}

/** Whether `param` is the message a Node HTTP callback receives (its first parameter). */
function isCallbackMessage(param: ts.ParameterDeclaration): boolean {
  const fn = param.parent
  if (!ts.isArrowFunction(fn) && !ts.isFunctionExpression(fn)) return false
  if (fn.parameters[0] !== param || !ts.isCallExpression(fn.parent)) return false
  const event = eventOf(fn.parent)
  if (event !== undefined) return MESSAGE_EVENTS.has(event)
  const callee = calleeNameOf(fn.parent)
  return callee !== undefined && MESSAGE_CALLS.has(callee)
}

/** Whether `name`, read at `from`, is a Node `IncomingMessage`: the nearest declaration in scope decides. */
function isMessage(name: ts.Identifier): boolean {
  for (let p: ts.Node | undefined = name.parent; p !== undefined; p = p.parent) {
    if (ts.isFunctionLike(p)) {
      const param = p.parameters.find(x => ts.isIdentifier(x.name) && x.name.text === name.text)
      if (param !== undefined)
        return param.type === undefined
          ? isCallbackMessage(param)
          : typeNameOf(param.type) === 'IncomingMessage'
    }
    if (!ts.isBlock(p) && !ts.isSourceFile(p)) continue
    for (const s of p.statements) {
      if (!ts.isVariableStatement(s)) continue
      const local = s.declarationList.declarations.find(
        d => ts.isIdentifier(d.name) && d.name.text === name.text,
      )
      if (local !== undefined) return typeNameOf(local.type) === 'IncomingMessage'
    }
  }
  return false
}

/** `message.headers.x` / `message.headers['x']`, optional chains included. */
function readsMessageHeader(n: ts.Node): boolean {
  if (!ts.isPropertyAccessExpression(n) && !ts.isElementAccessExpression(n)) return false
  const bag = n.expression
  return (
    ts.isPropertyAccessExpression(bag) &&
    bag.name.text === 'headers' &&
    ts.isIdentifier(bag.expression) &&
    isMessage(bag.expression)
  )
}

function sitesOf(rel: string, sf: ts.SourceFile): Site[] {
  const out: Site[] = []
  const transport = inTransport(rel)
  const add = (rule: Rule, n: ts.Node): void => {
    out.push({ rule, line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1 })
  }
  const visit = (n: ts.Node): void => {
    if (ts.isNewExpression(n) && n.expression.getText(sf) === 'WeakMap') {
      const key = weakMapKey(n)
      if (key !== undefined && WIRE_KEYS.has(key)) add('side-channel', n)
    }
    if (transport && ts.isCallExpression(n) && BODY_EVENTS.has(eventOf(n) ?? ''))
      add('rogue-reader', n)
    if (transport && readsMessageHeader(n)) add('raw-header-getter', n)
    if (
      rel.startsWith(BOUNDARY) &&
      (ts.isPropertySignature(n) || ts.isParameter(n) || ts.isPropertyDeclaration(n)) &&
      n.questionToken !== undefined &&
      n.name.getText(sf) === 'bodyTruncated'
    )
      add('optional-truncation', n)
    n.forEachChild(visit)
  }
  visit(sf)
  return out
}

/** Text a file needs before it is worth parsing; a pinned file always is, so a pin whose sites left it reads stale. */
const mayHoldSite = (rel: string, text: string): boolean =>
  rel in PINS || text.includes('WeakMap') || text.includes('bodyTruncated?') || inTransport(rel)

function checkSites(rel: string, sites: readonly Site[]): string[] {
  const out: string[] = []
  for (const rule of Object.keys(FIX) as Rule[]) {
    const found = sites.filter(s => s.rule === rule)
    const allowed = PINS[rel]?.[rule] ?? 0
    if (found.length > allowed)
      out.push(
        `${rel}:${found.map(s => s.line).join(',')} [${rule}] ${found.length} site(s), ${allowed} pinned: ${FIX[rule]}`,
      )
    if (found.length < allowed)
      out.push(
        `stale pin: ${rel} [${rule}] has ${found.length} site(s), ${allowed} pinned: lower PINS (shrink-only)`,
      )
  }
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out = RETIRED_FILES.filter(rel => ctx.exists(rel)).map(
    rel => `${rel}: [retired-path] this dual path was deleted; extend the one wire pipe instead`,
  )
  const unseen = new Set(Object.keys(PINS))
  for (const rel of ctx.files(SERVER)) {
    if (!rel.endsWith('.ts') || UNSCANNED.some(dir => rel.startsWith(dir))) continue
    const text = ctx.read(rel)
    if (text.includes(RETIRED_SWITCH))
      out.push(
        `${rel}: [retired-path] \`${RETIRED_SWITCH}\` is gone: every prove transport carries raw bytes`,
      )
    unseen.delete(rel)
    if (mayHoldSite(rel, text)) out.push(...checkSites(rel, sitesOf(rel, ctx.sourceFile(rel))))
  }
  for (const rel of unseen) out.push(`stale pin: ${rel} no longer exists: drop it from PINS`)
  return out
}

/** One pinned site of each rule, in the form the scanner counts. */
const PINNED_SITE: Readonly<Record<Rule, (i: number) => string>> = {
  'side-channel': i => `const m${i} = new WeakMap<BrokerExchangeResult, string>()\n`,
  'rogue-reader': i => `socket${i}.on('data', feed)\n`,
  'raw-header-getter': i => `const h${i} = (req: IncomingMessage) => req.headers.host\n`,
  'optional-truncation': i => `interface R${i} { bodyTruncated?: boolean }\n`,
}

const CLEAN = {
  ...Object.fromEntries(
    Object.entries(PINS).map(([rel, rules]) => [
      rel,
      (Object.entries(rules) as [Rule, number][])
        .flatMap(([rule, n]) => Array.from({ length: n }, (_, i) => PINNED_SITE[rule](i)))
        .join(''),
    ]),
  ),
  // Kept shapes: a map keyed on a run-scoped object, a null-prototype header read and a required cut flag.
  [`${TRANSPORT}/kept.ts`]:
    'const BY_GRANT = new WeakMap<Grant, string>()\n' +
    "const host = (res: IncomingMessage) => parseRawHeadersNullProto(res.rawHeaders)['host']\n" +
    'const location = (response: RawHttpResponse) => response.headers.location\n' +
    'interface Capture { readonly body: string; readonly bodyTruncated: boolean }\n',
}

export const invariant: RepoInvariant = {
  id: 'no-wire-side-channels-or-rogue-readers',
  description:
    'no WeakMap keyed on a URL or wire record, second response-body reader, raw header getter or optional cut flag',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [`${EGRESS}/fresh.ts`]:
        'const RAW_PATH = new WeakMap<URL, string>()\n' +
        "httpRequest(options, res => { res.on('data', keep); return res.headers['set-cookie'] })\n" +
        'interface Capture { bodyTruncated?: boolean }\n',
    },
  },
}

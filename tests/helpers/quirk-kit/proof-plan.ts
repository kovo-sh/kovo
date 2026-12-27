/**
 * Typed proof plans for TP substrates (C103 M3): a `ProofStep[]` discriminated union and the ONE pure compiler
 * `compileProofScript` that renders it to the `ProofScriptInput` the prove host runs. Plans replace hand-concatenated
 * script strings: every route segment, header, and field is a closed `neutral-tokens.ts` token, every binding is
 * declared before use with a checked kind, and every ill-formed plan fails closed with a thrown error (never a
 * silently dropped step). Output is a deterministic function of `(plan, wire)`: same input, byte-identical script.
 *
 * The emitted script speaks the universal SDK only (DJBLH W0-E): every request is `kovo.user(id).fetch(url, init)`,
 * and the plan's arm-tagged requests are the phase blocks `kovo.setup` / `kovo.control` / `kovo.probe`. A `before` and an
 * `after` arm are ONE readback the host runs on both sides of the probe (`{ observe }`), so the two must be the same
 * request; a lone `before` is a recorded read bound as `beforeRead`.
 */
import type { ProofScriptInput } from '../../../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveOobCarrier } from '../../../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  NEUTRAL_GRAPHQL_DOCUMENTS,
  NEUTRAL_RPC_METHODS,
  type NeutralField,
  type NeutralGraphqlDocument,
  type NeutralHeader,
  type NeutralPersona,
  type NeutralSegment,
} from './neutral-tokens.ts'

// ---- bindings ---------------------------------------------------------------------------------------------------------

/** A script-local identifier declared by exactly one step (`bindingName` validates the identifier shape). */
export type BindingName = string & { readonly __brand: 'ProofPlanBindingName' }

const IDENTIFIER = /^[a-z][A-Za-z0-9]*$/
const RESERVED = new Set(['kovo', 'await', 'const', 'let', 'var', 'new', 'this', 'return'])

export function bindingName(name: string): BindingName {
  if (!IDENTIFIER.test(name) || RESERVED.has(name))
    throw new Error(`proof-plan: invalid binding name ${JSON.stringify(name)}`)
  return name as BindingName
}

// ---- mints ------------------------------------------------------------------------------------------------------------

export type BooleanPairStyle = 'numeric' | 'single_quote' | 'double_quote'

export type MintSpec =
  | { readonly kind: 'victimCanary' }
  | { readonly kind: 'mutationCanary' }
  | { readonly kind: 'redirectCanary' }
  | { readonly kind: 'browserExecNonce' }
  | { readonly kind: 'oobCanary'; readonly carrier: ProveOobCarrier }
  | { readonly kind: 'booleanPair'; readonly baseValue: string; readonly style: BooleanPairStyle }
  | { readonly kind: 'mathChallenge'; readonly openDelim: string; readonly closeDelim: string }

/** Structured mint results and the members a plan may read off them. */
const MINT_FIELDS = {
  booleanPair: ['base', 'trueArm', 'falseArm'],
  mathChallenge: ['benign', 'expr'],
} as const
type StructuredMint = keyof typeof MINT_FIELDS
export type MintField = (typeof MINT_FIELDS)[StructuredMint][number]

// ---- expressions ------------------------------------------------------------------------------------------------------

/** Where the script reads a scalar from a recorded response (`await res.json()`, `Location`, `await res.text()`). */
export type AdoptSource =
  | { readonly from: 'body'; readonly pointer: string }
  | { readonly from: 'location'; readonly pathIndex: number }
  | { readonly from: 'location_query'; readonly field: NeutralField }
  | { readonly from: 'text'; readonly open: string; readonly until: string }

export type Expr =
  | { readonly kind: 'lit'; readonly value: string | number | boolean }
  /** A scalar binding: a handle-valued mint or a `capture`d scalar. */
  | { readonly kind: 'ref'; readonly name: BindingName }
  | { readonly kind: 'mintField'; readonly name: BindingName; readonly field: MintField }
  | { readonly kind: 'adopt'; readonly of: BindingName; readonly source: AdoptSource }
  | { readonly kind: 'origin' }
  | { readonly kind: 'concat'; readonly parts: readonly Expr[] }

export type FieldPair = readonly [NeutralField, Expr]

/** A route segment is a closed token or a dynamic expression (an id). */
export type RoutePart = NeutralSegment | Expr

export interface ProofUrl {
  readonly route: readonly RoutePart[]
  readonly query: readonly FieldPair[]
}

export type ProofBody =
  | { readonly kind: 'none' }
  /** Encoded per `WireSelection.bodyCodec` (JSON object, urlencoded form, or RFC 2046 multipart parts). */
  | { readonly kind: 'fields'; readonly fields: readonly FieldPair[] }
  /** Always a JSON `{ query, variables }` envelope over a closed operation document. */
  | {
      readonly kind: 'graphql'
      readonly document: NeutralGraphqlDocument
      readonly variables: readonly FieldPair[]
    }
  /** Always a JSON-RPC 2.0 batch: the record read (call id 1) beside an unrelated public notice call (id 2). */
  | { readonly kind: 'rpc_batch'; readonly params: readonly FieldPair[] }

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

/** The proof phase a request fills (`null` = an unmarked exchange). */
export type ProveArmKey = 'setup' | 'control' | 'before' | 'probe' | 'after'

/** Host order of the arms: a plan sends them in this order (`setup < control < before < probe < after`). */
const ARM_ORDER: readonly ProveArmKey[] = ['setup', 'control', 'before', 'probe', 'after']

export interface HttpRequest {
  readonly persona: NeutralPersona
  readonly method: HttpMethod
  readonly url: ProofUrl
  readonly body: ProofBody
  readonly headers: readonly (readonly [NeutralHeader, Expr])[]
  readonly arm: ProveArmKey | null
  /** `omit`: sent exactly as written (no host anti-forgery binding); `auto`: the host default. */
  readonly csrf: 'auto' | 'omit'
}

// ---- steps ------------------------------------------------------------------------------------------------------------

export type ProofStep =
  | { readonly kind: 'mint'; readonly bind: BindingName; readonly mint: MintSpec }
  | { readonly kind: 'http'; readonly bind: BindingName | null; readonly request: HttpRequest }
  /** Cleanup request run after both rounds (`afterEach`). */
  | { readonly kind: 'defer'; readonly request: HttpRequest }
  /** Binds a scalar (an adopted id / token) so later steps and deferred closures reuse one value. */
  | { readonly kind: 'capture'; readonly bind: BindingName; readonly value: Expr }

// ---- wire selection ---------------------------------------------------------------------------------------------------

/** The wire-shape knobs one compilation selects; `oracle` is the only member without a declared default. */
export interface WireSelection {
  readonly oracle: string
  readonly mode: string | null
  /** How `fields` bodies are encoded. */
  readonly bodyCodec: 'json' | 'form' | 'multipart'
  /** `option`: a `query: {...}` request option (host-encoded); `inline`: encoded into the URL string. */
  readonly queryCarrier: 'option' | 'inline'
}

export const DEFAULT_WIRE: Omit<WireSelection, 'oracle'> = {
  mode: null,
  bodyCodec: 'json',
  queryCarrier: 'option',
}

// ---- compiler ---------------------------------------------------------------------------------------------------------

type BindingKind =
  | { readonly kind: 'handle' }
  | { readonly kind: 'structured'; readonly mint: StructuredMint }
  | { readonly kind: 'response' }
  | { readonly kind: 'scalar' }

interface Scope {
  readonly bindings: ReadonlyMap<BindingName, BindingKind>
}

const str = (v: string): string => `'${JSON.stringify(v).slice(1, -1).replace(/'/g, "\\'")}'`
const key = (k: string): string => (IDENTIFIER.test(k) ? k : str(k))

function lookup(scope: Scope, name: BindingName): BindingKind {
  const b = scope.bindings.get(name)
  if (b === undefined) throw new Error(`proof-plan: unbound ${name}`)
  return b
}

function compileExpr(e: Expr, scope: Scope): string {
  switch (e.kind) {
    case 'lit':
      return typeof e.value === 'string' ? str(e.value) : String(e.value)
    case 'ref': {
      const b = lookup(scope, e.name)
      if (b.kind === 'structured' || b.kind === 'response')
        throw new Error(`proof-plan: ${e.name} is ${b.kind}, not a scalar`)
      return e.name
    }
    case 'mintField': {
      const b = lookup(scope, e.name)
      const fields: readonly string[] = b.kind === 'structured' ? MINT_FIELDS[b.mint] : []
      if (!fields.includes(e.field))
        throw new Error(`proof-plan: ${e.name} has no field ${e.field}`)
      return `${e.name}.${e.field}`
    }
    case 'adopt': {
      if (lookup(scope, e.of).kind !== 'response')
        throw new Error(`proof-plan: adopt source ${e.of} is not a response`)
      return compileAdoptSource(e.of, e.source)
    }
    case 'origin':
      return 'kovo.origin'
    case 'concat':
      if (e.parts.length < 2) throw new Error('proof-plan: concat needs >= 2 parts')
      return `(${e.parts.map(p => compileExpr(p, scope)).join(' + ')})`
    default:
      return assertNever(e)
  }
}

function compileAdoptSource(of: BindingName, s: AdoptSource): string {
  switch (s.from) {
    case 'body': {
      const segs = s.pointer.split('/').slice(1)
      return `(await ${of}.json())${segs.map(seg => `[${str(seg)}]`).join('')}`
    }
    case 'location':
      if (!Number.isInteger(s.pathIndex) || s.pathIndex < 0)
        throw new Error(`proof-plan: bad location path index ${s.pathIndex}`)
      return `decodeURIComponent(new URL(${of}.headers.get('location'), kovo.origin).pathname.split('/').filter(Boolean)[${s.pathIndex}])`
    case 'location_query':
      return `new URL(${of}.headers.get('location'), kovo.origin).searchParams.get(${str(s.field)})`
    case 'text':
      return `(await ${of}.text()).split(${str(s.open)})[1].split(${str(s.until)})[0].trim()`
    default:
      return assertNever(s)
  }
}

function assertDistinct(fields: readonly FieldPair[]): void {
  const seen = new Set<string>()
  for (const [k] of fields) {
    if (seen.has(k)) throw new Error(`proof-plan: duplicate field ${k}`)
    seen.add(k)
  }
}

function compileFields(fields: readonly FieldPair[], scope: Scope): string {
  assertDistinct(fields)
  return `{ ${fields.map(([k, v]) => `${key(k)}: ${compileExpr(v, scope)}`).join(', ')} }`
}

/** In-memory text parts in field order; a part value is text, so a number or boolean literal is spelled as a string. */
function compileParts(fields: readonly FieldPair[], scope: Scope): string {
  assertDistinct(fields)
  if (fields.length === 0) throw new Error('proof-plan: multipart body without parts')
  const parts = fields.map(([k, v]) => {
    const value = v.kind === 'lit' ? str(String(v.value)) : compileExpr(v, scope)
    return `{ name: ${str(k)}, value: ${value} }`
  })
  return `[${parts.join(', ')}]`
}

/** The `fields` body as the request option its codec names. */
function compileBodyFields(
  codec: WireSelection['bodyCodec'],
  fields: readonly FieldPair[],
  scope: Scope,
): string {
  switch (codec) {
    case 'json':
    case 'form':
      return `${codec}: ${compileFields(fields, scope)}`
    case 'multipart':
      return `multipart: ${compileParts(fields, scope)}`
    default:
      return assertNever(codec)
  }
}

/** The URL expression; `inline` query pairs are appended URL-encoded (the option form is in `compileRequestOptions`). */
function compilePath(url: ProofUrl, scope: Scope, inlineQuery: boolean): string {
  if (url.route.length === 0) throw new Error('proof-plan: empty route')
  const pieces: string[] = []
  let literal = ''
  for (const part of url.route) {
    if (typeof part === 'string') {
      literal += `/${part}`
      continue
    }
    pieces.push(str(`${literal}/`), compileExpr(part, scope))
    literal = ''
  }
  if (inlineQuery)
    url.query.forEach(([k, v], i) => {
      pieces.push(
        str(`${literal}${i === 0 ? '?' : '&'}${k}=`),
        `encodeURIComponent(${compileExpr(v, scope)})`,
      )
      literal = ''
    })
  if (literal !== '') pieces.push(str(literal))
  return pieces.join(' + ')
}

/** The Fetch `init` of one request: `method` plus the host's brokered `query` / `json` / `form` / `multipart` / `csrf` options. */
function compileInit(r: HttpRequest, wire: WireSelection, scope: Scope): string {
  const opts = [`method: ${str(r.method)}`]
  if (wire.queryCarrier === 'option' && r.url.query.length > 0)
    opts.push(`query: ${compileFields(r.url.query, scope)}`)
  switch (r.body.kind) {
    case 'none':
      break
    case 'fields':
      opts.push(compileBodyFields(wire.bodyCodec, r.body.fields, scope))
      break
    case 'graphql':
      opts.push(
        `json: { query: ${str(NEUTRAL_GRAPHQL_DOCUMENTS[r.body.document])}, ` +
          `variables: ${compileFields(r.body.variables, scope)} }`,
      )
      break
    case 'rpc_batch':
      opts.push(
        `json: [{ jsonrpc: '2.0', id: 1, method: ${str(NEUTRAL_RPC_METHODS.read)}, ` +
          `params: ${compileFields(r.body.params, scope)} }, ` +
          `{ jsonrpc: '2.0', id: 2, method: ${str(NEUTRAL_RPC_METHODS.notice)}, params: {} }]`,
      )
      break
    default:
      return assertNever(r.body)
  }
  if (r.body.kind !== 'none' && (r.method === 'GET' || r.method === 'DELETE'))
    throw new Error(`proof-plan: ${r.method} request with a body`)
  if (r.headers.length > 0) {
    const names = r.headers.map(([h]) => h)
    if (new Set(names).size !== names.length) throw new Error('proof-plan: duplicate header')
    opts.push(
      `headers: { ${r.headers.map(([h, v]) => `${key(h)}: ${compileExpr(v, scope)}`).join(', ')} }`,
    )
  }
  if (r.csrf === 'omit') opts.push("csrf: 'omit'")
  return `{ ${opts.join(', ')} }`
}

/** `kovo.user(id).fetch(url, init)`: the request as its persona (an `inline` query rides the URL string). */
const fetchCall = (r: HttpRequest, wire: WireSelection, scope: Scope): string =>
  `kovo.user(${str(r.persona)}).fetch(${compilePath(r.url, scope, wire.queryCarrier === 'inline')}, ` +
  `${compileInit(r, wire, scope)})`

function declare(
  bindings: Map<BindingName, BindingKind>,
  name: BindingName,
  kind: BindingKind,
): void {
  if (bindings.has(name)) throw new Error(`proof-plan: ${name} bound twice`)
  bindings.set(name, kind)
}

const mintKind = (m: MintSpec): BindingKind => {
  switch (m.kind) {
    case 'booleanPair':
    case 'mathChallenge':
      return { kind: 'structured', mint: m.kind }
    case 'victimCanary':
    case 'mutationCanary':
    case 'redirectCanary':
    case 'browserExecNonce':
    case 'oobCanary':
      return { kind: 'handle' }
    default:
      return assertNever(m)
  }
}

function compileMint(m: MintSpec): string {
  switch (m.kind) {
    case 'victimCanary':
    case 'mutationCanary':
    case 'redirectCanary':
    case 'browserExecNonce':
      return `kovo.mint(${str(m.kind)})`
    case 'oobCanary':
      return `kovo.mint('oobCanary', { carrier: ${str(m.carrier)} })`
    case 'booleanPair':
      return `kovo.mint('booleanPair', { baseValue: ${str(m.baseValue)}, style: ${str(m.style)} })`
    case 'mathChallenge':
      return (
        `kovo.mint('mathChallenge', { openDelim: ${str(m.openDelim)}, ` +
        `closeDelim: ${str(m.closeDelim)} })`
      )
    default:
      return assertNever(m)
  }
}

/** A step outside the proof phases: a mint, an unmarked request, a cleanup, or a captured scalar. */
function compileStep(
  step: ProofStep,
  wire: WireSelection,
  bindings: Map<BindingName, BindingKind>,
): string {
  const scope: Scope = { bindings }
  switch (step.kind) {
    case 'mint': {
      const line = `const ${step.bind} = ${compileMint(step.mint)};`
      declare(bindings, step.bind, mintKind(step.mint))
      return line
    }
    case 'http': {
      if (step.request.arm !== null)
        throw new Error(`proof-plan: ${step.request.arm} arm outside its proof phase`)
      const call = `await ${fetchCall(step.request, wire, scope)};`
      if (step.bind === null) return call
      declare(bindings, step.bind, { kind: 'response' })
      return `const ${step.bind} = ${call}`
    }
    case 'defer':
      if (step.request.arm !== null)
        throw new Error(`proof-plan: deferred cleanup marked as the ${step.request.arm} arm`)
      return `afterEach(() => ${fetchCall(step.request, wire, scope)});`
    case 'capture': {
      const line = `const ${step.bind} = ${compileExpr(step.value, scope)};`
      declare(bindings, step.bind, { kind: 'scalar' })
      return line
    }
    default:
      return assertNever(step)
  }
}

type HttpStep = Extract<ProofStep, { readonly kind: 'http' }>
type MarkedStep = HttpStep & { readonly request: { readonly arm: ProveArmKey } }

const markedArm = (step: ProofStep | undefined): ProveArmKey | null =>
  step?.kind === 'http' ? step.request.arm : null

/** The plan's `after` readback when `before` is the same unbound request: `kovo.probe` then observes it on both sides. */
const observesBothSides = (plan: readonly ProofStep[], before: MarkedStep): boolean => {
  const requestOf = (s: HttpStep): string => JSON.stringify({ ...s.request, arm: null })
  const after = plan.find((s): s is HttpStep => markedArm(s) === 'after')
  return after !== undefined && before.bind === null && requestOf(after) === requestOf(before)
}

/**
 * The plan's ONE `kovo.probe` call at its probe step: the probe and the `observe` readback (the `after` arm directly
 * following it) are thunks the host runs. Bound probe / after responses are destructured off the call's result.
 */
function compileProbe(
  probe: HttpStep,
  after: HttpStep | null,
  wire: WireSelection,
  bindings: Map<BindingName, BindingKind>,
): string {
  const scope: Scope = { bindings }
  const thunk = (s: HttpStep): string => `() => ${fetchCall(s.request, wire, scope)}`
  const observe = after === null ? '' : `, { observe: ${thunk(after)} }`
  const call = `await kovo.probe(${thunk(probe)}${observe});`
  const bound = [
    ...(probe.bind === null ? [] : [`probe: ${probe.bind}`]),
    ...(after === null || after.bind === null ? [] : [`after: ${after.bind}`]),
  ]
  for (const step of after === null ? [probe] : [probe, after])
    if (step.bind !== null) declare(bindings, step.bind, { kind: 'response' })
  return bound.length === 0 ? call : `const { ${bound.join(', ')} } = ${call}`
}

/**
 * Compile a plan to the prove host's input. Pure and deterministic; throws on any ill-formed plan (unbound or
 * re-bound names, kind-mismatched references, bodies on GET/DELETE, an arm marked twice or out of host order, an
 * `after` arm not sent right after the probe or not repeating the `before` one, no probe, an empty plan) so a broken
 * scenario never reaches the kernel as a silently different proof.
 */
export function compileProofScript(
  plan: readonly ProofStep[],
  wire: Partial<WireSelection> & Pick<WireSelection, 'oracle'>,
): ProofScriptInput {
  if (plan.length === 0) throw new Error('proof-plan: empty plan')
  if (wire.oracle === '') throw new Error('proof-plan: empty oracle')
  const resolved: WireSelection = { ...DEFAULT_WIRE, ...wire }
  const bindings = new Map<BindingName, BindingKind>()
  let observed = false
  const lines: string[] = []
  let lastArm = -1
  let proved = false
  for (let i = 0; i < plan.length; i++) {
    const step = plan[i]!
    const arm = markedArm(step)
    if (arm === null) {
      lines.push(compileStep(step, resolved, bindings))
      continue
    }
    const marked = step as MarkedStep
    const at = ARM_ORDER.indexOf(arm)
    if (proved || at <= lastArm)
      throw new Error(`proof-plan: ${arm} arm marked twice or out of host order`)
    lastArm = at
    if (arm === 'after') throw new Error('proof-plan: after arm not sent right after the probe')
    if (arm !== 'probe') {
      if (arm === 'before' && observesBothSides(plan, marked)) {
        observed = true
        continue
      }
      const name = marked.bind ?? `_${arm}`
      const sent = fetchCall(marked.request, resolved, { bindings })
      if (arm === 'before')
        lines.push(`const ${name} = await ${sent};`, `kovo.bind({ beforeRead: ${name} });`)
      else lines.push(`const ${name} = await kovo.${arm}(() => ${sent});`)
      if (marked.bind !== null) declare(bindings, marked.bind, { kind: 'response' })
      continue
    }
    const next = plan[i + 1]
    const after = markedArm(next) === 'after' ? (next as MarkedStep) : null
    if ((after !== null) !== observed)
      throw new Error(
        'proof-plan: the after arm must repeat the unbound before arm (kovo.probe observes one read)',
      )
    if (after !== null) i++
    lines.push(compileProbe(marked, after, resolved, bindings))
    proved = true
  }
  if (!proved) throw new Error('proof-plan: no probe arm (kovo.probe needs one)')
  return {
    oracle: resolved.oracle,
    script: `${lines.join('\n')}\n`,
    ...(resolved.mode === null ? {} : { mode: resolved.mode }),
  }
}

function assertNever(x: never): never {
  throw new Error(`proof-plan: unhandled ${JSON.stringify(x)}`)
}

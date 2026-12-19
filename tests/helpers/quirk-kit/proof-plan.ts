/**
 * Typed proof plans for TP substrates (C103 M3): a `ProofStep[]` discriminated union and the ONE pure compiler
 * `compileProofScript` that renders it to the `ProofScriptInput` the prove host runs. Plans replace hand-concatenated
 * script strings: every route segment, header, and field is a closed `neutral-tokens.ts` token, every binding is
 * declared before use with a checked kind, and every ill-formed plan fails closed with a thrown error (never a
 * silently dropped step). Output is a deterministic function of `(plan, wire)`: same input, byte-identical script.
 */
import type { ProofScriptInput } from '../../../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveOobCarrier } from '../../../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  NEUTRAL_GRAPHQL_DOCUMENTS,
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
const RESERVED = new Set(['kovo', 'p', 'await', 'const', 'let', 'var', 'new', 'this', 'return'])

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
  | { readonly from: 'text'; readonly open: string; readonly until: string }

export type Expr =
  | { readonly kind: 'lit'; readonly value: string | number | boolean }
  /** A scalar binding: a handle-valued mint or a `capture`d scalar. */
  | { readonly kind: 'ref'; readonly name: BindingName }
  | { readonly kind: 'mintField'; readonly name: BindingName; readonly field: MintField }
  | { readonly kind: 'adopt'; readonly of: BindingName; readonly source: AdoptSource }
  | { readonly kind: 'origin' }
  | { readonly kind: 'concat'; readonly parts: readonly Expr[] }
  /** The fresh-state value inside a `burst` request (the race's per-twin `mutationCanary`). */
  | { readonly kind: 'param' }

export type FieldPair = readonly [NeutralField, Expr]

/** A route segment is a closed token or a dynamic expression (an id). */
export type RoutePart = NeutralSegment | Expr

export interface ProofUrl {
  readonly route: readonly RoutePart[]
  readonly query: readonly FieldPair[]
}

export type ProofBody =
  | { readonly kind: 'none' }
  /** Encoded per `WireSelection.bodyCodec` (JSON object or urlencoded form). */
  | { readonly kind: 'fields'; readonly fields: readonly FieldPair[] }
  /** Always a JSON `{ query, variables }` envelope over a closed operation document. */
  | {
      readonly kind: 'graphql'
      readonly document: NeutralGraphqlDocument
      readonly variables: readonly FieldPair[]
    }

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

/** Closed settlement role tags the TP plans use (`null` = untagged exchange). */
export type ExchangeRole =
  | 'victimSetup'
  | 'probe'
  | 'control'
  | 'variant'
  | 'baseline'
  | 'trueArm'
  | 'falseArm'
  | 'benignControl'
  | 'beforeRead'
  | 'afterRead'
  | 'unauthControl'
  | 'freshState'
  | 'serial'
  | 'parallel'

export interface HttpRequest {
  readonly persona: NeutralPersona
  readonly method: HttpMethod
  readonly url: ProofUrl
  readonly body: ProofBody
  readonly headers: readonly (readonly [NeutralHeader, Expr])[]
  readonly role: ExchangeRole | null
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
  | {
      readonly kind: 'bind'
      readonly params: readonly (readonly ['statePath' | 'effect', string])[]
    }
  | {
      readonly kind: 'browser'
      readonly bind: BindingName | null
      readonly persona: NeutralPersona
      readonly url: ProofUrl
      readonly nonce: BindingName
      readonly role: 'probe' | 'control'
    }
  /** Serial-twin race: fresh state, observe, `n` sends of `request` (serial twin, then one `kovo.sync` parallel twin). */
  | {
      readonly kind: 'burst'
      readonly n: number
      readonly fresh: HttpRequest
      readonly observe: HttpRequest
      readonly request: HttpRequest
    }

// ---- wire selection ---------------------------------------------------------------------------------------------------

/** The wire-shape knobs one compilation selects; `oracle` is the only member without a declared default. */
export interface WireSelection {
  readonly oracle: string
  readonly mode: string | null
  /** How `fields` bodies are encoded. */
  readonly bodyCodec: 'json' | 'form'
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
  | { readonly kind: 'nonce' }
  | { readonly kind: 'response' }
  | { readonly kind: 'scalar' }

interface Scope {
  readonly bindings: ReadonlyMap<BindingName, BindingKind>
  /** Inside a `burst` request: `{ kind: 'param' }` resolves to the arrow parameter. */
  readonly inBurst: boolean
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
    case 'param':
      if (!scope.inBurst) throw new Error('proof-plan: param outside a burst request')
      return 'p'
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
    case 'text':
      return `(await ${of}.text()).split(${str(s.open)})[1].split(${str(s.until)})[0].trim()`
    default:
      return assertNever(s)
  }
}

function compileFields(fields: readonly FieldPair[], scope: Scope): string {
  const seen = new Set<string>()
  const parts = fields.map(([k, v]) => {
    if (seen.has(k)) throw new Error(`proof-plan: duplicate field ${k}`)
    seen.add(k)
    return `${key(k)}: ${compileExpr(v, scope)}`
  })
  return `{ ${parts.join(', ')} }`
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

function compileRequestOptions(r: HttpRequest, wire: WireSelection, scope: Scope): string[] {
  const inline = wire.queryCarrier === 'inline'
  const opts = [`method: ${str(r.method)}`, `url: ${compilePath(r.url, scope, inline)}`]
  if (!inline && r.url.query.length > 0) opts.push(`query: ${compileFields(r.url.query, scope)}`)
  switch (r.body.kind) {
    case 'none':
      break
    case 'fields':
      opts.push(`${wire.bodyCodec}: ${compileFields(r.body.fields, scope)}`)
      break
    case 'graphql':
      opts.push(
        `json: { query: ${str(NEUTRAL_GRAPHQL_DOCUMENTS[r.body.document])}, ` +
          `variables: ${compileFields(r.body.variables, scope)} }`,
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
  return opts
}

const httpCall = (r: HttpRequest, wire: WireSelection, scope: Scope): string =>
  `kovo.http(${str(r.persona)}, { ${compileRequestOptions(r, wire, scope).join(', ')} })`

/** The awaited response of one request filling its slot: `probe` is a `kovo.diff` probe arm, any other a `kovo.bind`. */
function slottedHttp(r: HttpRequest, wire: WireSelection, scope: Scope): string {
  const call = httpCall(r, wire, scope)
  if (r.role === null) return `await ${call}`
  if (r.role === 'probe') return `(await kovo.diff({ probe: () => ${call} })).probe`
  return `await ${call}.then(res => (kovo.bind({ ${r.role}: res }), res))`
}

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
    case 'browserExecNonce':
      return { kind: 'nonce' }
    case 'victimCanary':
    case 'mutationCanary':
    case 'redirectCanary':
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

function compileStep(
  step: ProofStep,
  wire: WireSelection,
  bindings: Map<BindingName, BindingKind>,
): string {
  const scope: Scope = { bindings, inBurst: false }
  switch (step.kind) {
    case 'mint': {
      const line = `const ${step.bind} = ${compileMint(step.mint)};`
      declare(bindings, step.bind, mintKind(step.mint))
      return line
    }
    case 'http': {
      const call = `${slottedHttp(step.request, wire, scope)};`
      if (step.bind === null) return call
      declare(bindings, step.bind, { kind: 'response' })
      return `const ${step.bind} = ${call}`
    }
    case 'defer':
      return `afterEach(() => ${httpCall(step.request, wire, scope)});`
    case 'capture': {
      const line = `const ${step.bind} = ${compileExpr(step.value, scope)};`
      declare(bindings, step.bind, { kind: 'scalar' })
      return line
    }
    case 'bind': {
      if (step.params.length === 0) throw new Error('proof-plan: empty bind')
      const params = step.params.map(([k, v]) => `${k}: ${str(v)}`)
      if (new Set(step.params.map(([k]) => k)).size !== params.length)
        throw new Error('proof-plan: duplicate bind param')
      return `kovo.bind({ params: { ${params.join(', ')} } });`
    }
    case 'browser': {
      if (lookup(scope, step.nonce).kind !== 'nonce')
        throw new Error(`proof-plan: ${step.nonce} is not a browserExecNonce mint`)
      const call =
        `await kovo.browser.visit(${str(step.persona)}, ${compilePath(step.url, scope, true)}, ` +
        `{ attestationNonce: ${step.nonce}, role: ${str(step.role)} });`
      if (step.bind === null) return call
      declare(bindings, step.bind, { kind: 'response' })
      return `const ${step.bind} = ${call}`
    }
    case 'burst': {
      if (!Number.isInteger(step.n) || step.n < 2)
        throw new Error(`proof-plan: burst n=${step.n} < 2`)
      const inner: Scope = { bindings, inBurst: true }
      const at = (r: HttpRequest) => httpCall({ ...r, role: null }, wire, inner)
      const bind = (slot: ExchangeRole, r: HttpRequest) => `kovo.bind({ ${slot}: await ${at(r)} });`
      // Serial twin first: a released barrier arm is never replayed serially afterwards.
      const twin = (cadence: 'serial' | 'parallel') => [
        '{',
        "  const p = kovo.mint('mutationCanary');",
        `  ${bind('freshState', step.fresh)}`,
        `  ${bind('beforeRead', step.observe)}`,
        cadence === 'serial'
          ? `  for (let i = 0; i < ${step.n}; i++) kovo.bind({ serial: [await ${at(step.request)}] });`
          : `  kovo.bind({ parallel: await kovo.sync(Array.from({ length: ${step.n} }, () => () => ${at(step.request)})) });`,
        `  ${bind('afterRead', step.observe)}`,
        '}',
      ]
      return [...twin('serial'), ...twin('parallel')].join('\n')
    }
    default:
      return assertNever(step)
  }
}

/**
 * Compile a plan to the prove host's input. Pure and deterministic; throws on any ill-formed plan (unbound or
 * re-bound names, kind-mismatched references, bodies on GET/DELETE, a burst below
 * two sends, an empty plan) so a broken scenario never reaches the kernel as a silently different proof.
 */
export function compileProofScript(
  plan: readonly ProofStep[],
  wire: Partial<WireSelection> & Pick<WireSelection, 'oracle'>,
): ProofScriptInput {
  if (plan.length === 0) throw new Error('proof-plan: empty plan')
  if (wire.oracle === '') throw new Error('proof-plan: empty oracle')
  const resolved: WireSelection = { ...DEFAULT_WIRE, ...wire }
  const bindings = new Map<BindingName, BindingKind>()
  const lines = plan.map(step => compileStep(step, resolved, bindings))
  return {
    oracle: resolved.oracle,
    script: `${lines.join('\n')}\n`,
    ...(resolved.mode === null ? {} : { mode: resolved.mode }),
  }
}

function assertNever(x: never): never {
  throw new Error(`proof-plan: unhandled ${JSON.stringify(x)}`)
}

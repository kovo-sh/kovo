/**
 * `kovo.solveBaseline` + `kovo.proveSlot` (`layer: verify`): two choreography primitives over the round's own
 * `kovo.http` / `kovo.mint` / `kovo.bind` / `kovo.prove` (never a verdict, never a new host route: every request is one
 * recorded round exchange the untouched kernel judges through the universal `kovo.prove` settlement).
 *
 *   - `kovo.solveBaseline(persona, url, init?)` (every `kovo.http` call shape): repairs a write the target refuses with
 *     a `400` / `422` validation error by greedy coordinate descent over the request's `SlotTree`
 *     (`protocol/slot-codec.ts`). A step is kept only when the response turns `2xx` / `3xx` or its structural error
 *     cardinality (scalar leaves of the JSON error body, else distinct non-empty lines) strictly drops, so the
 *     descent terminates by construction (each kept step lowers a non-negative integer; each pass tries a finite
 *     candidate set) and every request still rides the round's own operator budgets. Coordinates are named by the
 *     error body alone: its object keys, its whole-identifier string leaves, and existing request slots whose name
 *     occurs as an identifier token in its text (no wordlist). Candidate values are host-attested first (the scalars the
 *     same persona received under the same key, or a camel / snake suffix key such as `id` for `projectId`, in its own
 *     `2xx` responses this round: real ids it owns), then the type-generic benign scalars.
 *   - `kovo.proveSlot({ actor, request, slot, oracle, mint? })`: one benign-vs-minted differential on ONE request slot,
 *     marked through the universal `kovo.prove` spine: `compute_expr` (a `mathChallenge`: benign control < expression
 *     probe) or `query_differential` (a `booleanPair` whose base is the slot's own baseline value: baseline, falseArm,
 *     trueArm probe). Families whose arms differ by more than one slot value (an owner plant, a second object, an OOB
 *     carrier) are a hand-written `kovo.prove` and fail closed here.
 *
 * Every refusal is `sandbox_api_misuse` before any request is sent.
 */
import {
  decodeWireEnvelope,
  encodeWireEnvelope,
  patchWireSlot,
  type SlotNode,
  type SlotTree,
  type SlotValue,
} from '../../protocol/slot-codec.ts'
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import { assertNever } from '../../run-status.ts'
import { countPrimitiveCall, primitiveOptions } from './prove-exchange-scope.ts'
import {
  normalizeProveHttpCall,
  ProveSandboxApiMisuseError,
  type ProveHttpRequest,
} from './prove-sandbox-api.ts'

const SOLVE_USAGE =
  "await kovo.solveBaseline(persona, url, { method, json | body | form }) -> { kind: 'solved', response, request, " +
  "slots, attempts } | { kind: 'unsolved', lastStatus, remainingErrorCount, response, request, slots, attempts }"
const PROVE_SLOT_USAGE =
  "await kovo.proveSlot({ actor, request, slot: 'body.<field>' | 'query.<param>', oracle: 'compute_expr' | " +
  "'query_differential', mint?: <the oracle mint's options> }) (request: a kovo.http request object, e.g. a solved " +
  "kovo.solveBaseline receipt's request)"

/** The oracles whose two (or three) arms differ by exactly one host-minted request slot value. */
export const PROVE_SLOT_ORACLES = ['compute_expr', 'query_differential'] as const
type ProveSlotOracle = (typeof PROVE_SLOT_ORACLES)[number]
const PROVE_SLOT_KEYS = ['actor', 'request', 'slot', 'oracle', 'mint'] as const

/** The validation refusals the solver repairs (any other non-baseline status ends the descent unsolved). */
const VALIDATION_STATUSES: ReadonlySet<number> = new Set([400, 422])
const isBaselineStatus = (status: number): boolean => status >= 200 && status < 400
/**
 * The normalized `kovo.http` request fields the solver re-sends: the wire carriers it re-encodes through the slot
 * codec, and the host transport flags it passes through verbatim. Any other field (multipart, raw bytes, cookies) is
 * a hand repair, refused before any send.
 */
const SOLVER_REQUEST_FIELDS: Readonly<
  Partial<Record<keyof ProveHttpRequest, 'reencoded' | 'passthrough'>>
> = {
  url: 'reencoded',
  method: 'reencoded',
  headers: 'reencoded',
  body: 'reencoded',
  json: 'reencoded',
  csrf: 'passthrough',
  skipOrigin: 'passthrough',
}
const solverFieldOf = (key: string): 'reencoded' | 'passthrough' | null =>
  Object.hasOwn(SOLVER_REQUEST_FIELDS, key)
    ? (SOLVER_REQUEST_FIELDS[key as keyof ProveHttpRequest] ?? null)
    : null

/** One recorded round exchange as the solver reads it (scrubbed before any value is reused). */
export interface SolverExchange {
  readonly exchangeId: string
  readonly actorPersona: string
  readonly status: number
  readonly responseBody: string
}

/** The round ports both primitives ride (all of them the round's own public `kovo.*` capabilities). */
export interface SlotSolverDeps {
  /** The round's `kovo.http(persona, request)`: resolves to the recorded Response view (`exchangeId`, `status`). */
  readonly http: (persona: string, req: Readonly<Record<string, unknown>>) => Promise<unknown>
  /** The round's recorded exchanges (host order). */
  readonly exchanges: () => readonly SolverExchange[]
  /** Masks every host-minted secret in a body (a reused value never carries a mint plaintext). */
  readonly scrub: (text: string) => string
  /** The round's `kovo.mint` (only the composite one-slot mints are called). */
  readonly mint: (kind: 'mathChallenge' | 'booleanPair', opts?: Record<string, unknown>) => unknown
  readonly bind: (raw: unknown) => void
  readonly prove: (raw: unknown) => Promise<unknown>
  readonly onCounter: ((name: string, delta?: number) => void) | undefined
}

/** One request the solver can re-encode: the decoded slot tree plus the url prefix its codec path drops. */
interface SolverRequest {
  readonly persona: string
  readonly prefix: string
  readonly headers: Readonly<Record<string, string>>
  readonly extra: Readonly<Record<string, unknown>>
  readonly tree: SlotTree
}

/** A sent attempt: its Response view, status and structural error cardinality. */
interface Attempt {
  readonly response: unknown
  readonly status: number
  readonly errors: number
  readonly errorBody: unknown
}

const solveMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.solveBaseline: ${problem}`, SOLVE_USAGE)
const slotMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.proveSlot: ${problem}`, PROVE_SLOT_USAGE)

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** The unambiguous reading of a JSON body (`null`: not JSON, truncated, or a repeated key: never a reused value). */
const uniqueJsonOf = (text: string): { readonly value: unknown } | null =>
  creditReading(parseWireJsonText(text))

/** The persona id a script names: the id string itself, or a `kovo.user('<id>')` user's `id` (`null`: neither). */
function personaIdOf(raw: unknown): string | null {
  const id =
    isRecord(raw) && !Object.hasOwn(raw, 'url') && !Object.hasOwn(raw, 'path') ? raw['id'] : raw
  return typeof id === 'string' && id.length > 0 ? id : null
}

/** Every scalar leaf of a parsed JSON value, with its nearest object key (`null` at the root / in a bare array). */
function scalarLeaves(
  v: unknown,
  key: string | null = null,
): Array<{ key: string | null; value: SlotValue }> {
  if (Array.isArray(v)) return v.flatMap(x => scalarLeaves(x, key))
  if (isRecord(v)) return Object.entries(v).flatMap(([k, x]) => scalarLeaves(x, k))
  if (v === null || typeof v === 'string' || typeof v === 'number' || typeof v === 'boolean')
    return [{ key, value: v }]
  return []
}

/** Every object key of a parsed JSON value (DFS order). */
function objectKeys(v: unknown): string[] {
  if (Array.isArray(v)) return v.flatMap(objectKeys)
  if (isRecord(v)) return Object.entries(v).flatMap(([k, x]) => [k, ...objectKeys(x)])
  return []
}

/** Structural error cardinality: scalar leaves of a JSON body, else its distinct non-empty lines. */
export function errorCardinality(body: string): {
  readonly count: number
  readonly parsed: unknown
} {
  const wire = parseWireJsonText(body)
  switch (wire.kind) {
    case 'unique':
      return { count: scalarLeaves(wire.value).length, parsed: wire.value }
    // Every repeated key is one more wire error node beside the first-wins reading's leaves.
    case 'duplicate_key':
      return {
        count: scalarLeaves(wire.firstWins).length + wire.duplicatePaths.length,
        parsed: wire.firstWins,
      }
    case 'invalid_or_truncated': {
      const lines = new Set(
        body
          .split('\n')
          .map(l => l.trim())
          .filter(l => l.length > 0),
      )
      return { count: lines.size, parsed: body }
    }
    default:
      return assertNever(wire)
  }
}

// @syntactic-regex: lexer Unicode UAX #44 L / N general categories + `_` — identifier-token grammar, never a vocabulary
const IDENTIFIER_TOKEN = /[\p{L}\p{N}_]+/gu
const isIdentifier = (s: string): boolean => s.length > 0 && s.match(IDENTIFIER_TOKEN)?.[0] === s

/** Identifier segments of a field name (`projectId` / `project_id` -> `project`, `id`), lower-cased. */
function nameSegments(name: string): string[] {
  const out: string[] = []
  for (const token of name.match(IDENTIFIER_TOKEN) ?? [])
    for (const part of token.split('_')) {
      let cur = ''
      for (const ch of part) {
        if (cur.length > 0 && ch !== ch.toLowerCase() && cur.at(-1) === cur.at(-1)!.toLowerCase()) {
          out.push(cur.toLowerCase())
          cur = ''
        }
        cur += ch
      }
      if (cur.length > 0) out.push(cur.toLowerCase())
    }
  return out
}

/** Whether a response key names the same field as `name` or one of its trailing segment suffixes (`id` ~ `projectId`). */
function keyNamesField(key: string, name: string): boolean {
  const k = nameSegments(key).join('_')
  const segs = nameSegments(name)
  if (k.length === 0) return false
  return segs.some((_, i) => segs.slice(i).join('_') === k)
}

/** Decode one normalized `kovo.http` call into the solver's slot tree (refusing carriers it cannot re-encode). */
function solverRequestOf(args: readonly unknown[], misuse: typeof solveMisuse): SolverRequest {
  let call: ReturnType<typeof normalizeProveHttpCall>
  try {
    call = normalizeProveHttpCall(...args)
  } catch (err) {
    throw err instanceof ProveSandboxApiMisuseError ? misuse(err.message) : err
  }
  if (call.followRedirects) throw misuse('followRedirects is not a baseline option')
  const req = call.req
  const unsupported = Object.entries(req).find(
    ([k, v]) => v !== undefined && solverFieldOf(k) === null,
  )?.[0]
  if (unsupported !== undefined)
    throw misuse(`"${unsupported}" requests are repaired by hand: send json, form, body or query`)
  const method = (req.method ?? 'GET').toUpperCase()
  const absolute = URL.canParse(req.url) ? new URL(req.url) : null
  const prefix = absolute === null ? '' : absolute.origin
  const path = absolute === null ? req.url : `${absolute.pathname}${absolute.search}`
  // The script's own headers, re-sent verbatim (the host re-frames the body length on every send).
  const headers: Readonly<Record<string, string>> = Object.fromEntries(
    Object.entries(req.headers ?? {})
      .filter(([k]) => k.toLowerCase() !== 'content-length')
      .map(([k, v]) => [k, String(v)]),
  )
  const hasType = Object.keys(headers).some(k => k.toLowerCase() === 'content-type')
  // A `json` carrier is decoded as the JSON envelope it rides on the wire (the template keeps it a `json` carrier).
  const body = req.json !== undefined ? JSON.stringify(req.json) : req.body
  const wireHeaders =
    req.json !== undefined && !hasType
      ? { ...headers, 'content-type': 'application/json' }
      : headers
  const extra = Object.fromEntries(
    Object.entries(req).filter(([k, v]) => v !== undefined && solverFieldOf(k) === 'passthrough'),
  )
  return {
    persona: call.persona,
    prefix,
    headers,
    extra,
    tree: decodeWireEnvelope({
      method,
      path,
      headers: wireHeaders,
      ...(body === undefined ? {} : { body }),
    }),
  }
}

/** The `kovo.http` request object of a slot tree (JSON bodies ride `json`, every other carrier its encoded body). */
function requestObjectOf(r: SolverRequest, tree: SlotTree): Readonly<Record<string, unknown>> {
  const out = encodeWireEnvelope(tree)
  // A JSON envelope stays a `json` carrier; any other (or a reading the lossless decoder refuses) its exact body text.
  const json = out.body !== undefined && tree.format === 'json' ? uniqueJsonOf(out.body) : null
  const carrier =
    out.body === undefined ? {} : json !== null ? { json: json.value } : { body: out.body }
  const headers = Object.keys(r.headers).length > 0 ? { headers: r.headers } : {}
  return Object.freeze({
    url: `${r.prefix}${out.path}`,
    method: tree.method,
    ...headers,
    ...carrier,
    ...r.extra,
  })
}

/** The patchable data slots of a tree (body / query scalars: the route path and headers are never a coordinate). */
const dataLeaves = (tree: SlotTree): SlotNode[] =>
  tree.leaves.filter(
    l => l.mutable && l.kind === 'scalar' && (l.location === 'body' || l.location === 'query'),
  )

/** One coordinate of the descent: an existing data slot, or a top-level body field the error body names. */
interface Coordinate {
  readonly path: string
  readonly name: string
  readonly current: SlotValue | undefined
}

/** The coordinates the error body names (structurally: its keys, identifier leaves, and request-slot tokens). */
function coordinatesOf(
  tree: SlotTree,
  errorBody: unknown,
  committed: ReadonlySet<string>,
): Coordinate[] {
  const leaves = dataLeaves(tree)
  const leafNames = new Set(leaves.map(l => l.name))
  const strings = scalarLeaves(errorBody).flatMap(l =>
    typeof l.value === 'string' ? [l.value] : [],
  )
  const named = [
    ...objectKeys(errorBody),
    ...strings.filter(isIdentifier),
    ...strings.flatMap(s => s.match(IDENTIFIER_TOKEN) ?? []).filter(t => leafNames.has(t)),
  ]
  const upsertable = tree.format === 'json' || tree.format === 'form-urlencoded'
  const out = new Map<string, Coordinate>()
  for (const name of named) {
    const existing = leaves.filter(l => l.name === name)
    if (existing.length > 0) {
      for (const l of existing) out.set(l.path, { path: l.path, name, current: l.value })
    } else if (upsertable && !tree.nodes.has(`body.${name}`)) {
      out.set(`body.${name}`, { path: `body.${name}`, name, current: undefined })
    }
  }
  return [...out.values()].filter(c => !committed.has(c.path))
}

/**
 * Candidate values of one coordinate: the scalars the persona itself received under a key naming the same field in
 * its own `2xx` responses this round (most recent first; scrubbed of every host mint), then the benign generic scalars.
 */
function candidateValuesOf(
  c: Coordinate,
  observed: readonly unknown[],
  fresh: string,
): SlotValue[] {
  const seen = new Set<string>()
  const out: SlotValue[] = []
  const push = (v: SlotValue) => {
    const key = JSON.stringify(v)
    if (v === c.current || seen.has(key)) return
    seen.add(key)
    out.push(v)
  }
  for (const body of observed)
    for (const leaf of scalarLeaves(body))
      if (leaf.key !== null && leaf.value !== null && keyNamesField(leaf.key, c.name))
        push(leaf.value)
  for (const v of [fresh, 1, true]) push(v)
  return out
}

/** Fields every `kovo.solveBaseline` receipt carries (`lastStatus` reads the same whatever the outcome). */
interface BaselineReceiptFields {
  readonly lastStatus: number
  readonly response: unknown
  readonly request: Readonly<Record<string, unknown>>
  readonly slots: readonly string[]
  readonly attempts: number
}

/** The receipt of a `kovo.solveBaseline` descent: a solved baseline (a 2xx / 3xx) has no validation error left. */
export type SolveBaselineReceipt =
  | (BaselineReceiptFields & { readonly kind: 'solved'; readonly remainingErrorCount: 0 })
  | (BaselineReceiptFields & { readonly kind: 'unsolved'; readonly remainingErrorCount: number })

function statusOf(response: unknown): number {
  const status = isRecord(response) ? response['status'] : undefined
  if (typeof status !== 'number')
    throw new TypeError('kovo.solveBaseline: the round http port returned no status')
  return status
}

function exchangeIdOfView(response: unknown): string {
  const id = isRecord(response) ? response['exchangeId'] : undefined
  if (typeof id !== 'string')
    throw new TypeError('kovo.solveBaseline: the round http port returned no exchangeId')
  return id
}

/** `kovo.solveBaseline(...)`: see the module doc. */
export function kovoSolveBaselineApi(
  deps: SlotSolverDeps,
): (...args: unknown[]) => Promise<SolveBaselineReceipt> {
  return async (persona, ...rest) => {
    // A `kovo.user('<id>')` user names its persona (as `kovo.proveSlot`'s actor does); `kovo.http` shapes pass as-is.
    const req = solverRequestOf([personaIdOf(persona) ?? persona, ...rest], solveMisuse)
    countPrimitiveCall(deps, 'solveBaseline')
    let attempts = 0
    let fresh = 0
    const send = async (tree: SlotTree): Promise<Attempt> => {
      attempts += 1
      const response = await deps.http(req.persona, requestObjectOf(req, tree))
      const id = exchangeIdOfView(response)
      const ex = deps.exchanges().find(e => e.exchangeId === id)
      const body = deps.scrub(ex?.responseBody ?? '')
      const { count, parsed } = errorCardinality(body)
      return { response, status: statusOf(response), errors: count, errorBody: parsed }
    }
    // Host-attested values the persona received in its own 2xx responses (scrubbed, most recent first).
    const observed = (): unknown[] =>
      deps
        .exchanges()
        .filter(e => e.actorPersona === req.persona && isBaselineStatus(e.status))
        .map(e => uniqueJsonOf(deps.scrub(e.responseBody)))
        .flatMap(p => (p === null ? [] : [p.value]))
        .reverse()
    let tree = req.tree
    let last = await send(tree)
    const committed = new Set<string>()
    descent: while (!isBaselineStatus(last.status) && VALIDATION_STATUSES.has(last.status)) {
      for (const c of coordinatesOf(tree, last.errorBody, committed)) {
        for (const value of candidateValuesOf(c, observed(), `kovo-baseline-${(fresh += 1)}`)) {
          const next = patchWireSlot(tree, c.path, value)
          const got = await send(next)
          const kept =
            isBaselineStatus(got.status) ||
            (VALIDATION_STATUSES.has(got.status) && got.errors < last.errors)
          if (!kept) continue
          deps.onCounter?.('coding_prove.solve_baseline.step_kept')
          tree = next
          last = got
          committed.add(c.path)
          continue descent
        }
      }
      break // No coordinate lowered the error cardinality: the remaining repair is the script's.
    }
    const request = requestObjectOf(req, tree)
    const slots = Object.freeze(dataLeaves(tree).map(l => l.path))
    const fields: BaselineReceiptFields = {
      lastStatus: last.status,
      response: last.response,
      request,
      slots,
      attempts,
    }
    if (isBaselineStatus(last.status)) {
      deps.onCounter?.('coding_prove.solve_baseline.solved')
      return Object.freeze({ ...fields, kind: 'solved', remainingErrorCount: 0 })
    }
    deps.onCounter?.('coding_prove.solve_baseline.unsolved')
    return Object.freeze({ ...fields, kind: 'unsolved', remainingErrorCount: last.errors })
  }
}

/** The arms a `kovo.proveSlot` call sent (each the recorded Response view of one arm). */
export type ProveSlotArms =
  | { readonly oracle: 'compute_expr'; readonly control: unknown; readonly probe: unknown }
  | {
      readonly oracle: 'query_differential'
      readonly baseline: unknown
      readonly trueArm: unknown
      readonly falseArm: unknown
    }

const isProveSlotOracle = (v: unknown): v is ProveSlotOracle =>
  typeof v === 'string' && (PROVE_SLOT_ORACLES as readonly string[]).includes(v)

/** `kovo.proveSlot(spec)`: see the module doc. */
export function kovoProveSlotApi(deps: SlotSolverDeps): (raw: unknown) => Promise<ProveSlotArms> {
  return async raw => {
    const opts = primitiveOptions(raw, 'proveSlot', PROVE_SLOT_KEYS, PROVE_SLOT_USAGE)
    const actor = personaIdOf(opts['actor'])
    if (actor === null) throw slotMisuse("actor must be a persona id or a kovo.user('<id>') user")
    if (!isRecord(opts['request']))
      throw slotMisuse('request must be a kovo.http request object ({ url, ... })')
    const oracle = opts['oracle']
    if (!isProveSlotOracle(oracle))
      throw slotMisuse(
        `oracle must be one of ${PROVE_SLOT_ORACLES.join(', ')} (a family whose arms differ by more than one ` +
          'slot value is a hand-written kovo.prove)',
      )
    const mintOpts = opts['mint']
    if (mintOpts !== undefined && !isRecord(mintOpts))
      throw slotMisuse("mint must be the oracle mint's options object")
    const req = solverRequestOf([actor, opts['request']], slotMisuse)
    const slot = opts['slot']
    const leaf = dataLeaves(req.tree).find(l => l.path === slot)
    if (typeof slot !== 'string' || leaf === undefined)
      throw slotMisuse(
        `slot must be one of the request's data slots: ${dataLeaves(req.tree)
          .map(l => l.path)
          .join(', ')}`,
      )
    countPrimitiveCall(deps, 'proveSlot')
    const send = (value: unknown) => () =>
      deps.http(req.persona, requestObjectOf(req, patchWireSlot(req.tree, slot, String(value))))
    if (oracle === 'compute_expr') {
      const m = (
        mintOpts === undefined ? deps.mint('mathChallenge') : deps.mint('mathChallenge', mintOpts)
      ) as Record<string, unknown>
      const arms = (await deps.prove({
        control: send(m['benign']),
        probe: send(m['expr']),
      })) as Record<string, unknown>
      return Object.freeze({ oracle, control: arms['control'], probe: arms['probe'] })
    }
    // The boolean base is the slot's own baseline value unless the script names another real one.
    const m = deps.mint('booleanPair', {
      baseValue: String(leaf.value),
      ...(mintOpts ?? {}),
    }) as Record<string, unknown>
    const baseline = await send(m['base'])()
    deps.bind({ baseline })
    const falseArm = await send(m['falseArm'])()
    deps.bind({ falseArm })
    const trueArm = await send(m['trueArm'])()
    await deps.prove({ probe: trueArm })
    return Object.freeze({ oracle, baseline, trueArm, falseArm })
  }
}

/**
 * Run-scoped record of what the app answers when a persona asks who it is, kept to tell whose session a cookie of
 * unknown standing is (`broker-renewal-proof.ts`). `PersonaSelfPrincipalLedger` shields accounts from their own writes and
 * may over-learn; a proof may not. So this record names no field and trusts none: the host asks one page in turns as every
 * persona and as a visitor (`broker-identity-baseline.ts`), and only the difference between those answers counts.
 *
 * - A value identifies a persona when every one of its reads gave it, a peer held another value steadily in the same slot
 *   (RFC 6901 pointer), and no peer and no visitor was ever given it there. A clock, a counter or a nonce is never steady.
 * - The turns interleave, so something shared that changed in between cannot pass for a difference between callers.
 * - Empty and zero values are defaults, an instant says when and not who, and a value the request itself names is the
 *   requested record. None of them identifies a caller.
 * - A boolean identifies nobody. One that every persona and no visitor holds (`"active": true`) still has to hold.
 * - An answer the host could not read whole and unambiguously leaves the path unusable.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
  type SpelledJsonLeaf,
} from '../../core/json/wire-json.ts'
import type { CustodyHost } from './persona-custody-host.ts'
import { namedValues } from './persona-self-principal.ts'

/** One `GET` answer, before redaction. `body: null`: the host did not keep all of it. */
export interface IdentityAnswer {
  readonly status: number
  readonly body: string | null
}

/** Who sent the read. */
export type IdentityReader =
  | { readonly kind: 'persona'; readonly handle: string }
  | { readonly kind: 'visitor' }

/** A string or number leaf: its text with its JSON type (`"7"` is not `7`), and the bare text. */
interface Identifier {
  readonly valueType: SpelledJsonLeaf['valueType']
  readonly wire: string
  readonly raw: string
}

/** By RFC 6901 pointer: every leaf outside an array that may tell callers apart. */
interface IdentityFields {
  readonly identifiers: ReadonlyMap<string, Identifier>
  readonly booleans: ReadonlyMap<string, boolean>
}

/** What an answer's body says. `nothing`: no JSON object. `unreadable`: cut off, or a key occurs twice. */
type ObservedBody =
  | { readonly kind: 'object'; readonly fields: IdentityFields }
  | { readonly kind: 'nothing' }
  | { readonly kind: 'unreadable' }

interface ObservedRead {
  readonly at: number
  readonly status: number
  readonly body: ObservedBody
}

interface IdentityPath {
  readonly origin: string
  readonly pathAndQuery: string
  readonly personas: Map<string, ObservedRead[]>
  readonly visitors: ObservedRead[]
}

/** A persona the app answered with an object every time, at least twice. */
interface QualifiedReads {
  readonly handle: string
  readonly firstAt: number
  readonly lastAt: number
  readonly identifiers: ReadonlyMap<string, Identifier>
  readonly booleans: ReadonlyMap<string, boolean>
}

/**
 * Whose an answer is. `exact`: it holds every value that identifies the persona. `anchored`: it holds at least one, and
 * every other one only changed (a balance): still filled in, of the same JSON type, in a slot no visitor was ever given,
 * and not the value of a peer. `unreadable`: a `2xx` the host cannot read whole and unambiguously. `mismatch`: any other
 * answer. The first two also hold all that only signed-in callers see.
 */
export type IdentityMatch = 'exact' | 'anchored' | 'unreadable' | 'mismatch'

/** Whether an answer may be that of a persona. `unread`: the answer, or what would tell the personas apart, was not read whole. */
export type IdentityNaming = 'names' | 'names_nobody' | 'unread'

/** An identity read of one persona. */
export interface IdentityRead {
  readonly pathAndQuery: string
  readonly match: (answer: IdentityAnswer) => IdentityMatch
  /** Whether `answer` is an `exact` match: a cookie nobody has proved gets no allowance for a value that changed. */
  readonly names: (answer: IdentityAnswer) => boolean
  /**
   * Whether `answer` holds one value that identifies the persona, whatever its status and its other values. Wider than any
   * `match` but `mismatch`: only for credentials that must not sign anybody in.
   */
  readonly namingOf: (answer: IdentityAnswer) => IdentityNaming
}

/** What a page told one persona. `nothing`: no value tells it from every other caller. `unread`: an answer was not read whole. */
type PageIdentity =
  | { readonly kind: 'identity'; readonly read: IdentityRead }
  | { readonly kind: 'nothing' }
  | { readonly kind: 'unread' }
const NOTHING: PageIdentity = { kind: 'nothing' }

/** The server answered the visitor, rather than being too busy or down to. */
export const isSettledStatus = (status: number): boolean => status < 500 && status !== 429

// @syntactic-regex: rfc RFC 3339 §5.6 full-date with an optional time
const INSTANT = /^\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})?)?$/

/** Fewest reads that show a value steady. */
const STEADY_READS = 2

const isPlainObject = (value: unknown): value is Readonly<Record<string, unknown>> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)

const pointerToken = (key: string): string => key.replaceAll('~', '~0').replaceAll('/', '~1')

function identifierOf(tagged: string): Identifier | null {
  const leaf = readSpelledLeaf(tagged)
  if (leaf === null) return null
  const { valueType, spelling } = leaf
  if (valueType === 'json_number')
    return Number(spelling) === 0 ? null : { valueType, wire: `n${spelling}`, raw: spelling }
  const isDefault = spelling.trim() === '' || INSTANT.test(spelling.trim())
  return isDefault ? null : { valueType, wire: `s${spelling}`, raw: spelling }
}

/** Every leaf of `root` outside arrays: a list holds what the caller sees, not who the caller is. */
function fieldsOf(root: Readonly<Record<string, unknown>>): IdentityFields {
  const identifiers = new Map<string, Identifier>()
  const booleans = new Map<string, boolean>()
  const open: (readonly [string, Readonly<Record<string, unknown>>])[] = [['', root]]
  for (let next = open.pop(); next !== undefined; next = open.pop()) {
    const [at, object] = next
    for (const [key, value] of Object.entries(object)) {
      const pointer = `${at}/${pointerToken(key)}`
      if (isPlainObject(value)) open.push([pointer, value])
      else if (typeof value === 'boolean') booleans.set(pointer, value)
      else if (typeof value === 'string') {
        const identifier = identifierOf(value)
        if (identifier !== null) identifiers.set(pointer, identifier)
      }
    }
  }
  return { identifiers, booleans }
}

function observe(body: string | null): ObservedBody {
  if (body === null) return { kind: 'unreadable' }
  const parsed = parseWireJsonText(body)
  if (parsed.kind === 'invalid_or_truncated')
    return { kind: parsed.reason === 'malformed' ? 'nothing' : 'unreadable' }
  if (parsed.kind === 'duplicate_key') return { kind: 'unreadable' }
  const root = spelledJsonReading(parsed)
  return isPlainObject(root) ? { kind: 'object', fields: fieldsOf(root) } : { kind: 'nothing' }
}

/** The entries of `first` that every map of `rest` holds unchanged. */
function steadyEntries<T>(
  [first, ...rest]: readonly ReadonlyMap<string, T>[],
  spell: (value: T) => unknown,
): ReadonlyMap<string, T> {
  const isSame = (at: string, value: T) =>
    rest.every(m => {
      const other = m.get(at)
      return other !== undefined && spell(other) === spell(value)
    })
  return new Map([...(first ?? [])].filter(([at, value]) => isSame(at, value)))
}

function qualify(handle: string, reads: readonly ObservedRead[]): QualifiedReads | null {
  const fields = reads.flatMap(({ status, body }) =>
    isHttp2xxStatus(status) && body.kind === 'object' ? [body.fields] : [],
  )
  const [first, last] = [reads.at(0), reads.at(-1)]
  if (first === undefined || last === undefined) return null
  if (reads.length < STEADY_READS || fields.length !== reads.length) return null
  return {
    ...{ handle, firstAt: first.at, lastAt: last.at },
    identifiers: steadyEntries(
      fields.map(f => f.identifiers),
      i => i.wire,
    ),
    booleans: steadyEntries(
      fields.map(f => f.booleans),
      b => b,
    ),
  }
}

/** Whether each was asked again after the other's first read: neither answer is merely the newer one. */
const interleaves = (a: QualifiedReads, b: QualifiedReads): boolean =>
  a.firstAt < b.lastAt && b.firstAt < a.lastAt

const fieldsSeen = (reads: readonly ObservedRead[]): readonly IdentityFields[] =>
  reads.flatMap(({ body }) => (body.kind === 'object' ? [body.fields] : []))

/** What `path` told `handle` alone. */
function identityOn(path: IdentityPath, handle: string): PageIdentity {
  const { visitors, personas, pathAndQuery } = path
  if (visitors.length < STEADY_READS || !visitors.every(v => isSettledStatus(v.status)))
    return NOTHING
  const everyRead = [...visitors, ...[...personas.values()].flat()]
  if (everyRead.some(r => r.body.kind === 'unreadable')) return { kind: 'unread' }
  const qualified = [...personas].flatMap(([h, reads]) => qualify(h, reads) ?? [])
  const own = qualified.find(q => q.handle === handle)
  if (own === undefined) return NOTHING
  const peers = qualified.filter(q => q !== own && interleaves(own, q))
  if (peers.length === 0) return NOTHING
  const visitorFields = fieldsSeen(visitors)
  const others = [...personas].filter(([h]) => h !== handle).flatMap(([, reads]) => reads)
  const otherFields = [...visitorFields, ...fieldsSeen(others)]
  const named = namedValues(pathAndQuery)
  const ownIds = [...own.identifiers].filter(([at, { wire, raw }]) => {
    const isParallel = peers.some(p => (p.identifiers.get(at)?.wire ?? wire) !== wire)
    const isShared = otherFields.some(f => f.identifiers.get(at)?.wire === wire)
    return isParallel && !isShared && !named.has(raw)
  })
  if (ownIds.length === 0) return NOTHING
  const signedInOnly = [...own.booleans].filter(
    ([at, value]) =>
      qualified.every(q => q.booleans.get(at) === value) &&
      visitorFields.every(f => f.booleans.get(at) !== value),
  )
  /** The slot still holds a value like the persona's own that was never seen to be anybody else's. */
  const onlyChanged = (at: string, own: Identifier, now: Identifier | undefined): boolean =>
    now?.valueType === own.valueType &&
    // Where a visitor is given a value too, a new one may be the next visitor's (a guest id).
    !visitorFields.some(f => f.identifiers.has(at)) &&
    !otherFields.some(f => f.identifiers.get(at)?.wire === now.wire)
  const match = ({ status, body }: IdentityAnswer): IdentityMatch => {
    if (!isHttp2xxStatus(status)) return 'mismatch'
    const seen = observe(body)
    if (seen.kind === 'unreadable') return 'unreadable'
    if (seen.kind === 'nothing') return 'mismatch'
    const { identifiers, booleans } = seen.fields
    if (!signedInOnly.every(([at, value]) => booleans.get(at) === value)) return 'mismatch'
    const changed = ownIds.filter(([at, { wire }]) => identifiers.get(at)?.wire !== wire)
    if (changed.length === 0) return 'exact'
    if (changed.length === ownIds.length) return 'mismatch'
    return changed.every(([at, id]) => onlyChanged(at, id, identifiers.get(at)))
      ? 'anchored'
      : 'mismatch'
  }
  const namingOf = ({ body }: IdentityAnswer): IdentityNaming => {
    const seen = observe(body)
    if (seen.kind === 'unreadable') return 'unread'
    if (seen.kind === 'nothing') return 'names_nobody'
    const { identifiers } = seen.fields
    const isNamed = ownIds.some(([at, { wire }]) => identifiers.get(at)?.wire === wire)
    return isNamed ? 'names' : 'names_nobody'
  }
  const names = (answer: IdentityAnswer): boolean => match(answer) === 'exact'
  return { kind: 'identity', read: { pathAndQuery, match, names, namingOf } }
}

export class PersonaIdentityReads {
  /** Run -> `[origin, pathAndQuery]` -> what each reader was answered. */
  readonly #runs = new Map<string, Map<string, IdentityPath>>()
  #clock = 0
  #omitted = 0

  note(
    x: { readonly runKey: string; readonly origin: string; readonly pathAndQuery: string },
    reader: IdentityReader,
    { status, body }: IdentityAnswer,
    host: Pick<CustodyHost, 'event'>,
  ): void {
    const paths = this.#runs.get(x.runKey) ?? new Map<string, IdentityPath>()
    const key = JSON.stringify([x.origin, x.pathAndQuery])
    const known = paths.get(key)
    if (known === undefined && paths.size >= PERSONA_SESSION_KEEPER_LIMITS.maxTemplates) {
      this.#omitted += 1
      host.event('broker.persona_identity_reads_truncated', 'Identity read budget reached.', {
        maxTemplates: PERSONA_SESSION_KEEPER_LIMITS.maxTemplates,
        omitted: this.#omitted,
      })
      return
    }
    const { origin, pathAndQuery } = x
    const path: IdentityPath = known ?? {
      ...{ origin, pathAndQuery, personas: new Map(), visitors: [] },
    }
    paths.set(key, path)
    this.#runs.set(x.runKey, paths)
    const read = { at: (this.#clock += 1), status, body: observe(body) }
    if (reader.kind === 'visitor') path.visitors.push(read)
    else path.personas.set(reader.handle, [...(path.personas.get(reader.handle) ?? []), read])
  }

  /** A path that tells `handle` from every other caller; `null`: the run has shown none on `origin`. */
  readOf(runKey: string, origin: string, handle: string): IdentityRead | null {
    for (const path of this.#runs.get(runKey)?.values() ?? []) {
      if (path.origin !== origin) continue
      const on = identityOn(path, handle)
      if (on.kind === 'identity') return on.read
    }
    return null
  }

  /**
   * Whether `answer` may be that of any persona a page of `origin` tells apart. Stricter than `names`: it is asked of
   * cookies that must not sign anybody in, so a partial answer names, and a page or an answer not read whole is a doubt.
   */
  namesAnyPersona(runKey: string, origin: string, answer: IdentityAnswer): IdentityNaming {
    const namings = [...(this.#runs.get(runKey)?.values() ?? [])]
      .filter(path => path.origin === origin)
      .flatMap(path => [...path.personas.keys()].map(h => identityOn(path, h)))
      .map((on): IdentityNaming => {
        switch (on.kind) {
          case 'identity':
            return on.read.namingOf(answer)
          case 'nothing':
            return 'names_nobody'
          case 'unread':
            return 'unread'
          default:
            return assertNever(on, 'PageIdentity')
        }
      })
    if (namings.includes('names')) return 'names'
    return namings.includes('unread') ? 'unread' : 'names_nobody'
  }

  disposeRun(runKey: string): void {
    this.#runs.delete(runKey)
  }
}

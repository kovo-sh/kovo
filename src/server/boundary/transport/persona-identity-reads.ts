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
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import { isHttp2xxStatus } from '../../core/http/next-flight.ts'
import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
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

/** An identity read of one persona. */
export interface IdentityRead {
  readonly pathAndQuery: string
  /** Whether `answer` is the persona's own: every value that identifies it, and all that only signed-in callers see. */
  readonly names: (answer: IdentityAnswer) => boolean
  /** Whether `answer` may be the persona's: it holds one value that identifies it, or the host cannot read it whole. */
  readonly mayName: (answer: IdentityAnswer) => boolean
}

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
    return Number(spelling) === 0 ? null : { wire: `n${spelling}`, raw: spelling }
  const isDefault = spelling.trim() === '' || INSTANT.test(spelling.trim())
  return isDefault ? null : { wire: `s${spelling}`, raw: spelling }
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

/** What `path` told `handle` alone; `null`: nothing that tells it from every other caller. */
function identityOn(path: IdentityPath, handle: string): IdentityRead | null {
  const { visitors, personas, pathAndQuery } = path
  if (visitors.length < STEADY_READS || !visitors.every(v => isSettledStatus(v.status))) return null
  const everyRead = [...visitors, ...[...personas.values()].flat()]
  if (everyRead.some(r => r.body.kind === 'unreadable')) return null
  const qualified = [...personas].flatMap(([h, reads]) => qualify(h, reads) ?? [])
  const own = qualified.find(q => q.handle === handle)
  if (own === undefined) return null
  const peers = qualified.filter(q => q !== own && interleaves(own, q))
  if (peers.length === 0) return null
  const visitorFields = fieldsSeen(visitors)
  const others = [...personas].filter(([h]) => h !== handle).flatMap(([, reads]) => reads)
  const otherFields = [...visitorFields, ...fieldsSeen(others)]
  const named = namedValues(pathAndQuery)
  const ownIds = [...own.identifiers].filter(([at, { wire, raw }]) => {
    const isParallel = peers.some(p => (p.identifiers.get(at)?.wire ?? wire) !== wire)
    const isShared = otherFields.some(f => f.identifiers.get(at)?.wire === wire)
    return isParallel && !isShared && !named.has(raw)
  })
  if (ownIds.length === 0) return null
  const signedInOnly = [...own.booleans].filter(
    ([at, value]) =>
      qualified.every(q => q.booleans.get(at) === value) &&
      visitorFields.every(f => f.booleans.get(at) !== value),
  )
  return {
    pathAndQuery,
    names: ({ status, body }) => {
      const seen = isHttp2xxStatus(status) ? observe(body) : null
      if (seen?.kind !== 'object') return false
      const { identifiers, booleans } = seen.fields
      return (
        ownIds.every(([at, { wire }]) => identifiers.get(at)?.wire === wire) &&
        signedInOnly.every(([at, value]) => booleans.get(at) === value)
      )
    },
    mayName: ({ body }) => {
      const seen = observe(body)
      if (seen.kind !== 'object') return seen.kind === 'unreadable'
      return ownIds.some(([at, { wire }]) => seen.fields.identifiers.get(at)?.wire === wire)
    },
  }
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
      const read = path.origin === origin ? identityOn(path, handle) : null
      if (read !== null) return read
    }
    return null
  }

  /**
   * Whether `answer` may be that of any persona a page of `origin` tells apart. Stricter than `names`: it is asked of
   * cookies that must not sign anybody in, so a partial or unreadable answer counts as a persona's.
   */
  namesAnyPersona(runKey: string, origin: string, answer: IdentityAnswer): boolean {
    return [...(this.#runs.get(runKey)?.values() ?? [])]
      .filter(path => path.origin === origin)
      .some(path => [...path.personas.keys()].some(h => identityOn(path, h)?.mayName(answer)))
  }

  disposeRun(runKey: string): void {
    this.#runs.delete(runKey)
  }
}

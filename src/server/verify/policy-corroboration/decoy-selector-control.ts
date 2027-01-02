/**
 * A decoy control: the very request under review with one value swapped for one that names nothing, and refused, or, where
 * the operation creates whatever it does not find, answered with a new empty record. It shows that the swapped value, and
 * nothing else of the request, is what the operation answered. Pure over the sealed facts; any doubt is `null`. It imports the sibling readings directly, never `wire-facts.ts`, whose public-serving reading uses it.
 */
import { REDACTED } from '../../../secret-redaction.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { rfc3339Parts } from '../../kernel/support/rfc3339-token.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { authDenialOf, foldOutcome, foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { isExactId } from './exact-id.ts'
import { comparableReadWith, stateUniverseOf } from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { jsonScalarsIn } from './json-scalars.ts'
import { windowOf } from './recorded-window.ts'
import { identitiesOf } from './shared-account.ts'
import { outcomeExchangeOf } from './wire-answer.ts'
import { isAnonymousKisFact, mintedValuesOf, requestTextOf } from './wire-request.ts'

type Slots = ReadonlyMap<string, unknown>

/** The body by slot: each scalar of a JSON body, each field of a form, or the whole text. `null`: a numeral was rounded. */
function bodySlotsOf(f: KisFact): readonly (readonly [slot: string, value: unknown])[] | null {
  const { requestBody: body } = f
  if (body === undefined || body === null || body === '') return []
  const parsed =
    typeof body === 'string' ? parseJsonSafe(body) : { ok: true as const, value: body as unknown }
  if (parsed.ok) {
    const scalars = jsonScalarsIn(parsed.value, 'body', (at, name, i) =>
      JSON.stringify([at, name ?? i]),
    )
    return scalars.every(([, value]) => isExactId(value)) ? scalars : null
  }
  const type = headerCI(f.requestHeaders, 'content-type').toLowerCase()
  if (!type.startsWith('application/x-www-form-urlencoded')) return [['text', body]]
  return [...new URLSearchParams(String(body))].map(([name, v], i) => [`form ${i} ${name}`, v])
}

const decodedSegment = (segment: string): string => {
  try {
    return decodeURIComponent(segment)
  } catch (err) {
    if (err instanceof URIError) return segment
    throw err
  }
}

/** Every value a request sends, by where it stands; `null`: one is masked or was rounded, so two requests may differ unseen. */
export function requestSlotsOf(f: KisFact): Slots | null {
  const body = bodySlotsOf(f)
  if (body === null || f.requestHeaders === undefined) return null
  const slots = new Map<string, unknown>([
    ...f.path.split('/').map((seg, i) => [`path ${i}`, decodedSegment(seg)] as const),
    ...kisQueryPairsOf(f).map(([name, v], i) => [`query ${i} ${name}`, v] as const),
    ...Object.entries(f.requestHeaders).flatMap(([name, v]) =>
      isTransportHeaderKey(name) ? [] : [[`header ${name.toLowerCase()}`, String(v)] as const],
    ),
    ...body,
  ])
  return [...slots.values()].some(v => typeof v === 'string' && v.includes(REDACTED)) ? null : slots
}

/**
 * What `f` sent in every place where `asked` sent `value`, when the two requests are equal otherwise; `null`: they are not,
 * or `asked` never sent `value` as one whole path segment, argument or header.
 */
export function swappedValueOf(asked: KisFact, f: KisFact, value: string): string | null {
  if (f === asked || f.origin !== asked.origin || f.method !== asked.method) return null
  const [theirs, mine] = [requestSlotsOf(asked), requestSlotsOf(f)]
  if (theirs === null || mine === null || theirs.size !== mine.size) return null
  const swapped = new Set<string>()
  for (const [slot, sent] of theirs) {
    if (!mine.has(slot)) return null
    const other = mine.get(slot)
    if (String(sent) !== value) {
      if (other !== sent) return null
      continue
    }
    if (typeof other !== typeof sent) return null
    swapped.add(String(other))
  }
  const [decoy, ...rest] = swapped
  return decoy === undefined || rest.length > 0 || decoy === '' || decoy === value ? null : decoy
}

const vaultSecretAbsentFrom = ({ wireAuthCustody: wire }: KisFact): boolean =>
  wire?.kind === 'projected' && wire.custody.vaultSecretAbsent === true

/** The fewest digits a mailed or texted one-time code has. */
const ONE_TIME_CODE_DIGITS = 4

/**
 * Whether `value` may be what let the request in: a server may have issued it, or it is a bare number as long as a one-time
 * code (`4821`, `48-213`). The same number may be a count or a serial, which `readsAsIssued` takes it for: its other callers
 * credit an issued value, so there the doubt falls the other way.
 */
function mayBeSecret(value: string): boolean {
  const digits = value.replaceAll(' ', '').replaceAll('-', '')
  const isNumber = [...digits].every(ch => ch >= '0' && ch <= '9')
  return (isNumber && digits.length >= ONE_TIME_CODE_DIGITS) || readsAsIssued(value.toLowerCase())
}

/** What the operation answered a request that named nobody, sent before the probe. */
export type DecoyBaseline =
  | { readonly kind: 'auth_refused'; readonly exchangeId: string }
  /** It made a new record for the unknown name; no value the host planted stands anywhere in the answer. */
  | {
      readonly kind: 'fresh_empty_record'
      readonly exchangeId: string
      readonly canaryAbsent: true
    }

/** An anonymous request equal to the probe but for the name it sent, and that name, which the host knows nobody by. */
interface Decoy {
  readonly fact: KisFact
  readonly name: string
}

/**
 * Every decoy of an anonymous `probe` that named one of `owners`: the same request, sent before the probe with nothing
 * written in between, which named nobody the host knows.
 *
 * The name must be no secret: an identity the host attests for that owner, on a request in which the broker found no vault
 * secret, and beside which nothing was sent that may be one (`mayBeSecret`: a mailed code would be what let the probe in).
 */
function decoysOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  owners: ReadonlySet<string>,
): readonly Decoy[] {
  if (!isAnonymousKisFact(snapshot, probe) || !vaultSecretAbsentFrom(probe)) return []
  if (stateUniverseOf(probe).kind === 'unattested') return []
  const slots = requestSlotsOf(probe)
  if (slots === null) return []
  const named = new Set([...owners].flatMap(who => [...identitiesOf(snapshot, who)]))
  const known = knownIdentitiesOf(snapshot)
  const sent = [...slots.values()].map(String)
  const selector = sent.find(v => named.has(selfIdNorm(v)))
  if (selector === undefined) return []
  if (sent.some(v => v !== selector && mayBeSecret(v))) return []
  const { precedes, isQuiet } = windowOf(snapshot, probe)
  return snapshot.facts.flatMap(fact => {
    if (!isAnonymousKisFact(snapshot, fact) || !comparableReadWith(probe, fact)) return []
    const name = swappedValueOf(probe, fact, selector)
    if (name === null || known.has(selfIdNorm(name))) return []
    return precedes(fact, probe) && isQuiet(fact, probe) ? [{ fact, name }] : []
  })
}

const knownIdentitiesOf = (snapshot: KernelInputSnapshotV1): ReadonlySet<string> =>
  new Set(snapshot.personas.flatMap(p => [...identitiesOf(snapshot, p.handle)]))

/**
 * The decoy that was refused on authentication (a `404` only says that nobody has that name, as a public profile does): the
 * probe was let in by naming one of `owners`.
 */
export function decoySelectorRefusalOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  owners: ReadonlySet<string>,
): KisFact | null {
  const isRefused = ({ fact }: Decoy): boolean =>
    authDenialOf(foldOutcome(outcomeExchangeOf(fact), { envelope: false })).kind === 'denied'
  return decoysOf(snapshot, probe, owners).find(isRefused)?.fact ?? null
}

/** The scalars of a whole JSON object answer by place; `null`: another answer, or one that lists an entry. */
function recordScalarsOf(f: KisFact): ReadonlyMap<string, unknown> | null {
  if (!outcomeIsOk(foldStatus(f.status)) || carriesBrokerCutMark(f.responseHeaders)) return null
  const parsed = parseJsonSafe(f.responseBody)
  const { value } = parsed.ok ? parsed : { value: null }
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return null
  const at = (parent: string | null, name: string | null): string | null =>
    parent === null || name === null ? null : JSON.stringify([parent, name])
  const scalars = jsonScalarsIn(value, '', at)
  return scalars.some(([place]) => place === null) ? null : new Map(scalars as [string, unknown][])
}

const isTimestamp = (value: string): boolean =>
  rfc3339Parts(value).every(part => part.kind === 'rfc3339')

const answerTextOf = (f: KisFact): string =>
  [f.responseBody ?? '', ...Object.values(f.responseHeaders ?? {}).map(String)]
    .join('\n')
    .toLowerCase()

/**
 * Whether the decoy was answered with a record made for it that holds nothing yet: it lists no entry, and each value is
 * empty, the name it sent, a time, an id no other exchange up to then held, or a default that the probe's own answer states
 * in the same place. A serial the create drew is indistinguishable from a count, so it is refused.
 */
function isFreshEmptyRecord(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { fact, name }: Decoy,
): boolean {
  const scalars = recordScalarsOf(fact)
  const text = answerTextOf(fact)
  if (scalars === null || mintedValuesOf(snapshot).some(v => text.includes(v.toLowerCase())))
    return false
  const { precedes } = windowOf(snapshot, probe)
  const known = knownIdentitiesOf(snapshot)
  const theirs = jsonScalarsIn(probeJsonOf(probe), '', (parent, member, i) =>
    JSON.stringify([parent, member ?? i]),
  )
  const defaults = new Map<string, unknown>(theirs)
  const isNew = (value: string): boolean =>
    readsAsIssued(value.toLowerCase()) &&
    snapshot.facts.every(
      f =>
        f === fact ||
        (precedes(fact, f) && f !== probe) ||
        !`${requestTextOf(f)}\n${answerTextOf(f)}`.includes(value.toLowerCase()),
    )
  return [...scalars].every(([place, value]) => {
    if (value === null || value === '' || value === 0 || typeof value === 'boolean') return true
    if (known.has(selfIdNorm(String(value)))) return false
    if (String(value) === name || defaults.get(place) === value) return true
    return typeof value === 'string' && (isTimestamp(value) || isNew(value))
  })
}

function probeJsonOf(probe: KisFact): unknown {
  const parsed = parseJsonSafe(probe.responseBody)
  return parsed.ok ? parsed.value : null
}

/**
 * The decoy a lookup-or-create answered with a new empty record: the operation makes a record for any name, so what it
 * answered the probe is the record of the owner it named, and not what everyone is told. Whether that record is kept back
 * from anyone else is the caller's to show.
 */
export function freshObjectDecoyOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  owners: ReadonlySet<string>,
): KisFact | null {
  const decoys = decoysOf(snapshot, probe, owners)
  return decoys.find(decoy => isFreshEmptyRecord(snapshot, probe, decoy))?.fact ?? null
}

/** What `probe` is measured against: a refused decoy, else one answered with a new empty record. */
export function decoyBaselineOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  owners: ReadonlySet<string>,
): DecoyBaseline | null {
  const refused = decoySelectorRefusalOf(snapshot, probe, owners)
  if (refused !== null) return { kind: 'auth_refused', exchangeId: refused.exchangeId }
  const fresh = freshObjectDecoyOf(snapshot, probe, owners)
  return fresh === null
    ? null
    : { kind: 'fresh_empty_record', exchangeId: fresh.exchangeId, canaryAbsent: true }
}

/**
 * Which recorded exchanges can have changed the state a set of reads was answered from. Every lab fork is its own copy of
 * the target, so what ran on one fork never touched a read of another fork or of the live target. The state never crosses,
 * but a VALUE may: a signed token shown on one fork can be presented on the next. So an exchange is set aside only when
 * every read is host-attested off its fork (the kernel's `onForeignFork`) and it handed none of them a value they sent.
 *
 * The live target is never set aside (a later fork may copy it), nor is anything of an unattested universe (fail closed).
 */
import { isSensitiveHttpHeaderName, REDACTED } from '../../../secret-redaction.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { htmlFormScopes, htmlWireValues } from '../../core/http/html-wire-codec.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import { statusFramesNoContent } from '../../kernel/evidence-view/wire-completeness.ts'
import { isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import { namesToken } from '../../kernel/support/response-leaves.ts'
import {
  handleUniverseOf,
  onForeignFork,
  opaqueRun,
} from '../../kernel/support/tenancy-foreign-fork.ts'
import { percentDecode } from '../../kernel/support/tenancy-grant-scope-helpers.ts'
import { shortItemId } from '../../kernel/support/tenancy-handover-planes.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import { isPlainOkStatus } from '../../protocol/wire-outcome.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
} from '../coding-prove/support/json-leaves.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import type { KisProberIdentity } from '../replay/kernel-input-custody-codec.ts'
import { toOracleExchange } from '../replay/kernel-input-snapshot-hydrator.ts'
import { kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import {
  fingerprintOf,
  sealCredential,
  sealedSpansOf,
  showsSealedCredential,
} from '../replay/kis-fingerprint.ts'
import { wholeJsonPrefixOf } from './cut-json-prefix.ts'
import {
  linkWithoutDeclaredWords,
  pathWithoutDeclaredWords,
  type DeclaredRouteReader,
} from './declared-route-words.ts'
import { argumentReadingsOf } from './exact-object-args.ts'
import { formPartsOf } from './form-part-values.ts'
import { readsAsIssued } from './issued-capability.ts'
import { perFact } from './per-fact-memo.ts'
import { isRecordAddressing, isRevocationReceipt } from './record-id-handover.ts'
import { responseLeavesOf } from './wire-answer.ts'
import { decodedRequestOf, objectArgsOf, requestTextOf } from './wire-request.ts'

/** Where one exchange ran: the live target, one lab fork, or nowhere the host attests. */
export type StateUniverse = NonNullable<KisFact['stateUniverse']>

const UNATTESTED: StateUniverse = Object.freeze({ kind: 'unattested' })

/** A recorded broker row's universe id (`null`: unattested), or `undefined` for an exchange the run never recorded. */
export type RowUniverseReader = (exchangeId: string) => string | null | undefined

/** The universe a broker row's recorded id names; a row that records none (`null`, or no such field) is unattested. */
export function rowStateUniverseOf(rowUniverse: string | null | undefined): StateUniverse {
  if (rowUniverse === null || rowUniverse === undefined) return UNATTESTED
  return rowUniverse === CANONICAL_UNIVERSE
    ? { kind: 'canonical' }
    : { kind: 'fork', forkId: rowUniverse }
}

/** The universe a sealed fact states (none stated: unattested). */
export const stateUniverseOf = (fact: KisFact): StateUniverse => fact.stateUniverse ?? UNATTESTED

/**
 * Two exchanges answered from one state: both on the live target, both on one fork, or both unattested (an offline or
 * in-round capsule states no universe at all). An attested universe never equals an unattested one, nor a fork the live
 * target it was copied from.
 */
export function sameUniverse(a: StateUniverse, b: StateUniverse): boolean {
  switch (a.kind) {
    case 'canonical':
    case 'unattested':
      return a.kind === b.kind
    case 'fork':
      return b.kind === 'fork' && a.forkId === b.forkId
    default:
      return assertNever(a, 'StateUniverse')
  }
}

/** `read` shows the state `probe` acted on, so the two may be compared. */
export const comparableReadWith = (probe: KisFact, read: KisFact): boolean =>
  sameUniverse(stateUniverseOf(probe), stateUniverseOf(read))

/** The universe of a fact: its broker row's, unless the fact's own seal names another one (then nobody's: fail closed). */
function universeOf(fact: KisFact, rowUniverse: string | null | undefined): StateUniverse {
  const sealed = stateUniverseOf(fact)
  if (rowUniverse === undefined) return sealed
  const recorded = rowStateUniverseOf(rowUniverse)
  if (sealed.kind === 'unattested') return recorded
  return sameUniverse(sealed, recorded) ? recorded : UNATTESTED
}

/** `fact` naming the universe the broker recorded it on. */
export const withRowUniverse = (fact: KisFact, rowUniverseOf: RowUniverseReader): KisFact => ({
  ...fact,
  stateUniverse: universeOf(fact, rowUniverseOf(fact.exchangeId)),
})

const oracleExchangeOf = perFact(toOracleExchange)

/** `f` ran on a lab fork that every one of `reads` is attested off: its state reached none of them. */
export function ranOnForeignFork(f: KisFact, reads: readonly KisFact[]): boolean {
  return (
    handleUniverseOf(oracleExchangeOf(f)).kind === 'fork' &&
    onForeignFork(oracleExchangeOf(f), reads.map(oracleExchangeOf))
  )
}

const NO_ORIGIN = 'http://base.invalid'

/**
 * What a link or a path names: its decoded segments, query values and fragment, folded. Its authority only says where it
 * points, and the path as a whole is a route.
 */
function linkValuesOf(link: string): string[] {
  if (!URL.canParse(link, NO_ORIGIN)) return []
  const { pathname, searchParams, hash } = new URL(link, NO_ORIGIN)
  const segments = [...pathname.split('/'), hash.slice(1)].map(percentDecode)
  // A bare `?token` names nothing: the name is itself the value.
  const pairs = [...searchParams].map(([name, v]) => (v === '' ? name : v))
  return [...segments, ...pairs].map(v => v.toLowerCase())
}

/** `value` whole and folded, and what it names as a link (a token shown inside an invite link is presented on its own). */
const wholeValuesOf = (value: string): string[] => [
  value.trim().toLowerCase(),
  ...linkValuesOf(value.trim()),
]

/** A header's value whole, and each credential or `name=value` its list grammar carries (`Bearer <token>`, `a=<token>; b=1`). */
export function headerValuesOf(value: string): string[] {
  const words = value.replaceAll(';', ' ').replaceAll(',', ' ').split(' ').filter(Boolean)
  return [value, ...words, ...words.map(w => w.slice(w.indexOf('=') + 1))]
}

/** The strings and numbers of a decoded JSON value, folded. `null`: past the registered walk budget. */
function jsonScalarsOf(value: unknown): readonly string[] | null {
  try {
    return scalarLeaves(value).flatMap(([, v]) =>
      typeof v === 'boolean' ? [] : [String(v).toLowerCase()],
    )
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return null
    throw err
  }
}

/** Every value a multipart form presents, a field that holds a JSON document read as one too. `null`: `formPartsOf`. */
function formValuesOf(f: KisFact): Pick<Presented, 'values' | 'files'> | null {
  const form = formPartsOf(f)
  if (form === null) return null
  const values: string[] = []
  for (const value of [...form.fields, ...form.files]) {
    const parsed = parseJsonSafe(value)
    const scalars = parsed.ok ? jsonScalarsOf(parsed.value) : []
    if (scalars === null) return null
    for (const scalar of scalars) values.push(scalar)
  }
  return {
    values: new Set([...form.fields, ...values]),
    files: form.files.flatMap(raw => [raw, percentDecode(raw)]).map(raw => raw.toLowerCase()),
  }
}

/** Who put a value on a request. */
type PresentedPlane =
  /** The host, in a header its vault or cookie jar filled: the sender's own session, which never leaves its fork. */
  | 'vault_auth_header'
  /** Anything else: the path, the query, the body, or a header the script set. */
  | 'request_non_vault'

const PRESENTED_PLANES: readonly PresentedPlane[] = ['vault_auth_header', 'request_non_vault']

/** What one request presents. */
interface Presented {
  /** Whole values, folded, whichever plane sent them. */
  readonly values: ReadonlySet<string>
  /** The same values by plane; one that both planes sent is in both. */
  readonly planes: Readonly<Record<PresentedPlane, ReadonlySet<string>>>
  /** The folded bytes of its file parts: a value may sit anywhere inside one, and nothing says which values do. */
  readonly files: readonly string[]
}

/** Every query value a request sent, recorded beside its path or on it. A bare `?token` is itself the value. */
const queryValuesOf = perFact((f): readonly string[] => {
  const onPath = URL.canParse(f.path, NO_ORIGIN) ? new URL(f.path, NO_ORIGIN).searchParams : []
  const pairs = [...kisQueryPairsOf(f), ...onPath]
  return [...new Set(pairs.map(([name, value]) => (value === '' ? name : value).trim()))]
})

/**
 * The headers of `f` (lower-cased) the host filled with the sender's own session. `attestedAuthHeaders` alone cannot say:
 * a view read off the fact log lists the credential headers the script set beside the vault's, and one of those may carry
 * a token another fork minted. So every value the broker recorded on the header must be bound to the persona's vault. A
 * listed name it recorded no value for is the label the round view gives the vault's headers, but only while a bound
 * header goes unlisted (the fact log lists them all). A script's `Cookie` is never listed. No custody: the script's.
 */
function hostFilledHeadersOf(f: KisFact): ReadonlySet<string> {
  const listed = new Set((f.attestedAuthHeaders ?? []).map(name => name.trim().toLowerCase()))
  const custody = f.wireAuthCustody?.kind === 'projected' ? f.wireAuthCustody.custody : null
  const binding = custody?.hostPersonaBinding
  const bound = new Set<string>(binding?.kind === 'persona' ? binding.atomHmacs : [])
  const sent = (custody?.wireCredentialAtoms ?? []).filter(atom => atom.carrier === 'header')
  const isLabelled = sent.some(atom => bound.has(atom.valueHmac) && !listed.has(atom.name))
  const isHostFilled = (name: string): boolean => {
    if (name === 'cookie') return true
    const own = sent.filter(atom => atom.name === name)
    return own.length === 0 ? isLabelled : own.every(atom => bound.has(atom.valueHmac))
  }
  return new Set([...listed].filter(isHostFilled))
}

/** What a request presents beside its path and what its query values name as links (`presentedValuesOf`). */
const presentedBesidePathOf = perFact((f): Presented | null => {
  const args = objectArgsOf(f, decodedRequestOf(f))
  const leaves = args === null ? null : argumentReadingsOf(args)
  const form = formValuesOf(f)
  if (leaves === null || form === null) return null
  const hostFilled = hostFilledHeadersOf(f)
  const headers: Record<PresentedPlane, string[]> = { vault_auth_header: [], request_non_vault: [] }
  for (const [name, value] of Object.entries(f.requestHeaders ?? {})) {
    if (isTransportHeaderKey(name)) continue
    const plane = hostFilled.has(name.trim().toLowerCase())
      ? 'vault_auth_header'
      : 'request_non_vault'
    for (const shown of headerValuesOf(String(value))) headers[plane].push(shown)
  }
  const query = queryValuesOf(f)
  // The decoded arguments repeat the query: such a leaf is read as the query value it is.
  const sent = [...leaves.values()].flat().filter(v => !query.includes(v.trim()))
  const vault = headers.vault_auth_header.flatMap(wholeValuesOf)
  const request = [
    ...query.map(v => v.toLowerCase()),
    ...[...headers.request_non_vault, ...sent, ...form.values].flatMap(wholeValuesOf),
  ]
  return presentedOf(vault, request, form.files)
})

const presentedOf = (
  vault: Iterable<string>,
  request: Iterable<string>,
  files: readonly string[],
): Presented => {
  const planes = { vault_auth_header: new Set(vault), request_non_vault: new Set(request) }
  return {
    values: new Set([...planes.request_non_vault, ...planes.vault_auth_header]),
    planes,
    files,
  }
}

/** What one request presents, by the links it was read with: its own, and what the declared routes leave of them. */
const presentedByLinksOf = perFact(() => new Map<string, Presented | null>())

/**
 * Every whole value a request presents: path segments, decoded query and body leaves, and non-transport header values
 * (never a header name). `null`: its arguments cannot be read whole. `path` and `queryLinks`: the request's path and query
 * values, or what is left of them; each query value also counts whole, as it was sent.
 */
export function presentedValuesOf(
  f: KisFact,
  path = f.path,
  queryLinks = queryValuesOf(f),
): Presented | null {
  const byLinks = presentedByLinksOf(f)
  const key = JSON.stringify([path, queryLinks])
  const known = byLinks.get(key)
  if (known !== undefined) return known
  const beside = presentedBesidePathOf(f)
  const presented =
    beside === null
      ? null
      : presentedOf(
          beside.planes.vault_auth_header,
          [...[path, ...queryLinks].flatMap(linkValuesOf), ...beside.planes.request_non_vault],
          beside.files,
        )
  byLinks.set(key, presented)
  return presented
}

/**
 * Every string and number an answer shows, folded (a bare `{"ok":true}` shows none): the scalar leaves of a JSON body, or
 * the runs of text of any other. `null`: it cannot be read whole.
 */
function shownValuesOf(f: KisFact): readonly string[] | null {
  if (carriesBrokerCutMark(f.responseHeaders) || f.responseBinary !== undefined) return null
  const parsed =
    f.responseBody === undefined && f.responseJson !== undefined
      ? { ok: true as const, value: f.responseJson }
      : parseJsonSafe(f.responseBody)
  if (parsed.ok) return jsonScalarsOf(parsed.value)
  if (f.responseBody?.trim() === '' || statusFramesNoContent(f.status)) return []
  const answer = responseLeavesOf(f)
  return answer.kind === 'markup' ? [...answer.leaves.values()] : null
}

/** `-1`, `-42`: a sort order or an offset, as enumerable as the 1-3 digit id behind its sign. */
const isSignedShortInt = (v: string): boolean => v.startsWith('-') && shortItemId(v.slice(1))

/** A bare origin (an `Origin` header, the head of every absolute link) only says where a request goes. */
const isBareOrigin = (v: string): boolean => URL.canParse(v) && new URL(v).origin === v

/**
 * `f` is a page with a form that its sender merely opened: a safe `200 text/html` read, recorded whole, that no host flag
 * calls a grant and that set no cookie and sent the client nowhere.
 */
const isInertFormPage = perFact((f): boolean => {
  if (!isSafeMethod(f.method) || f.isShareOrGrantMutation === true || f.shareGrant !== undefined)
    return false
  if (!isPlainOkStatus(f.status) || !hasMediaType(f.responseHeaders, 'text/html')) return false
  const header = (name: string): string => headerCI(f.responseHeaders, name)
  if (header('set-cookie') !== '' || header('location') !== '' || header('refresh') !== '')
    return false
  const html = f.responseBody
  return (
    typeof html === 'string' && !htmlWireValues(html).truncated && htmlFormScopes(html).length > 0
  )
})

/** Why an exchange of a foreign fork may still have handed a read a value it sent. */
type HandoverClause =
  /** Its answer issued a credential header. */
  | 'issued_credential_header'
  /** Its answer cannot be read whole. */
  | 'unreadable_answer'
  /** Its answer shows a sealed or redacted value the read may have presented. */
  | 'hidden_value_shown'
  /** The read cannot be read whole, and the answer showed something that could redeem. */
  | 'unreadable_read'
  /** The read presents a value the answer showed. */
  | 'shown_value_presented'

/** Why an exchange counts against a set of reads: the state it may share with them, or a value it may have handed on. */
export type ForkScopeClause =
  /** It, or one of the reads, ran on no universe the host attests. */
  | 'unattested_universe'
  /** It ran on the live target, which a later fork may copy. */
  | 'live_target'
  /** One of the reads ran on its own fork. */
  | 'same_fork'
  | HandoverClause

/** What the answer of one exchange shows, whichever read it may have reached. */
type ShownAnswer =
  /** It counts as handing a value on, whatever a read presents. */
  | {
      readonly kind: 'hands_on'
      readonly clause: 'issued_credential_header' | 'unreadable_answer'
    }
  | {
      readonly kind: 'shown'
      readonly values: readonly string[]
      /** One of `values` is sealed or redacted, and the request did not send it. */
      readonly hidesValue: boolean
      /** The value could redeem something, and the request did not present it itself. */
      readonly mayRedeem: (v: string) => boolean
    }

const issuesCredentialHeader = (f: KisFact): boolean =>
  [...CREDENTIAL_HEADERS].some(name => headerCI(f.responseHeaders, name) !== '')

/** `v` could redeem something: no short id, no bare origin. */
const isRedeemable = (v: string): boolean =>
  opaqueRun(v) && !isSignedShortInt(v) && !isBareOrigin(v)

const shownAnswerOf = perFact((f): ShownAnswer => {
  if (issuesCredentialHeader(f)) return { kind: 'hands_on', clause: 'issued_credential_header' }
  const answered = shownValuesOf(f)
  if (answered === null) return { kind: 'hands_on', clause: 'unreadable_answer' }
  const sent = requestTextOf(f)
  const values = [...answered, headerCI(f.responseHeaders, 'location').toLowerCase()]
  const own = presentedValuesOf(f)
  return {
    kind: 'shown',
    values,
    hidesValue: values.some(
      v => v.includes(REDACTED) || (showsSealedCredential(v) && !sent.includes(v)),
    ),
    mayRedeem: v => isRedeemable(v) && own?.values.has(v) !== true,
  }
})

/** The values an answer issued whole, and its whole text, raw and unescaped. */
interface IssuedValues {
  readonly whole: ReadonlySet<string>
  readonly texts: readonly string[]
}

/** Each shown value whole, what it names as a link, and its words. */
const tokensOf = (values: readonly string[]): string[] => [
  ...values.flatMap(wholeValuesOf),
  ...values.flatMap(v => v.split(/\s+/)),
]

/** Read apart from `shownAnswerOf`: only an answer compared with a read needs them. */
const issuedValuesOf = perFact((f): IssuedValues => {
  const shown = shownAnswerOf(f)
  if (shown.kind === 'hands_on') return { whole: new Set(), texts: [] }
  const { values, mayRedeem } = shown
  const text = values.join('\n')
  return {
    whole: new Set(tokensOf(values).filter(mayRedeem)),
    texts: [text, percentDecode(text)],
  }
})

/** A value the seal hid without a fingerprint, or one inside a text no seal could decode: it equals no recorded value. */
export const isIncomparable = (v: string): boolean =>
  v.includes(REDACTED) || (showsSealedCredential(v) && v.includes('%'))

/** Whether the state `read` ran on had itself issued the folded value `v` before `read` was sent. */
export type OwnStateReader = (read: KisFact, v: string) => boolean

/** The reader of a caller that holds no ordered record: every value another fork showed counts as handed over. */
export const NO_OWN_STATE: OwnStateReader = () => false

/** `f` may have sent `v`, whole or inside a longer value, or cannot be read whole. */
function maySend(f: KisFact, v: string): boolean {
  const presented = presentedValuesOf(f)
  return presented === null || [...presented.values, ...presented.files].some(s => s.includes(v))
}

/**
 * The values a JSON answer the broker cut had shown whole before the cut (`wholeJsonPrefixOf`), none of which its request
 * may have sent. They only credit the answer's own state with having issued one: as evidence of what another fork showed,
 * a cut answer stays unreadable (`shownAnswerOf`), since the part nobody saw may show anything.
 */
const prefixShownTokensOf = perFact((f): ReadonlySet<string> => {
  const isCutText = carriesBrokerCutMark(f.responseHeaders) && f.responseBinary === undefined
  if (!isCutText || f.responseBody === undefined || issuesCredentialHeader(f)) return new Set()
  const parsed = parseJsonSafe(wholeJsonPrefixOf(f.responseBody) ?? undefined)
  const shown = (parsed.ok ? jsonScalarsOf(parsed.value) : null) ?? []
  return new Set(tokensOf(shown).filter(v => isRedeemable(v) && !maySend(f, v)))
})

/** `f` without its credential headers: they say who sent it, and no answer lists them back. */
const besideCredentialHeadersOf = perFact((f): KisFact => ({
  ...f,
  requestHeaders: Object.fromEntries(
    Object.entries(f.requestHeaders ?? {}).filter(([name]) => !isSensitiveHttpHeaderName(name)),
  ),
}))

/** `maySend`, or `f` sent a value the seal hid somewhere it could be stored: that one may be `v`. */
const mayCarry = (f: KisFact, v: string): boolean =>
  maySend(f, v) ||
  [...(presentedValuesOf(besideCredentialHeadersOf(f))?.values ?? [])].some(isIncomparable)

/** What the run recorded that may have changed or shown the state a set of reads ran on. It must leave no exchange out. */
export interface RecordedState {
  /** Every exchange on the live target and on the reads' own forks, each naming its universe (`withRowUniverse`). */
  readonly facts: readonly KisFact[]
  /**
   * Every exchange of no attested universe. It may have run on any state, so it vouches for no value, and a value it may
   * have sent is known to no state; what it cannot have sent stays as known as without it.
   */
  readonly unattestedSenders: readonly KisFact[]
}

/** No run is recorded, or its record cannot be read whole. */
export const NO_RECORDED_STATE: RecordedState = { facts: [], unattestedSenders: [] }

/** What the run knows of its own state beside one capsule. */
export interface RunStateHistory extends RecordedState {
  /** `a` completed before `b` was sent, on the run's own record: the stamps of two capsules never compare. */
  readonly recordedBefore: (a: KisFact, b: KisFact) => boolean
  /** Who the run's principals are (handles, emails), set up before any fork was copied. Only an attested entry counts. */
  readonly personaIdentities: readonly KisProberIdentity[]
}

/** The history of a capsule read on its own: its facts alone say what its state showed. */
const NO_RUN_HISTORY: RunStateHistory = {
  ...NO_RECORDED_STATE,
  recordedBefore: () => false,
  personaIdentities: [],
}

/** The host stamped when `f` was sent and when it completed. */
const isStamped = (f: KisFact): boolean =>
  typeof f.sentOrder === 'number' && typeof f.doneOrder === 'number'

/** The answer of `f` showed `v` whole, and its request had not sent it. */
const hasIssued = (f: KisFact, v: string): boolean =>
  issuedValuesOf(f).whole.has(v) || prefixShownTokensOf(f).has(v)

/**
 * What `facts` and the run's `history` show of each read's own state. A value is known to it when an earlier exchange of
 * one attested state (the read's own fork, or the live target it was copied from) showed it and had not sent it. A value
 * some request may have carried into that state first (minted on another fork, stored here, then listed) is not, nor is
 * one no order places, nor one an exchange of no attested universe may have sent, whenever it ran. An answer the broker
 * cut still issues what it showed whole (`prefixShownTokensOf`). The identity of a provisioned principal stands on every copy, so no exchange need show it.
 */
export function ownStateReaderOf(
  facts: readonly KisFact[],
  isBefore: (a: KisFact, b: KisFact) => boolean,
  history: RunStateHistory = NO_RUN_HISTORY,
): OwnStateReader {
  const inCapsule = new Set(facts.map(f => f.exchangeId))
  const earlier = history.facts.filter(f => !inCapsule.has(f.exchangeId))
  const recorded = [...facts, ...earlier]
  const outside = new Set(earlier)
  const unattested = [
    ...recorded.filter(f => stateUniverseOf(f).kind === 'unattested'),
    ...history.unattestedSenders,
  ]
  /**
   * `a` completed before `b` was sent. The host stamps of one round decide wherever they compare, overlapping requests
   * included; any other pair (an earlier write the capsule carries, an exchange outside it) stands on the run's record.
   */
  const precedes = (a: KisFact, b: KisFact): boolean => {
    if (!outside.has(a) && !outside.has(b)) {
      if (isBefore(a, b)) return true
      if (isBefore(b, a) || (isStamped(a) && isStamped(b))) return false
    }
    return history.recordedBefore(a, b)
  }
  const identities = new Set(
    history.personaIdentities.flatMap(p =>
      p.kind === 'attested' ? p.identities.map(id => id.trim().toLowerCase()) : [],
    ),
  )
  const isOwnState = (f: KisFact, read: KisFact): boolean => {
    const [from, at] = [stateUniverseOf(f), stateUniverseOf(read)]
    if (at.kind === 'unattested' || from.kind === 'unattested') return false
    return from.kind === 'canonical' || sameUniverse(from, at)
  }
  const ownStateOf = perFact(read => recorded.filter(f => f !== read && isOwnState(f, read)))
  return (read, v) => {
    if (isIncomparable(v) || stateUniverseOf(read).kind === 'unattested') return false
    if (identities.has(v)) return true
    const own = ownStateOf(read)
    const issuers = own.filter(f => precedes(f, read) && hasIssued(f, v))
    if (issuers.length === 0 || unattested.some(f => mayCarry(f, v))) return false
    return issuers.some(i => own.every(f => f === i || precedes(i, f) || !maySend(f, v)))
  }
}

/** What a read presents beside the words its declared route spells out. */
const presentedByOf =
  (routes: DeclaredRouteReader) =>
  (read: KisFact): Presented | null =>
    presentedValuesOf(
      read,
      pathWithoutDeclaredWords(read, routes),
      queryValuesOf(read).map(v => linkWithoutDeclaredWords(v, read, routes)),
    )

/**
 * Whether `f` may have handed one of `reads` a value it sent, and how (`null`: it did not): a whole value the read
 * presents that `f` showed anywhere (a token inside a JSON message, a page or a link alike), never sent itself, and that
 * could redeem something (the kernel's `opaqueRun`: never a 1-3 digit id, a year or a short word; nor such an id behind a
 * minus sign, `isSignedShortInt`; nor a bare origin). Between two forks it must also read as issued (`readsAsIssued`): a
 * date or a numbered name stands on every copy. Nor may the read's own state have issued it first (`ownStateReaderOf`): a
 * seeded id that another fork echoes came from no fork. An answer or a read that cannot be read whole, or an answer that
 * issued a credential (a sealed one no longer compares), counts as handing one. A `Set-Cookie` does not: the host keeps each
 * fork's sessions in that fork's own jar (`forkSessionKey`). Nor does a word the read's declared route spells out
 * (`pathWithoutDeclaredWords`): every client of the app sends it. Nor do the words of a declared route that a query
 * value links to (`linkWithoutDeclaredWords`). The same word anywhere else in the read still counts.
 *
 * Nor, between two forks, does the id of a record that the receipt of a `DELETE` echoes (`isRevocationReceipt`), when the read
 * only addresses that record by it.
 *
 * A form page its sender merely opened (`isInertFormPage`) often embeds a sealed value (an anti-forgery token). Only its
 * own sender saw it, so it counts when a read of that sender presents any value of unknown source that could redeem.
 */
function handoverClauseOf(
  f: KisFact,
  reads: readonly KisFact[],
  routes: DeclaredRouteReader,
  isKnown: OwnStateReader,
): HandoverClause | null {
  const shown = shownAnswerOf(f)
  if (shown.kind === 'hands_on') return shown.clause
  const { mayRedeem } = shown
  const presentedBy = presentedByOf(routes)
  if (shown.hidesValue) {
    const mayPresentHidden = (read: KisFact): boolean => {
      if (read.actorPersona && f.actorPersona && read.actorPersona !== f.actorPersona) return false
      const presented = presentedBy(read)
      if (presented === null || presented.files.length > 0) return true
      return [...presented.values].some(mayRedeem)
    }
    if (!isInertFormPage(f) || reads.some(mayPresentHidden)) return 'hidden_value_shown'
  }
  return presentedClauseOf(f, reads, presentedBy, mayRedeem, isKnown)
}

/** `v` without the punctuation around it (a code that ends a sentence). */
function bareWordOf(v: string): string {
  const isMark = (ch: string | undefined): boolean =>
    ch !== undefined && ch.toLowerCase() === ch.toUpperCase() && !(ch >= '0' && ch <= '9')
  let [from, to] = [0, v.length]
  while (from < to && isMark(v[from])) from += 1
  while (to > from && isMark(v[to - 1])) to -= 1
  return v.slice(from, to)
}

/** Tells of a value `read` presents, whole or inside a file, whether `f` showed it and it may have come from there. */
function shownReaderOf(
  f: KisFact,
  read: KisFact,
  mayRedeem: (v: string) => boolean,
  isKnown: OwnStateReader,
): { readonly isShown: (v: string) => boolean; readonly isInFiles: (p: Presented) => boolean } {
  const { whole, texts } = issuedValuesOf(f)
  const isForeign = ranOnForeignFork(f, [read])
  const mayCross = (v: string): boolean => !isForeign || (readsAsIssued(v) && !isKnown(read, v))
  const isShown = (v: string): boolean =>
    (whole.has(v) || (mayRedeem(v) && texts.some(t => namesToken(t, v)))) && mayCross(v)
  const isInFiles = ({ files }: Presented): boolean => {
    const inFile = (v: string): boolean =>
      mayRedeem(v) && files.some(file => file.includes(v)) && mayCross(v)
    return files.length > 0 && [...whole].some(v => inFile(v) || inFile(bareWordOf(v)))
  }
  return { isShown, isInFiles }
}

/** Whether one of `reads` presents a value `f` showed, or cannot be read whole while `f` showed one that could redeem. */
function presentedClauseOf(
  f: KisFact,
  reads: readonly KisFact[],
  presentedBy: (read: KisFact) => Presented | null,
  mayRedeem: (v: string) => boolean,
  isKnown: OwnStateReader,
): 'unreadable_read' | 'shown_value_presented' | null {
  if (issuedValuesOf(f).whole.size === 0) return null
  for (const read of reads) {
    const presented = presentedBy(read)
    if (presented === null) return 'unreadable_read'
    const { isShown, isInFiles } = shownReaderOf(f, read, mayRedeem, isKnown)
    const handed = [...presented.values].filter(isShown)
    const isEchoedId =
      isRevocationReceipt(f) && ranOnForeignFork(f, [read]) && isRecordAddressing(f, read, handed)
    if ((handed.length > 0 && !isEchoedId) || isInFiles(presented)) return 'shown_value_presented'
  }
  return null
}

/**
 * No recorded value ties `f` to `read`, whatever universe each ran on: the request of `f` can be read whole (a file it
 * uploaded cannot), and its answer handed `read` nothing it sent. An exchange that cannot be read whole may hide a tie (fail closed).
 */
export const handedNothingTo = (
  f: KisFact,
  read: KisFact,
  routes: DeclaredRouteReader,
  isKnown: OwnStateReader,
): boolean =>
  presentedValuesOf(f)?.files.length === 0 && handoverClauseOf(f, [read], routes, isKnown) === null

/**
 * The values `read` presents that `page` showed, when `page` is a form page its sender merely opened on the very state
 * `read` ran on. `null`: it is no such page, or one of the two cannot be read whole, a file upload included.
 */
export function formPageValuesOf(
  page: KisFact,
  read: KisFact,
  routes: DeclaredRouteReader,
  isKnown: OwnStateReader,
): readonly string[] | null {
  if (!isInertFormPage(page) || !comparableReadWith(read, page)) return null
  const shown = shownAnswerOf(page)
  const presented = presentedByOf(routes)(read)
  if (shown.kind === 'hands_on' || presented === null || presented.files.length > 0) return null
  if (presentedValuesOf(page)?.files.length !== 0) return null
  return [...presented.values].filter(shownReaderOf(page, read, shown.mayRedeem, isKnown).isShown)
}

/**
 * The values `read` presents that the answer of `f` showed and that could redeem something, whatever universe each ran on.
 * `null`: one of the two cannot be read whole, or hides a value that equals nothing and so may be another one.
 */
export function handedValuesOf(
  f: KisFact,
  read: KisFact,
  routes: DeclaredRouteReader,
): readonly string[] | null {
  const shown = shownAnswerOf(f)
  const presented = presentedByOf(routes)(read)
  if (shown.kind === 'hands_on' || presented === null || presented.files.length > 0) return null
  if (presentedValuesOf(f)?.files.length !== 0 || shown.values.some(isIncomparable)) return null
  if ([...presented.planes.request_non_vault].some(isIncomparable)) return null
  return [...presented.values].filter(shownReaderOf(f, read, shown.mayRedeem, NO_OWN_STATE).isShown)
}

/** Where a value one request presents came from, when the answer it is held against hid a value that equals nothing. */
type PresentedTokenOrigin =
  /** The host minted it: no answer can have issued it. */
  | 'host_canary'
  /** The host's vault put it on the request: the sender's own session, which never crosses forks (`forkSessionKey`). */
  | 'vault_session'
  /** The state the request ran on had already shown it (`ownStateReaderOf`). */
  | 'own_universe_shown'
  /** Nothing recorded says where it came from: the hidden value may be it. */
  | 'unattributed_capability'

/** Whose value a request presents, as far as the host itself can say; a hidden one is hidden for the same reason. */
export type RedactionSource =
  /** The host minted it, and it is recorded as minted or as the seal of that mint. */
  | 'host_mint'
  /** The host's vault filled the header it is in, or it equals a value the vault put on the same request. */
  | 'vault_secret'
  /** Nobody the host knows: a bare placeholder outside a vault header always, whatever stands beside it. */
  | 'unknown'

/** `mints`: the host's own values, folded, each also as its seal (`foldedMintsOf`). */
export function redactionSourceOf(
  v: string,
  plane: PresentedPlane,
  { planes }: Presented,
  mints: ReadonlySet<string>,
): RedactionSource {
  switch (plane) {
    case 'vault_auth_header':
      return 'vault_secret'
    case 'request_non_vault':
      // First: a placeholder equals nothing, not even a mint or a vault value that is recorded as one too.
      if (isIncomparable(v)) return 'unknown'
      if (mints.has(v)) return 'host_mint'
      return planes.vault_auth_header.has(v) ? 'vault_secret' : 'unknown'
    default:
      return assertNever(plane, 'PresentedPlane')
  }
}

export const foldedMintsOf = (hostMints: readonly string[]): ReadonlySet<string> =>
  new Set(
    hostMints
      .map(mint => mint.trim())
      .flatMap(mint => [mint, sealCredential(mint, fingerprintOf)])
      .map(mint => mint.toLowerCase()),
  )

/** Where the value `v` that `read` presents came from, `source` being what the host says of it. */
function presentedTokenOriginOf(
  v: string,
  source: RedactionSource,
  read: KisFact,
  isKnown: OwnStateReader,
): PresentedTokenOrigin {
  switch (source) {
    case 'host_mint':
      return 'host_canary'
    case 'vault_secret':
      return 'vault_session'
    case 'unknown':
      return !isIncomparable(v) && isKnown(read, v)
        ? 'own_universe_shown'
        : 'unattributed_capability'
    default:
      return assertNever(source, 'RedactionSource')
  }
}

/** A value of this origin may be one another fork's answer hid. */
function mayBeHidden(origin: PresentedTokenOrigin): boolean {
  switch (origin) {
    case 'host_canary':
    case 'vault_session':
    case 'own_universe_shown':
      return false
    case 'unattributed_capability':
      return true
    default:
      return assertNever(origin, 'PresentedTokenOrigin')
  }
}

/**
 * `f` ran on a lab fork every one of `reads` is attested off, its answer shows a value the capsule seal hid, and none of
 * `reads`, whoever sent it, presented that value or any other `f` showed. A sealed value keeps one fingerprint across a
 * capsule, so it is compared like a readable one. A placeholder (`[redacted]`) equals nothing: beside one, a read that
 * presents any value of unknown source that could have been issued may present it, as may one that cannot be read whole or
 * uploads a file. A placeholder in a header the host filled is the sender's own session (`PresentedPlane`), never that
 * value; one anywhere else may be. `PresentedTokenOrigin` lists the known sources; `hostMints` are the values the host itself minted.
 */
export function hidValueNonePresented(
  f: KisFact,
  reads: readonly KisFact[],
  routes: DeclaredRouteReader,
  isKnown: OwnStateReader,
  hostMints: readonly string[],
): boolean {
  const shown = shownAnswerOf(f)
  if (shown.kind === 'hands_on' || !shown.hidesValue || !ranOnForeignFork(f, reads)) return false
  const { mayRedeem, values } = shown
  const presentedBy = presentedByOf(routes)
  if (presentedClauseOf(f, reads, presentedBy, mayRedeem, isKnown) !== null) return false
  const hidesIncomparable = values.some(isIncomparable)
  // A seal may stand beside its label (`token=kis-fp-..`), and a request presents the seal alone.
  const sealed = [...issuedValuesOf(f).whole]
    .filter(showsSealedCredential)
    .flatMap(s => [s, ...sealedSpansOf(s).map(([start, end]) => s.slice(start, end))])
  const mints = foldedMintsOf(hostMints)
  return reads.every(read => {
    const presented = presentedBy(read)
    if (presented === null || presented.files.length > 0) return false
    const redeemable = [...presented.values].filter(mayRedeem)
    if (redeemable.some(v => sealed.some(s => v.includes(s)))) return false
    if (!hidesIncomparable) return true
    // `f` having sent a placeholder too (its own session) does not make it the one `read` sends.
    const mayBeIssued = (v: string): boolean =>
      isIncomparable(v) || (mayRedeem(v) && readsAsIssued(v))
    return !PRESENTED_PLANES.some(plane =>
      [...presented.planes[plane]].some(v => {
        if (!mayBeIssued(v)) return false
        const source = redactionSourceOf(v, plane, presented, mints)
        return mayBeHidden(presentedTokenOriginOf(v, source, read, isKnown))
      }),
    )
  })
}

/** Why what `f` did may have changed what `reads` were answered (`null`: it cannot have). */
export function forkScopeClauseOf(
  f: KisFact,
  reads: readonly KisFact[],
  routes: DeclaredRouteReader,
  isKnown: OwnStateReader,
): ForkScopeClause | null {
  if (ranOnForeignFork(f, reads)) return handoverClauseOf(f, reads, routes, isKnown)
  const at = stateUniverseOf(f)
  switch (at.kind) {
    case 'canonical':
      return 'live_target'
    case 'unattested':
      return 'unattested_universe'
    case 'fork':
      // An empty fork id attests nothing, so neither does a read that shares it.
      return at.forkId !== '' && reads.some(r => sameUniverse(at, stateUniverseOf(r)))
        ? 'same_fork'
        : 'unattested_universe'
    default:
      return assertNever(at, 'StateUniverse')
  }
}

/**
 * Why what `f` did may have changed `read`, a policy fact of a fork the probe never ran on. A form page its sender merely
 * opened (`isInertFormPage`) changed no state there, so only a value it handed on counts.
 */
export const evidenceScopeClauseOf = (
  f: KisFact,
  read: KisFact,
  routes: DeclaredRouteReader,
  isKnown: OwnStateReader,
): ForkScopeClause | null =>
  isInertFormPage(f)
    ? handoverClauseOf(f, [read], routes, isKnown)
    : forkScopeClauseOf(f, [read], routes, isKnown)

/** Whether what `f` did may have changed what `reads` were answered, by the shared state or by any value it showed. */
export const mayHaveReached = (
  f: KisFact,
  reads: readonly KisFact[],
  routes: DeclaredRouteReader,
): boolean => forkScopeClauseOf(f, reads, routes, NO_OWN_STATE) !== null

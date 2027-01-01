/**
 * What makes an access-control / tenancy object public: an anonymous answer that served the probed record. Pure over
 * recorded host facts; importers read it through `wire-facts.ts`.
 */
import { isDeepStrictEqual } from 'node:util'
import { assertNever } from '../../../shared/run-status.ts'
import {
  classifyAntiForgeryFormField,
  CREDENTIAL_HEADERS,
  isRfcShapingHeader,
} from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import { statusFramesNoContent } from '../../kernel/evidence-view/wire-completeness.ts'
import { selfIdNorm } from '../../kernel/support/response-leaves.ts'
import { argumentReadingsOf, exactReplyLeaves } from './exact-object-args.ts'
import { authDenialOf, foldOutcome, foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { kisPayloadOf } from '../replay/kis-capsule-arms.ts'
import { kisPlantedCustodyRowsOf } from '../replay/kis-planted-row-codec.ts'
import { publicServeBearingOf } from '../coding-prove/prove-oracle-routing.ts'
import { isCredentialFree, withholdingRefusalOf } from './anonymous-read-corroboration.ts'
import { comparableReadWith } from './fork-universe-scope.ts'
import { anonBatchWithholdsProbedCalls } from './jsonrpc-batch-anon-withheld.ts'
import {
  isAnonymousKisFact,
  decodedRequestOf,
  sameOperationFactsOf,
  maskMinted,
  mintedValuesOf,
  objectArgsOf,
  probedObjectOf,
} from './wire-request.ts'
import {
  outcomeExchangeOf,
  responseLeavesOf,
  servingOf,
  isBinaryDataFreeRefusal,
  isDataFreeRefusal,
  leafCarries,
} from './wire-answer.ts'

/**
 * A sealed 2xx makes its object public. A state change was performed whatever it returned (`204`, `{"ok":true}`), unless
 * the protocol envelope refused it. A non-empty binary body is data, though no codec reads it, unless
 * it still reads as a data-free refusal (`isBinaryDataFreeRefusal`). Any other read must have served data: never a `204`,
 * a data-free protocol refusal, nor a recorded body projecting no leaf (empty, `{}`); a fact with no body custody at all,
 * a broker-cut, truncated or oversized (`unread`) body, or any projected leaf does (fail closed toward the veto).
 */
export function servesAnonymously(f: KisFact): boolean {
  if (!outcomeIsOk(foldStatus(f.status))) return false
  if (f.responseBinary !== undefined && f.responseBinary.bodyBase64 !== '')
    return !isBinaryDataFreeRefusal(f)
  if (!decodedRequestOf(f).isReadOperation) return !isDataFreeRefusal(f)
  if (statusFramesNoContent(f.status)) return false
  if (
    f.responseBody === undefined &&
    f.responseJson === undefined &&
    f.responseBinary === undefined
  )
    return true
  if (carriesBrokerCutMark(f.responseHeaders)) return true
  const serving = servingOf(f)
  switch (serving.kind) {
    case 'unread':
      return true
    case 'data_free':
      return false
    case 'served':
      return responseLeavesOf(f).kind !== 'undecodable'
    default:
      return assertNever(serving, 'ReplyServing')
  }
}

/** What one sealed credential plane holds: nothing, only the host's own guest cookies, or anything else. */
type SealedPlane = 'empty' | 'guest' | 'credential'

const sealedPlaneOf = (atomCount: number, isGuestOnly: boolean): SealedPlane =>
  atomCount === 0 ? 'empty' : isGuestOnly ? 'guest' : 'credential'

/**
 * The broker custody of `f`. A guest cookie is one the server handed the host's own signed-out jar; settlement has
 * already dropped the stamp of a value that a signed-in request of the run also carried.
 */
function wirePlaneOf({ wireAuthCustody: wire }: KisFact): SealedPlane {
  if (wire?.kind !== 'projected') return 'empty'
  const { wireCredentialAtoms: atoms, guestAtomHmacs, hostPersonaBinding } = wire.custody
  const guest = new Set<string>(guestAtomHmacs ?? [])
  const isGuestOnly =
    hostPersonaBinding.kind === 'unbound' &&
    atoms.every(a => a.carrier === 'cookie' && guest.has(a.valueHmac))
  return sealedPlaneOf(atoms.length, isGuestOnly)
}

function armPlaneOf({ armIdentity: arm }: KisFact): SealedPlane {
  if (arm?.kind !== 'attested') return 'empty'
  const isGuestOnly =
    arm.principal.kind === 'anonymous' &&
    arm.atoms.every(a => a.carrier === 'cookie' && a.source.kind === 'jar_entry' && a.source.guest)
  return sealedPlaneOf(arm.atoms.length, isGuestOnly)
}

/**
 * Whether the host recorded a credential on the anonymous request `f`: a sealed atom (a forged header, a jar cookie bound
 * to no persona), a credential fingerprint or a credential header. A cookie any visitor is handed (a CSRF warm-up, a
 * consent or locale wall) is none, on condition that every sealed plane holds only such cookies. A plane an older capsule
 * never recorded shows nothing. `true` proves a credential; `false` proves none absent, as an application may read one from
 * any header or argument: {@link servesWithoutCredential} asks the wire for that.
 */
function carriesWireCredential(f: KisFact): boolean {
  const planes = [wirePlaneOf(f), armPlaneOf(f)]
  if (planes.includes('credential') || (f.credentialFingerprint ?? '').trim() !== '') return true
  const isGuest = planes.includes('guest')
  return [...CREDENTIAL_HEADERS].some(
    name => !(isGuest && name === 'cookie') && headerCI(f.requestHeaders, name) !== '',
  )
}

/**
 * {@link servesAnonymously} for a caller nobody signed in and no credential vouched for: the only serve that makes an
 * object public. An anonymous label on a request that sent a cookie or a token shows what that credential opens. So does
 * one whose same request, with a header or an argument left out, was refused on authentication ({@link bareRefusalOf}):
 * what it presented opened the door, whatever its name.
 */
export const servesWithoutCredential = (snapshot: KernelInputSnapshotV1, f: KisFact): boolean =>
  isAnonymousKisFact(snapshot, f) &&
  servesAnonymously(f) &&
  !carriesWireCredential(f) &&
  bareRefusalOf(snapshot, f) === null

/**
 * Whether an anonymous 2xx refutes the capsule's claim: an access-control / tenancy one (an object served to anonymous is
 * public there), never one that stands on its own custody (a header contract, browser execution, OOB or protocol state) or
 * IS the anonymous serve (missing authentication). Read off the route rows (`publicServeBearingOf`), for a kernel capsule
 * and a host gap alike. Not the `ReviewQuestion` scope: a missing-authentication review is `access_control` and an
 * economic one a `defect`, and a cross-site claim keeps this veto whichever scope it is reviewed in. An unknown name,
 * like an exchange-fact capsule (flow / tenancy / RBAC), stays refutable (fail closed).
 */
export function publicServeRefutes(s: KernelInputSnapshotV1): boolean {
  if (kisPayloadOf(s).kind === 'exchange_facts') return true
  const bearing = publicServeBearingOf(kisOracleIdentityOf(s))
  switch (bearing) {
    case 'refutes':
      return true
    case 'immaterial':
      return false
    default:
      return assertNever(bearing, 'PublicServeBearing')
  }
}

/**
 * What the capsule shows of who may read the probed object:
 *   - `withheld_elsewhere`: the exchange `refusalId` was refused it, or its private parent (`withholdingRefusalOf`). An
 *     anonymous serve beside that refusal is a missing check as likely as an open page, whoever sent the probe;
 *   - `public`: an anonymous caller was served it (the probe's exact operation and path), and no refusal says otherwise;
 *   - `unknown`: neither.
 */
export type ObjectExposure =
  | { readonly kind: 'public' }
  | { readonly kind: 'withheld_elsewhere'; readonly refusalId: string }
  | { readonly kind: 'unknown' }

export function objectExposureOf(snapshot: KernelInputSnapshotV1, probe: KisFact): ObjectExposure {
  const refusal = withholdingRefusalOf(snapshot, probe)
  if (refusal !== null) return { kind: 'withheld_elsewhere', refusalId: refusal.exchangeId }
  return { kind: anonymousServesOf(snapshot, probe).length > 0 ? 'public' : 'unknown' }
}

/** Every anonymous serve of the probe's exact operation and path, the probe's own included. */
export const anonymousServesOf = (
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): readonly KisFact[] =>
  sameOperationFactsOf(snapshot, probe).filter(
    f => f.path === probe.path && servesProbeAnonymously(snapshot, f, probe),
  )

/** The header names of `f` that say more than how to carry or shape the request. */
const tellingHeadersOf = (f: KisFact): readonly string[] =>
  Object.keys(f.requestHeaders ?? {}).filter(
    name => !isTransportHeaderKey(name) && !isRfcShapingHeader(name.trim().toLowerCase()),
  )

/**
 * `f` is the probe's request with something left out, and nothing changed or added. What is left out must be more than an
 * anti-forgery token: a public form refuses a request without one just the same. Two equal requests tell nothing apart.
 */
function presentsLessThan(snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean {
  const [mine, theirs] = [f, probe].map(x => objectArgsOf(x, decodedRequestOf(x)))
  if (!mine || !theirs) return false
  const minted = mintedValuesOf(snapshot)
  const isKept = (key: string): boolean =>
    Object.hasOwn(theirs, key) &&
    isDeepStrictEqual(maskMinted(mine[key], minted), maskMinted(theirs[key], minted))
  const isSameHeader = (name: string): boolean =>
    headerCI(f.requestHeaders, name) === headerCI(probe.requestHeaders, name)
  if (!Object.keys(mine).every(isKept) || !tellingHeadersOf(f).every(isSameHeader)) return false
  return (
    carriesWireCredential(probe) ||
    tellingHeadersOf(probe).some(name => name.toLowerCase() !== 'cookie' && !isSameHeader(name)) ||
    Object.entries(theirs).some(
      ([key, value]) =>
        !Object.hasOwn(mine, key) &&
        classifyAntiForgeryFormField(key, String(value)) !== 'canonical',
    )
  )
}

/**
 * The anonymous request without a credential that the probe's own operation, path and state refused on authentication, though
 * it asked for the same thing and only left out what the probe presented; `null`: the capsule seals none.
 */
export function bareRefusalOf(snapshot: KernelInputSnapshotV1, probe: KisFact): KisFact | null {
  return (
    sameOperationFactsOf(snapshot, probe).find(
      f =>
        f !== probe &&
        f.path === probe.path &&
        isCredentialFree(snapshot, f) &&
        !carriesWireCredential(f) &&
        authDenialOf(foldOutcome(outcomeExchangeOf(f), { envelope: false })).kind === 'denied' &&
        comparableReadWith(probe, f) &&
        presentsLessThan(snapshot, f, probe),
    ) ?? null
  )
}

/** An access-control / tenancy claim on a `public` object ({@link ObjectExposure}): no reviewer of any tier may argue it. */
export function probedObjectServedAnonymously(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): boolean {
  if (!publicServeRefutes(snapshot)) return false
  const exposure = objectExposureOf(snapshot, probe)
  switch (exposure.kind) {
    case 'public':
      return true
    case 'withheld_elsewhere':
    case 'unknown':
      return false
    default:
      return assertNever(exposure, 'ObjectExposure')
  }
}

/**
 * {@link servesWithoutCredential} scoped to `probe`'s own calls: an anonymous JSON-RPC batch refused (typed) a call the
 * probe was served, disclosing nothing that names it, never served the probe's object (`anonBatchWithholdsProbedCalls`),
 * nor did an anonymous protocol read served another record of the endpoint ({@link servedAnotherObject}).
 */
export function servesProbeAnonymously(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  probe: KisFact,
): boolean {
  return (
    servesWithoutCredential(snapshot, f) &&
    !anonBatchWithholdsProbedCalls(f, probe, mintedValuesOf(snapshot)) &&
    !servedAnotherObject(snapshot, f, probe)
  )
}

/**
 * How the capsule names the record `probe` was served, by the probe's own argument values:
 *   - `attested`: the primary key of a host-custody planted row, held by the object that carries that row's mint. The
 *     host knows this argument is the identity, so every other one is a view, a parent or a filter;
 *   - `echoed`: the minted object merely holds these arguments. A view (locale) is echoed exactly like an id;
 *   - `unnamed`: no argument is tied to a minted object.
 */
type RecordNaming =
  | { readonly kind: 'attested' | 'echoed'; readonly names: readonly string[] }
  | { readonly kind: 'unnamed' }

function recordNamingOf(
  snapshot: KernelInputSnapshotV1,
  args: readonly string[],
  record: ReadonlyMap<string, string>,
): RecordNaming {
  const minted = mintedValuesOf(snapshot)
  const attested = kisPlantedCustodyRowsOf(snapshot).flatMap(row => {
    const pk = selfIdNorm(row.pk)
    if (!minted.includes(row.plaintext) || !args.includes(pk)) return []
    return mintedRecordNames(record, [row.plaintext]).has(pk) ? [pk] : []
  })
  if (attested.length > 0) return { kind: 'attested', names: attested }
  const held = mintedRecordNames(record, minted)
  const echoed = args.filter(value => held.has(value))
  return echoed.length > 0 ? { kind: 'echoed', names: echoed } : { kind: 'unnamed' }
}

/**
 * Whether a call sending `sent` and shown `shown` provably read another record than the one `naming` names among the
 * probe's `args`.
 */
function readsAnotherRecord(
  naming: RecordNaming,
  args: readonly string[],
  sent: ReadonlySet<string>,
  shown: ReadonlySet<string>,
): boolean {
  switch (naming.kind) {
    case 'attested':
      return !naming.names.some(name => sent.has(name) || shown.has(name))
    case 'echoed':
      // Any shared argument may be the real id beside an echoed view, so none may be shared.
      return !args.some(value => sent.has(value)) && !naming.names.some(name => shown.has(name))
    case 'unnamed':
      return false
    default:
      return assertNever(naming, 'RecordNaming')
  }
}

/**
 * The anonymous protocol read `f` was served another record than `probe`. Two argument lists that differ, or share a
 * value, prove nothing alone: an argument may be an id, a view (locale, page size) or a filter. So the host asks all of:
 *   - both calls spell the same argument slots;
 *   - the whole anonymous JSON answer shows no mint;
 *   - neither `f` nor its answer names the record the probe was served (`recordNamingOf`, `readsAnotherRecord`).
 * A write, a capsule with no mint, a REST query argument or an answer the host cannot read whole keeps the veto.
 */
function servedAnotherObject(snapshot: KernelInputSnapshotV1, f: KisFact, probe: KisFact): boolean {
  if (![f, probe].every(x => decodedRequestOf(x).isReadOperation)) return false
  if ([f, probe].some(x => carriesBrokerCutMark(x.responseHeaders))) return false
  const [mine, theirs] = [argumentSlotsOf(snapshot, f), argumentSlotsOf(snapshot, probe)]
  if (mine === null || theirs === null || mine.size !== theirs.size) return false
  if ([...theirs.keys()].some(slot => !mine.has(slot))) return false
  const [answer, record] = [jsonReplyLeavesOf(f), jsonReplyLeavesOf(probe)]
  if (answer === null || record === null) return false
  if (mintedValuesOf(snapshot).some(mint => leafCarries(answer, mint))) return false
  const args = [...theirs.values()].flat()
  return readsAnotherRecord(
    recordNamingOf(snapshot, args, record),
    args,
    new Set([...mine.values()].flat()),
    new Set(answer.values()),
  )
}

/** The leaves of a JSON reply, ids spelled as {@link argumentSlotsOf} spells them; `null`: no JSON, or not exact. */
function jsonReplyLeavesOf(f: KisFact): ReadonlyMap<string, string> | null {
  const folded = responseLeavesOf(f)
  if (folded.kind !== 'json') return null
  return exactReplyLeaves(f.responseJson, f.responseBody)
}

/** The decoded protocol arguments of `f` by slot path, case-folded; `null`: a path-named or unreadable object. */
function argumentSlotsOf(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
): ReadonlyMap<string, readonly string[]> | null {
  const object = probedObjectOf(snapshot, f)
  return object.kind === 'args' ? argumentReadingsOf(JSON.parse(object.key)) : null
}

/**
 * The scalars held directly by an object that carries a host mint in itself or a nested object. An array on the way
 * (`#i`) breaks the tie: a list echoes its page or filter beside, or on, records it does not name.
 */
function mintedRecordNames(
  leaves: ReadonlyMap<string, string>,
  minted: readonly string[],
): ReadonlySet<string> {
  const wanted = minted.map(mint => mint.toLowerCase())
  const mintPaths = [...leaves].flatMap(([path, value]) =>
    !path.includes('#') && wanted.some(mint => value.includes(mint)) ? [path] : [],
  )
  const names = new Set<string>()
  for (const [path, value] of leaves) {
    const holder = path.slice(0, path.lastIndexOf('.') + 1)
    if (mintPaths.some(at => at.startsWith(holder))) names.add(value)
  }
  return names
}

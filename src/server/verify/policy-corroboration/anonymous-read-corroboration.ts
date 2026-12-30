/**
 * The one anonymous read of another principal's record that is no sign of a public object: the request carried no
 * credential, its answer shows a value the host planted as that principal's, which the request never sent, and the same
 * capsule seals a refusal of the same object on ANOTHER operation. The application keeps the object back there, so whether
 * this read was meant to be open is the reviewer's question. With no such refusal the object stays public.
 *
 * Only a refused read counts: a public page whose edits need a sign-in is public all the same. Pure over the sealed facts;
 * any doubt is `false`. It imports the sibling readings directly, never `wire-facts.ts`, which reads it.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import { leadPathTemplateOf } from '../../core/url/lead-operation-key.ts'
import { authDenialOf, foldOutcome, foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { isActorlessKisFact } from '../replay/kis-capsule-arms.ts'
import { comparableReadWith } from './fork-universe-scope.ts'
import { opaqueMintCarrierOf } from './opaque-mint-carrier.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import {
  isDataFreeRefusal,
  isTypedForbiddenFact,
  leafCarries,
  outcomeExchangeOf,
  responseLeavesOf,
} from './wire-answer.ts'
import { mintsOf } from './wire-prior-run.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  isSameOperation,
  namesProbedObject,
  requestTextOf,
} from './wire-request.ts'

/** The request is recorded with its headers, and none of them carries a credential. */
export const isCredentialFree = (snapshot: KernelInputSnapshotV1, f: KisFact): boolean =>
  isAnonymousKisFact(snapshot, f) &&
  f.requestHeaders !== undefined &&
  [...CREDENTIAL_HEADERS].every(name => headerCI(f.requestHeaders, name) === '')

const showsMint = (f: KisFact, mint: string): boolean => {
  const shown = responseLeavesOf(f)
  return (shown.kind === 'json' || shown.kind === 'markup') && leafCarries(shown.leaves, mint)
}

/** The other principals' host mints a whole answer shows and its request never sent. */
function disclosedMintsOf(snapshot: KernelInputSnapshotV1, probe: KisFact): readonly string[] {
  if (!outcomeIsOk(foldStatus(probe.status)) || carriesBrokerCutMark(probe.responseHeaders))
    return []
  const request = requestTextOf(probe)
  const isOpaque = opaqueMintCarrierOf(snapshot, probe) !== null
  return [...mintsOf(snapshot, probe)].flatMap(([mint, custody]) =>
    custody === 'counterparty' &&
    !request.includes(mint.toLowerCase()) &&
    (showsMint(probe, mint) || (isOpaque && probe.responseBinary !== undefined))
      ? [mint]
      : [],
  )
}

/**
 * The ids a path names. A serial is an id only inside its collection (`posts/7` is not `orders/7`); any other id names one
 * object wherever it stands.
 */
function pathObjectsOf(f: KisFact): ReadonlySet<string> {
  const sent = f.path.split('/')
  const folded = leadPathTemplateOf(f.path).split('/')
  return new Set(
    sent.flatMap((segment, i) => {
      if (folded[i] !== ':id') return []
      return [isNumericSegment(segment) ? `${sent[i - 1] ?? ''}/${segment}` : segment.toLowerCase()]
    }),
  )
}

/** The last id the probe's path names: an outer one (`/orgs/7/posts/9`) names a container, not the record. */
const innermostObjectOf = (f: KisFact): string | undefined => [...pathObjectsOf(f)].at(-1)

/** `refused` asked for the probed object: by its mint, by its id, or by a request that showed the mint to someone else. */
function namesDisclosedObject(
  snapshot: KernelInputSnapshotV1,
  refused: KisFact,
  probe: KisFact,
  mints: readonly string[],
): boolean {
  const text = requestTextOf(refused)
  if (mints.some(mint => text.includes(mint.toLowerCase()))) return true
  const object = innermostObjectOf(probe)
  if (object !== undefined && pathObjectsOf(refused).has(object)) return true
  return snapshot.facts.some(
    f =>
      f !== refused &&
      !isActorlessKisFact(f) &&
      !isAnonymousKisFact(snapshot, f) &&
      isSameOperation(f, refused, null) &&
      namesProbedObject(snapshot, f, refused) &&
      comparableReadWith(refused, f) &&
      outcomeIsOk(foldStatus(f.status)) &&
      mints.some(mint => showsMint(f, mint)),
  )
}

/** An anonymous caller was turned away, or a signed-in one that owns none of `mints` was (its `401` is a lapsed session). */
function isRefusedOutsider(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  mints: readonly string[],
): boolean {
  if (isActorlessKisFact(f)) return false
  if (isTypedForbiddenFact(f)) return !ownsAny(snapshot, f, mints)
  if (!isAnonymousKisFact(snapshot, f))
    return foldStatus(f.status).kind === 'forbidden' && !ownsAny(snapshot, f, mints)
  return authDenialOf(foldOutcome(outcomeExchangeOf(f), { envelope: false })).kind === 'denied'
}

const ownsAny = (snapshot: KernelInputSnapshotV1, f: KisFact, mints: readonly string[]): boolean =>
  snapshot.canaries.some(c => mints.includes(c.value) && c.ownerPersona === f.actorPersona)

/** An anonymous caller was served the very request that `refused` was turned away on: nothing is kept back there. */
const servedToAnyone = (snapshot: KernelInputSnapshotV1, refused: KisFact): boolean =>
  snapshot.facts.some(
    f =>
      isAnonymousKisFact(snapshot, f) &&
      f.path === refused.path &&
      isSameOperation(f, refused, null) &&
      outcomeIsOk(foldStatus(f.status)) &&
      !isDataFreeRefusal(f),
  )

/** The probe is an anonymous read of another principal's record that a sealed refusal elsewhere shows is kept back. */
export function isCorroboratedAnonymousRead(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): boolean {
  const oracle = kisOracleIdentityOf(snapshot)
  if (factScopeOf(oracle) !== 'access_control' || routeEffectPlaneOf(oracle) !== 'state')
    return false
  if (!isCredentialFree(snapshot, probe) || !decodedRequestOf(probe).isReadOperation) return false
  const mints = disclosedMintsOf(snapshot, probe)
  if (mints.length === 0) return false
  return snapshot.facts.some(
    f =>
      f.origin === probe.origin &&
      decodedRequestOf(f).isReadOperation &&
      !isSameOperation(f, probe, snapshot.opId) &&
      comparableReadWith(probe, f) &&
      isRefusedOutsider(snapshot, f, mints) &&
      namesDisclosedObject(snapshot, f, probe, mints) &&
      !servedToAnyone(snapshot, f),
  )
}

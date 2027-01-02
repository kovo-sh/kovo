/**
 * Who can read what a create made (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-wordlist). Two callers can both
 * create on a route that forgot its sign-in and on one that is open on purpose (a public board, a feedback form). Only
 * reads of the created object tell them apart, so `anon-create-entitlement.ts` confirms a minted create on:
 *   1. a whole signed-out answer to each read the app itself names ({@link createdObjectTargets}) and to each read that
 *      showed a member the object. None of them shows it (`anonReadEntitlement` has refused that before);
 *   2. one sign that the object is kept from visitors: a member was shown it, or a visitor's read of a named target was
 *      refused as unauthenticated. An object nobody is seen to read says nothing: a write-only public form and a
 *      forgotten check look the same on the wire.
 */
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { bindEvidence, entryOperationRequirement } from '../support/evidence-binding.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { containsToken, operationOf } from '../support/missing-authentication-anon-carriers.ts'
import {
  decodedPlaneSpellings,
  isSafeRead,
  roundOrder,
  showsName,
  type AnonReadbackEntry,
  type AnonReadPorts,
} from './anon-read-entitlement.ts'

/** The object the signed-in create made: its name in any answer, and the reads the app names for it. */
export interface CreatedObject {
  readonly name: string
  readonly targets: readonly string[]
}

/** The create's own target, and the object's: the same-origin `Location` it returned, else the own path plus its id. */
export function createdObjectTargets(
  create: Pick<AnonReadbackEntry, 'origin' | 'step'>,
  id: string,
): readonly string[] {
  const { step } = create
  const own = URL.parse(step.pathAndQuery ?? '', create.origin ?? step.origin)
  if (!own) return []
  const location = headerCI(step.responseHeaders ?? {}, 'location')
  const named = location ? URL.parse(location, own) : null
  const base = own.pathname.endsWith('/') ? own.pathname : `${own.pathname}/`
  const object =
    named?.origin === own.origin
      ? [named.pathname + named.search]
      : id
        ? [base + encodeURIComponent(id)]
        : []
  return [...new Set([own.pathname + own.search, ...object])]
}

/** Answers that decide nothing: no content is named (`304`), or whoever answered stopped waiting (`408`, a proxy's `499`). */
const HTTP_NOT_MODIFIED = 304
const HTTP_REQUEST_TIMEOUT = 408
const HTTP_CLIENT_CLOSED = 499

/** The app decided this read, and the host saw the whole answer (never a throttle, a `5xx` or a cut body). */
function isWholeAnswer({ status, responseHeaders }: ImpactStep): boolean {
  if (carriesBrokerCutMark(responseHeaders)) return false
  if (
    status === HTTP_NOT_MODIFIED ||
    status === HTTP_REQUEST_TIMEOUT ||
    status === HTTP_CLIENT_CLOSED
  )
    return false
  const o = foldStatus(status)
  if (o.kind === 'ambiguous') return o.band === 'client'
  return o.kind !== 'throttled' && o.kind !== 'error'
}

export interface CreatedObjectPorts<E extends AnonReadbackEntry> extends Pick<
  AnonReadPorts<E>,
  'credentialFree' | 'sameOrigin'
> {
  /** A signed-in caller was served. */
  readonly memberServed: (e: E) => boolean
  /** A refusal for want of a sign-in: a `401` or a login bounce (a `403` may refuse everyone). */
  readonly refusedUnauthenticated: (e: E) => boolean
}

/** Why the round leaves open whether visitors may read the object (`MissingAuthenticationRejectCode`). */
export interface VisitorAccessMiss {
  readonly code: 'visitor_read_unanswered' | 'create_read_access_unproven'
  readonly reason: string
}

/** The signed-in reads that showed the object. */
function memberReadsOf<E extends AnonReadbackEntry>(
  entries: readonly E[],
  control: E,
  object: CreatedObject,
  ports: CreatedObjectPorts<E>,
): readonly E[] {
  const precedes = roundOrder(entries)
  // A short id (`7`) shown before the create is another object's; an issued one names this object whenever it was shown.
  const isIssued = isValidBaselineObjectId(object.name)
  return entries.filter(
    e =>
      isSafeRead(e.step) &&
      ports.sameOrigin(e, control) &&
      ports.memberServed(e) &&
      (isIssued || !precedes(e, control)) &&
      showsName(e.step, object.name),
  )
}

/**
 * The reads off the create's own path whose answer can show the object by its name: not before the create, each target the app
 * names for it and each that showed a member the object. Anywhere else only an issued name is the object's (`42` is also a
 * news item, a counter or a clock), and not when the query sent it (a sign-in page repeats its own `next`).
 */
export function readsThatMayShow<E extends AnonReadbackEntry>(
  entries: readonly E[],
  control: E,
  object: CreatedObject,
  ports: CreatedObjectPorts<E>,
): readonly E[] {
  const precedes = roundOrder(entries)
  const isIssued = isValidBaselineObjectId(object.name)
  const named = new Set([
    ...object.targets,
    ...memberReadsOf(entries, control, object, ports).map(e => e.step.pathAndQuery ?? ''),
  ])
  return entries.filter(e => {
    const target = e.step.pathAndQuery ?? ''
    if (named.has(target) && !precedes(e, control)) return true
    const query = target.split('?').slice(1).join('?')
    return isIssued && !containsToken(decodedPlaneSpellings(query, ''), object.name.toLowerCase())
  })
}

/** Rules 1 and 2. A create that was no mint but read back by a member (`isMinted` false) owes only the members' reads. */
export function visitorAccessMiss<E extends AnonReadbackEntry>(
  entries: readonly E[],
  control: E,
  object: CreatedObject,
  isMinted: boolean,
  ports: CreatedObjectPorts<E>,
): VisitorAccessMiss | null {
  const precedes = roundOrder(entries)
  const reads = entries.filter(e => isSafeRead(e.step) && ports.sameOrigin(e, control))
  const member = memberReadsOf(entries, control, object, ports)
  const answers = reads.filter(
    e => ports.credentialFree(e) && precedes(control, e) && isWholeAnswer(e.step),
  )
  const origin = control.origin ?? control.step.origin ?? null
  const owed = [
    ...(isMinted ? object.targets.map(at => ({ method: 'GET', pathAndQuery: at })) : []),
    ...member.map(e => ({ method: e.step.method, pathAndQuery: e.step.pathAndQuery ?? '' })),
  ]
  const open = owed.find(
    step =>
      !answers.some(
        a =>
          bindEvidence([entryOperationRequirement({ origin, step }, operationOf(a))]).bound &&
          a.step.pathAndQuery === step.pathAndQuery,
      ),
  )
  if (open)
    return {
      code: 'visitor_read_unanswered',
      reason:
        `no whole signed-out answer to ${open.method} ${open.pathAndQuery} after the create, so a visitor may be able to read ` +
        'what it made; read that target again signed out.',
    }
  const isRefused = answers.some(
    a => object.targets.includes(a.step.pathAndQuery ?? '') && ports.refusedUnauthenticated(a),
  )
  if (!isMinted || member.length > 0 || isRefused) return null
  return {
    code: 'create_read_access_unproven',
    reason:
      'nobody was seen to read what this create makes: no signed-in read showed it, and no signed-out read of it was ' +
      'refused for want of a sign-in. A form open to everyone looks the same, so only the source can settle it. If a ' +
      'signed-in user can read the created object, read it in the same proof.',
  }
}

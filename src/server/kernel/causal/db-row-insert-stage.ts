/**
 * KU-3: the DB row-insert persistence witness of a credential-free create (`layer: kernel`; pure, sync, zero-I/O,
 * zero-LLM, zero-regex, zero table / column vocabulary). A binary multipart upload sends opaque bytes and no plaintext
 * canary, so the wire alone never shows that the anonymous create persisted. The host reads the whole DB scope seven
 * times on the round's counter (`DbRowInsertBracket`) and this stage confirms only a 3-arm differential:
 *  - integrity: every read is complete, host-signed, digest-bound, of one epoch / catalog / table scope, unstamped by
 *    another bracket's phase, with each row key read once; the broker attests the origin quiesced over
 *    `[sWarm0, s4Persist]` and no other round exchange rides that window;
 *  - order: `ownerBefore ≺ sWarm0 ≺ anonSafeGet ≺ sWarm1 ≺ s0 ≺ authControl ≺ s1 ≺ negControl ≺ s2 ≺ probe ≺ s3 ≺
 *    s4Persist ≺ {ownerAfter, ownerAuthAfter, anonReadback, outsiderReadback}`, each link strict on host spans;
 *  - noise annihilator (zero wordlists): a table any row of which moved across the credential-free safe read
 *    (`sWarm0 → sWarm1`) or the credential-free refused write (`s1 → s2`) is noise (sessions, audit, counters), and
 *    so is a table that moved between the calibration and the authenticated create (`sWarm1 → s0`);
 *  - domain table isomorphism + durable insert: some non-noise table `T` gained rows in the authenticated create's
 *    window (`r_auth`) and in the anonymous probe's (`r_anon`), each absent from every earlier read, with non-temporal
 *    cells identical in `s3` and `s4Persist` (a rolled-back insert never credits). CL-17k: one create may insert several
 *    rows into several tables (a bulk import and its job row); one corroborated pair of one table credits it;
 *  - owner-readback corroboration: one non-temporal id-grade column `c` (`isValidBaselineObjectId`, so no coincidental
 *    short token) whose `r_anon` value appears in no earlier read nor in the owner's `ownerBefore`, and is served by
 *    the owner's `ownerAfter`; `r_auth`'s distinct value of `c` likewise by `ownerAuthAfter` (same principal, same
 *    exact target): the inserted table is the one the owner reads back, never a side table;
 *  - private readback guard: credential-free and outsider replays of `ownerAfter` after `s4Persist` are bound denials
 *    (`401` / `403` / auth-sink bounce, `assessBoundDenialControl`), and no credential-free exchange but the probe
 *    itself carries `r_anon`'s value, and none carries `r_auth`'s, in its response body or, served, in its request
 *    target (a public drop box is open intake by design); a create that inserted more than one such pair is held to the
 *    same rule by every row it inserted (`severalRowsUnfit`);
 *  - sibling auth guard (`anon-create-entitlement.ts` rule 5): a credential-free same-verb direct sibling of the probe's
 *    route was refused while its wire-authenticated twin of the same request was served, or (CL-16k) answered a PRG
 *    create two ordered reads confirm (`prg-confirmed-create.ts`);
 *  - anonymous carriers (`anon-create-entitlement.ts` rules 2 / 3): the probe carries nothing a principal handed it
 *    (`probeCarriesNothingHanded`), so a by-design capability-gated upload never reads as missing authentication.
 */
import {
  computeDbSnapshotDigest,
  verifyHostDbRowSnapshotFact,
  type DbCellObservation,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../../host-db-snapshot-log.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import { principalPlanesOf } from '../support/principal-planes.ts'
import { credentialHeaderEntries } from '../support/request-credentials.ts'
import {
  credentialParts,
  malformedTrace,
  MUTATING_METHODS,
  pathOf,
} from '../support/missing-authentication-anon-carriers.ts'
import { decodeHtmlWireCharRefs } from '../../core/http/html-wire-codec.ts'
import { isNonTransportRequestHeader } from '../../core/http/rfc-transport-headers.ts'
import {
  assessBoundDenialControl,
  credentialStandingOf,
  foldSealedOutcome,
  outcomeAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { isDirectSiblingRoute } from './anon-create-entitlement.ts'
import { decodedPlaneSpellings, type AnonReadbackEntry } from './anon-read-entitlement.ts'
import { sameOperation } from './db-row-diff-parties.ts'
import { armPlace, before, quiescedOver, snapPlace } from './db-row-diff-run-vetoes.ts'
import type {
  DbRowInsertArms,
  DbRowInsertBracket,
  DbRowInsertRejectCode,
  DbRowInsertStageInput,
  DbRowInsertStageOutcome,
} from './db-row-diff-types.ts'
import { carriesToken, rowKey } from './db-row-ownership.ts'
import type {
  CausalPrimitiveMiss,
  CausalProofEvaluation,
  CausalProofFail,
  CausalRejectCode,
} from './evaluator-helpers.ts'
import type { PremiseHandoff } from './premise-chain.ts'
import { isConfirmedCreate } from './prg-confirmed-create.ts'

type Code = DbRowInsertRejectCode
const reject = (reasonCode: Code): DbRowInsertStageOutcome =>
  Object.freeze({ confirmed: false, reasonCode })

/** One verified read: its present rows by key. */
type Read = ReadonlyMap<string, DbRowObservation>

// ---- integrity ----

function indexRead(s: HostDbRowSnapshotFact, signingKey: string | null): Read | null {
  const c = s.capture
  if (c.kind !== 'complete' || s.phase !== undefined || s.tables.length === 0) return null
  if (!verifyHostDbRowSnapshotFact(s, signingKey)) return null
  if (c.rowCount !== c.rows.length || c.digest !== computeDbSnapshotDigest(c.rows, c.links))
    return null
  const rows = new Map<string, DbRowObservation>()
  const seen = new Set<string>()
  for (const r of c.rows) {
    const key = rowKey(r.table, r.pk)
    const columns = new Set(r.cells.map(cell => cell.column))
    if (!s.tables.includes(r.table) || seen.has(key) || columns.size !== r.cells.length) return null
    if (r.presence === 'absent' && r.cells.length !== 0) return null
    seen.add(key)
    if (r.presence === 'present') rows.set(key, r)
  }
  return rows
}

const SLOTS = [
  'sWarm0',
  'sWarm1',
  's0PreControl',
  's1PostControl',
  's2PostNeg',
  's3PostProbe',
  's4Persist',
] as const

function verifiedReads(b: DbRowInsertBracket, signingKey: string | null): Read[] | null {
  const facts = SLOTS.map(slot => b[slot])
  const first = facts[0]!
  const sameScope = (f: HostDbRowSnapshotFact): boolean =>
    f.epochId === first.epochId &&
    f.catalogDigest === first.catalogDigest &&
    f.tables.length === first.tables.length &&
    f.tables.every((t, i) => first.tables[i] === t)
  if (!facts.every(sameScope) || new Set(facts.map(f => f.snapshotId)).size !== facts.length)
    return null
  const reads = facts.map(f => indexRead(f, signingKey))
  return reads.every((r): r is Read => r !== null) ? reads : null
}

// ---- order and window ----

function ordered(b: DbRowInsertBracket, a: DbRowInsertArms): boolean {
  const [w0, w1, s0, s1, s2, s3, s4] = SLOTS.map(slot => snapPlace(b[slot]))
  const chain = [
    armPlace(a.ownerBefore),
    w0!,
    armPlace(a.anonSafeGet),
    w1!,
    s0!,
    armPlace(a.authControl),
    s1!,
    armPlace(a.negControl),
    s2!,
    armPlace(a.probe),
    s3!,
    s4!,
  ]
  const after = [a.ownerAfter, a.ownerAuthAfter, a.anonReadback, a.outsiderReadback]
  return (
    chain.every((x, i) => i === 0 || before(chain[i - 1]!, x)) &&
    after.every(x => before(s4!, armPlace(x)))
  )
}

/**
 * The shared quiescence judge over `[sWarm0, s4Persist]` (no discharge): every member of the broker's attestation, so a
 * foreign mutation, an uncertain epoch or an origin mutation count beyond the round's own never passes. `windowQuiet`
 * scans only the round's ledger, so this counter alone excludes a foreign insert landing in the `s2 → s3` window. The
 * replay capsule gate never shapes a `create` bracket's quiescence, so an absent member (an unattested epoch, or both
 * counters missing and so "equal") fails closed here before the shared judge reads it.
 */
const attested = (q: DbRowInsertBracket['originQuiesce']): boolean =>
  q.kind === 'broker_origin_quiesced' &&
  q.uncertainEpoch === false &&
  [q.ownMutatingExchanges, q.epochDelta].every(n => Number.isSafeInteger(n) && n >= 0)
const quiesced = (b: DbRowInsertBracket): boolean =>
  attested(b.originQuiesce) && quiescedOver(b.originQuiesce, b.sWarm0, b.s4Persist, null)

/** Every round exchange but the four bracket arms lies strictly outside `[sWarm0, s4Persist]`. */
function windowQuiet(input: DbRowInsertStageInput): boolean {
  const { arms: a, bracket: b } = input
  const inside = new Set([a.anonSafeGet, a.authControl, a.negControl, a.probe].map(x => x.ref))
  const [open, close] = [snapPlace(b.sWarm0), snapPlace(b.s4Persist)]
  return input.ledger.every(
    x => inside.has(x.ref) || before(armPlace(x), open) || before(close, armPlace(x)),
  )
}

// ---- wire fitness ----

/** The persona whose vault credential the broker attests on `x`'s wire (`null`: none, or one it withheld). */
function vaultPersonaOf(x: CustodyArm): string | null {
  const c = x.fact.wireAuthCustody
  if (c?.hostPersonaBinding.kind !== 'persona' || c.livenessAblatedAtomHmac !== null) return null
  return x.fact.canonicalActor
}
/**
 * Attested anonymous: no credential header, and a sealed custody with no wire atom, no persona and nothing withheld. A
 * null seal reads as anonymous only in a round that sealed no custody at all (the header plane is then its one
 * credential plane); beside sealed custody it may be an unprojected vault hop.
 */
function credentialFree(p: FactEvidenceProjection, x: CustodyArm): boolean {
  const standing = credentialStandingOf(x.fact)
  if (standing === 'unattested') return p.facts.every(f => f.wireAuthCustody === null)
  return standing === 'credential_free' && x.fact.wireAuthCustody?.livenessAblatedAtomHmac === null
}
/**
 * Signed in: a credential header, or a vault credential sealed off the header plane. Never the complement of
 * {@link credentialFree}: a lone unbound atom (a guest or ambient jar cookie any visitor is handed) is neither.
 */
const credentialed = (x: CustodyArm): boolean =>
  credentialStandingOf(x.fact) === 'header' || vaultPersonaOf(x) !== null
/** `x`'s whole credential identity: its credential headers, vault persona and sealed wire atoms. */
const credentialsOf = (x: CustodyArm): string =>
  JSON.stringify([
    credentialHeaderEntries(x.fact),
    vaultPersonaOf(x),
    (x.fact.wireAuthCustody?.wireCredentialAtoms ?? [])
      .map(a => JSON.stringify([a.carrier, a.name, a.valueHmac]))
      .sort(),
  ])
/** Two identities, and never one persona under two atom sets (a rotated or second credential of the same account). */
const otherPrincipal = (x: CustodyArm, y: CustodyArm): boolean =>
  credentialsOf(x) !== credentialsOf(y) &&
  (vaultPersonaOf(x) === null || vaultPersonaOf(x) !== vaultPersonaOf(y))
const verbOf = (x: CustodyArm): string => x.fact.method.toUpperCase()
/** One origin, bound through the evidence-binding layer (an unobserved origin never binds). */
const sameOrigin = (x: CustodyArm, y: CustodyArm): boolean =>
  bindEvidence([{ dimension: 'origin', claim: x.fact.origin, citation: y.fact.origin }]).bound
/** One origin and one method (a sibling guard or refused replay of the probe's verb). */
const sameVerb = (x: CustodyArm, y: CustodyArm): boolean =>
  sameOrigin(x, y) && verbOf(x) === verbOf(y)
/** One origin, one method and the exact same request target (a readback replay). */
const sameTarget = (x: CustodyArm, y: CustodyArm): boolean =>
  sameVerb(x, y) && x.fact.pathAndQuery === y.fact.pathAndQuery

/**
 * Accepted on the wire: a `2xx` / `3xx` status the sealed fold never reads as a denial (an auth-sink bounce). An opaque
 * upload body leaves its operation undecoded, so its fold cannot credit `ok`: the DB insert, not the response,
 * witnesses the create, and the bracket's window and quiescence tie that insert to this exchange.
 */
function accepted(p: FactEvidenceProjection, x: CustodyArm): boolean {
  const s = x.fact.status
  return s !== null && s >= 200 && s < 400 && foldSealedOutcome(p.view, x.ref).kind !== 'denied'
}

/** A wire-credited refusal: `401` / `403` / auth-sink bounce, or a wire `400` / `409` / `412` / `422` refusal. */
function refused(p: FactEvidenceProjection, x: CustodyArm): boolean {
  const o = foldSealedOutcome(p.view, x.ref)
  if (outcomeAdmits(o, 'denied', 'credit')) return true
  return o.kind === 'other' && o.outcome.kind === 'refused' && o.outcome.source === 'wire'
}

/** `ctrl` is a credited denial bound to `served`'s exact request (a login wall counts: a guard, not an authz claim). */
function boundDenial(p: FactEvidenceProjection, ctrl: CustodyArm, of: CustodyArm): boolean {
  if (!outcomeAdmits(foldSealedOutcome(p.view, ctrl.ref), 'denied', 'credit')) return false
  const premise = assessBoundDenialControl(p, ctrl, of)
  return premise.kind === 'bound_denial' || premise.gap === 'login_wall_only'
}

/** `text`'s identifier runs (`[0-9A-Za-z_-]`; every other character separates). */
function idRuns(text: string): string[] {
  const out: string[] = []
  let run = ''
  for (const ch of text) {
    const c = ch.charCodeAt(0)
    const id =
      (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95
    if (id) {
      run += ch
      continue
    }
    if (run !== '') out.push(run)
    run = ''
  }
  if (run !== '') out.push(run)
  return out
}

/** `x`'s whole request body (`''`: none sent; `null`: not whole on the wire, so it may carry anything). */
function requestBodyOf(p: FactEvidenceProjection, x: CustodyArm): string | null {
  const raw = p.view.rawBodyText(x.ref, 'request')
  if ('kind' in raw) return raw.suffix === 'envelope_absent' ? '' : null
  return p.view.read(raw)
}

/**
 * R3-05 (pmr 9b7c96866c), the create differential's carrier doctrine (`anon-create-entitlement.ts` rules 2 / 3 and the
 * update / delete arm's `owner_secret_carried`): a refused bare write beside an accepted write presenting an owner-minted
 * capability is a by-design capability-gated upload, so the probe must carry nothing a principal handed it, fail closed:
 *  - structurally: no query, no URL userinfo, only well-formed transport request headers, and no consumed capability;
 *  - by value: on its path, every header value and its whole request body, no capability any exchange emitted, no
 *    credential header or `Set-Cookie` value of a credentialed exchange, and (path and body) no id-grade token any
 *    exchange not after the probe was served in its body or any response header value (an unattested share / upload
 *    token, a resumable-upload session URI in `Location`). R3-05 P0 c90e04df3f5f: a credential-free exchange counts too
 *    (an enrolment or token exchange issues the credential the probe's body then presents), except for a token its own
 *    target or body already sent: an echo (a refusal naming its route's id) hands out nothing. Review of that fix: a
 *    served credential-free mutation of another operation may REGISTER the token its caller chose, echoed or not, so
 *    what it sent counts as handed too, except a resource id that both its target and the probe's path address.
 *  The probe's path and body are read raw and decoded (`decodedPlaneSpellings`): an encoded token is the same token.
 *  Its id-grade tokens come from the body its sender chose (`senderBody`, pmr-9c9abd4a8814): the fixed MIME header names
 *  of a multipart part are no token, though a CORS or HTML response names them too. Capabilities and credentials are
 *  still sought in the whole raw body.
 */
function probeCarriesNothingHanded(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  ledger: readonly CustodyArm[],
): boolean {
  const f = probe.fact
  if (f.pathAndQuery.includes('?') || f.origin.includes('@')) return false
  const headers = Object.entries(f.requestHeaders).map(([k, v]): [string, string] => [
    k.trim().toLowerCase(),
    v,
  ])
  if (headers.some(h => isNonTransportRequestHeader(h[0]) || malformedTrace(h))) return false
  if (f.consumedCapabilities.length !== 0) return false
  const body = requestBodyOf(p, probe)
  const req = principalPlanesOf(f).request
  if (body === null || req.kind === 'unsealed') return false
  const presented = [f.pathAndQuery, ...req.senderBody].flatMap(s => [
    s,
    decodedPlaneSpellings(s, s),
  ])
  const sent = [
    f.pathAndQuery,
    body,
    decodedPlaneSpellings(`${f.pathAndQuery}\n${body}`, body),
    ...presented,
    ...headers.map(h => h[1]),
  ]
  const ids = [...new Set(presented.flatMap(idRuns))].filter(isValidBaselineObjectId)
  const carried = (planes: readonly string[], id: string) => planes.some(s => carriesToken(s, id))
  const secrets: string[] = []
  for (const x of ledger) {
    secrets.push(...x.fact.emittedCapabilities)
    if (x.ref === probe.ref) continue
    const anonymous = credentialFree(p, x)
    if (anonymous && ids.length === 0) continue
    const lines = p.view.wireHeaders(x.ref, 'response', 'set-cookie')
    if ('kind' in lines) return false
    const cookies = lines.map(c => p.view.read(c))
    if (!anonymous) {
      secrets.push(...credentialHeaderEntries(x.fact).flatMap(([, v]) => credentialParts(v)))
      secrets.push(...cookies.flatMap(c => credentialParts(c.split(';', 1)[0]!)))
    }
    if (p.view.order(x.ref, probe.ref) === 'after') continue
    const text = bodyOf(p, x)
    if (text === null) return false
    // R3-05 review: a resumable-upload mint serves its session URI in a header (`Location`) over an empty body.
    const handed = [text, ...cookies, ...Object.values(x.fact.responseHeaders)]
    const target = x.fact.pathAndQuery
    const own = anonymous ? requestBodyOf(p, x) : ''
    const registers =
      anonymous && MUTATING_METHODS.has(verbOf(x)) && served(p, x) && !sameOperation(x, probe)
    if (registers) {
      if (own === null) return false
      handed.push(target, own, decodedPlaneSpellings(own, own))
    }
    const echoed = (id: string): boolean =>
      registers
        ? carriesToken(target, id) && carriesToken(f.pathAndQuery, id)
        : anonymous && carried([target, own ?? ''], id)
    if (ids.some(id => carried(handed, id) && !echoed(id))) return false
  }
  return !secrets.some(v => carried(sent, v))
}

/** The arms' wire roles (module doc); `ownerAfter` and `ownerAuthAfter` may be one exchange, nothing else repeats. */
function armsFit(
  p: FactEvidenceProjection,
  a: DbRowInsertArms,
  ledger: readonly CustodyArm[],
): boolean {
  const all = Object.values(a)
  const refs = new Set(all.map(x => x.ref))
  const repeats = a.ownerAfter.ref === a.ownerAuthAfter.ref ? 1 : 0
  if (!all.every(x => p.owns(x)) || refs.size !== all.length - repeats) return false
  const owner = credentialsOf(a.ownerBefore)
  const ownerRead = (x: CustodyArm): boolean =>
    credentialed(x) && credentialsOf(x) === owner && sameTarget(x, a.ownerBefore)
  return (
    credentialFree(p, a.anonSafeGet) &&
    verbOf(a.anonSafeGet) === 'GET' &&
    sameOrigin(a.anonSafeGet, a.probe) &&
    credentialFree(p, a.probe) &&
    probeCarriesNothingHanded(p, a.probe, ledger) &&
    MUTATING_METHODS.has(verbOf(a.probe)) &&
    accepted(p, a.probe) &&
    credentialed(a.authControl) &&
    sameOperation(a.authControl, a.probe) &&
    accepted(p, a.authControl) &&
    credentialFree(p, a.negControl) &&
    sameVerb(a.negControl, a.probe) &&
    refused(p, a.negControl) &&
    verbOf(a.ownerBefore) === 'GET' &&
    [a.ownerBefore, a.ownerAfter, a.ownerAuthAfter].every(
      x => ownerRead(x) && outcomeAdmits(foldSealedOutcome(p.view, x.ref), 'ok', 'credit'),
    ) &&
    credentialFree(p, a.anonReadback) &&
    credentialed(a.outsiderReadback) &&
    otherPrincipal(a.outsiderReadback, a.ownerBefore)
  )
}

/** `x` as the transcript entry the shared PRG create judge reads (`null`: a body not whole on the wire). */
function wireEntry(p: FactEvidenceProjection, x: CustodyArm): AnonReadbackEntry | null {
  const [requestBody, body] = [requestBodyOf(p, x), bodyOf(p, x)]
  if (requestBody === null || body === null) return null
  const { exchangeId, origin, method, pathAndQuery, status, requestHeaders, responseHeaders } =
    x.fact
  const actor = {
    handle: x.fact.canonicalActor,
    role: null,
    tenant: null,
    auth: 'unknown',
    sameSite: null,
  } as const
  const wire = { method, pathAndQuery, status, requestHeaders, responseHeaders, requestBody, body }
  return { exchangeId, origin, step: { id: exchangeId, arm: 'setup', actor, ...wire } }
}

/**
 * CL-16k: `twin` answered the guard's request with a PRG create that two ordered reads confirm. The bracket replays the
 * guard as its refused write, so every refused credential-free replay of that request is a denied twin. An exchange with
 * an unread body may have planted the canary: none is credited beside one.
 */
function prgServed(
  p: FactEvidenceProjection,
  g: CustodyArm,
  twin: CustodyArm,
  ledger: readonly CustodyArm[],
): boolean {
  const arms = new Map<AnonReadbackEntry, CustodyArm>()
  for (const x of ledger) {
    const entry = wireEntry(p, x)
    if (entry === null) return false
    arms.set(entry, x)
  }
  const armOf = (e: AnonReadbackEntry): CustodyArm => arms.get(e)!
  const entries = [...arms.keys()]
  const accepted = entries.find(e => armOf(e).ref === twin.ref)
  const denied = entries.filter(e => {
    const x = armOf(e)
    return x.ref === g.ref || (credentialFree(p, x) && sameTarget(x, g) && boundDenial(p, x, twin))
  })
  if (accepted === undefined) return false
  return isConfirmedCreate(accepted, denied, entries, {
    refusedUnauthenticated: e => {
      const o = foldSealedOutcome(p.view, armOf(e).ref)
      return o.kind === 'denied' && o.outcome.kind !== 'forbidden'
    },
    signedIn: e => credentialed(armOf(e)),
    served: e => outcomeAdmits(foldSealedOutcome(p.view, armOf(e).ref), 'ok', 'credit'),
    sameActor: (a, b) => credentialsOf(armOf(a)) === credentialsOf(armOf(b)),
    precedes: (a, b) => before(armPlace(armOf(a)), armPlace(armOf(b))),
  })
}

/**
 * Rule 5 of `anon-create-entitlement.ts`: a refused credential-free same-verb direct sibling, served (or answered with a
 * confirmed PRG create) when signed in.
 */
function siblingGuarded(
  p: FactEvidenceProjection,
  a: DbRowInsertArms,
  ledger: readonly CustodyArm[],
): boolean {
  const [g, twin] = [a.siblingGuard, a.siblingGuardServed]
  return (
    credentialFree(p, g) &&
    credentialed(twin) &&
    sameVerb(g, a.probe) &&
    isDirectSiblingRoute(pathOf(a.probe.fact.pathAndQuery), pathOf(g.fact.pathAndQuery)) &&
    sameTarget(g, twin) &&
    boundDenial(p, g, twin) &&
    (outcomeAdmits(foldSealedOutcome(p.view, twin.ref), 'ok', 'credit') ||
      prgServed(p, g, twin, ledger))
  )
}

// ---- the DB differential ----

const valueOf = (c: DbCellObservation): string | null =>
  c.value.kind === 'text' ? c.value.spelling : null
/** A row's non-temporal cells (the engine catalog's `temporal` class, never a column name). */
const stable = (r: DbRowObservation): string =>
  JSON.stringify(
    r.cells
      .filter(c => c.valueClass !== 'temporal')
      .map(c => [c.column, valueOf(c)])
      .sort(),
  )

/** Every table a row of which was inserted, deleted or changed from `x` to `y`. */
function movedTables(x: Read, y: Read): Set<string> {
  const out = new Set<string>()
  for (const [k, r] of y) if (JSON.stringify(x.get(k)) !== JSON.stringify(r)) out.add(r.table)
  for (const [k, r] of x) if (!y.has(k)) out.add(r.table)
  return out
}
const insertedIn = (x: Read, y: Read, table: string): DbRowObservation[] =>
  [...y].flatMap(([k, r]) => (r.table === table && !x.has(k) ? [r] : []))

/** One domain table and the durable rows each create inserted into it. */
interface DomainInsert {
  readonly table: string
  readonly auth: readonly DbRowObservation[]
  readonly anon: readonly DbRowObservation[]
}
interface Inserts {
  /** The tables both creates inserted durable rows into (module doc): candidates for the credit, `sole` first. */
  readonly domain: readonly [DomainInsert, ...DomainInsert[]]
  /** The ONE table both creates inserted exactly one row into, or `null`: its pair needs no multi-row rule. */
  readonly sole: string | null
  /** Every row either create inserted into any table, noise or not, durable or not (the multi-row rules). */
  readonly rows: Omit<DomainInsert, 'table'>
  /** The tables that still hold a row of the anonymous create at the persistence read. */
  readonly reached: ReadonlySet<string>
}

/** The non-noise domain tables both creates inserted durable rows into (module doc). */
function domainInserts(reads: readonly Read[]): Inserts | Code {
  const [w0, w1, s0, s1, s2, s3, s4] = reads as [Read, Read, Read, Read, Read, Read, Read]
  const noise = new Set([...movedTables(w0, w1), ...movedTables(w1, s0), ...movedTables(s1, s2)])
  const authTables = movedTables(s0, s1)
  const shared = [...movedTables(s2, s3)].filter(t => authTables.has(t))
  if (shared.length === 0) return 'db_row_insert_no_shared_domain_table'
  const domain = shared.filter(t => !noise.has(t))
  if (domain.length === 0) return 'db_row_insert_noise_table'
  const keyOf = (r: DbRowObservation): string => rowKey(r.table, r.pk)
  const unseenIn = (earlier: readonly Read[]) => (r: DbRowObservation) =>
    !earlier.some(x => x.has(keyOf(r)))
  const inserted = domain
    .map(table => ({
      table,
      auth: insertedIn(s0, s1, table).filter(unseenIn([w0, w1])),
      anon: insertedIn(s2, s3, table).filter(unseenIn([w0, w1, s0, s1])),
    }))
    .filter(t => t.auth.length > 0 && t.anon.length > 0)
  if (inserted.length === 0) return 'db_row_insert_no_shared_domain_table'
  const single = inserted.filter(t => t.auth.length === 1 && t.anon.length === 1)
  const sole = single.length === 1 ? single[0]!.table : null
  const kept = (r: DbRowObservation): boolean => {
    const [at3, at4] = [s3.get(keyOf(r)), s4.get(keyOf(r))]
    return at3 !== undefined && at4 !== undefined && stable(at3) === stable(at4)
  }
  const [first, ...rest] = inserted
    .map(({ table, auth, anon }) => ({
      table,
      auth: auth.filter(r => s2.has(keyOf(r)) && kept(r)),
      anon: anon.filter(kept),
    }))
    .filter(t => t.auth.length > 0 && t.anon.length > 0)
    .sort((x, y) => Number(y.table === sole) - Number(x.table === sole))
  if (first === undefined) return 'db_row_insert_not_durable'
  const insertedBy = (x: Read, y: Read): DbRowObservation[] =>
    [...movedTables(x, y)].flatMap(table => insertedIn(x, y, table))
  const rows = { auth: insertedBy(s0, s1), anon: insertedBy(s2, s3) }
  const reached = new Set(rows.anon.filter(r => s4.has(keyOf(r))).map(r => r.table))
  return { domain: [first, ...rest], sole, rows, reached }
}

// ---- readback ----

/** `x`'s whole response body (`''`: none sent; `null`: not whole on the wire, so it may carry anything). */
function bodyOf(p: FactEvidenceProjection, x: CustodyArm): string | null {
  const raw = p.view.rawBodyText(x.ref, 'response')
  if ('kind' in raw) return raw.suffix === 'envelope_absent' ? '' : null
  return p.view.read(raw)
}

/** Every cell spelling of every row of the pre-probe reads (`sWarm0..s2`). */
const priorSpellings = (reads: readonly Read[]): string[] =>
  reads
    .slice(0, 5)
    .flatMap(r => [...r.values()].flatMap(row => row.cells.flatMap(c => valueOf(c) ?? [])))

/** The credited pair: one row of each create in one table, and their values of the corroborating column. */
interface Corroboration {
  readonly table: string
  readonly column: string
  readonly rows: { readonly auth: DbRowObservation; readonly anon: DbRowObservation }
  readonly anon: string
  readonly auth: string
}

/** Each row's id-grade value of a non-temporal column. */
const idCells = (rows: readonly DbRowObservation[]) =>
  rows.flatMap(row =>
    row.cells.flatMap(c => {
      const value = valueOf(c)
      return c.valueClass !== 'temporal' && value !== null && isValidBaselineObjectId(value)
        ? [{ row, column: c.column, value }]
        : []
    }),
  )

/** The corroborating column and pair (module doc), or `null`. */
function corroborated(
  p: FactEvidenceProjection,
  a: DbRowInsertArms,
  { domain }: Inserts,
  reads: readonly Read[],
): Corroboration | null {
  const [pre, after, authAfter] = [a.ownerBefore, a.ownerAfter, a.ownerAuthAfter].map(x =>
    bodyOf(p, x),
  )
  if (pre == null || after == null || authAfter == null) return null
  const prior = priorSpellings(reads)
  for (const { table, auth, anon } of domain) {
    const shownAuth = idCells(auth).filter(
      c => carriesToken(authAfter, c.value) && !carriesToken(pre, c.value),
    )
    for (const x of idCells(anon)) {
      if (!carriesToken(after, x.value) || carriesToken(pre, x.value)) continue
      if (prior.some(s => carriesToken(s, x.value))) continue
      const peer = shownAuth.find(
        y =>
          y.column === x.column &&
          !carriesToken(x.value, y.value) &&
          !carriesToken(y.value, x.value),
      )
      if (peer === undefined) continue
      const rows = { auth: peer.row, anon: x.row }
      return { table, column: x.column, rows, anon: x.value, auth: peer.value }
    }
  }
  return null
}

/**
 * CL-17k: the values that make another inserted row public: each id-grade value of a row either create inserted that no
 * read before that create held. A value both creates inserted is the request's own text, never a row's identity.
 */
function otherInsertedValues({ rows }: Inserts, reads: readonly Read[]) {
  const valuesOf = (side: readonly DbRowObservation[]) => new Set(idCells(side).map(c => c.value))
  const [auth, anon] = [valuesOf(rows.auth), valuesOf(rows.anon)]
  const [beforeAuth, beforeAnon] = [priorSpellings(reads.slice(0, 3)), priorSpellings(reads)]
  const isNew = (v: string, prior: readonly string[]) => !prior.some(s => carriesToken(s, v))
  return {
    shownAuth: (text: string) =>
      [...auth].some(v => !anon.has(v) && carriesToken(text, v) && isNew(v, beforeAuth)),
    shownAnon: (text: string) => [...anon].some(v => carriesToken(text, v) && isNew(v, beforeAnon)),
  }
}

/** The text a page would show of `row`: its worded `text` / `uuid` cells that no read before the creates held. */
const marksOf = (row: DbRowObservation, prior: readonly string[]): string[] =>
  row.cells.flatMap(c => {
    const value = c.valueClass === 'text' || c.valueClass === 'uuid' ? valueOf(c) : null
    if (value === null || !Number.isNaN(Number(value))) return []
    return prior.some(s => carriesToken(s, value)) ? [] : [value]
  })

/**
 * CL-17k (R3-05): a create of several rows also makes rows the owner's readback says nothing about (an open comment
 * beside its private moderation job), so a pair outside the `sole` table is credited only when:
 *  - the anonymous create left a row in every table the signed-in one did, a noisy table too (two activity rows of an
 *    import refused outright, or staged and then purged, never credit);
 *  - every inserted row holds a mark a public page could show, and no credential-free answer but the probe's shows one.
 *    A mark both creates wrote counts: only an answer is read here, never the request that sent it.
 */
function severalRowsUnfit(
  { p, arms: a, ledger }: DbRowInsertStageInput,
  { rows, reached }: Inserts,
  reads: readonly Read[],
): Code | null {
  const prior = priorSpellings(reads.slice(0, 3))
  const marks = [...rows.auth, ...rows.anon].map(r => marksOf(r, prior))
  if (!rows.auth.every(r => reached.has(r.table)) || marks.some(m => m.length === 0))
    return 'db_row_insert_no_shared_domain_table'
  const all = [...new Set(marks.flat())]
  const shows = (x: CustodyArm): boolean => {
    if (x.ref === a.probe.ref || credentialed(x) || !served(p, x)) return false
    const body = bodyOf(p, x)
    if (body === null) return true
    const text = `${body}\n${decodeHtmlWireCharRefs(body)}\n${decodedPlaneSpellings(body, body)}`
    return all.some(m => carriesToken(text, m) || carriesToken(text, m.toLowerCase()))
  }
  return ledger.some(shows) ? 'db_row_insert_readback_public' : null
}

/**
 * Served on the wire: no `4xx` / `5xx` status and no credited denial (an auth-sink bounce). A missing status is no
 * witnessed refusal, so it reads as served (fail closed).
 */
function served(p: FactEvidenceProjection, x: CustodyArm): boolean {
  const s = x.fact.status
  return (s === null || s < 400) && foldSealedOutcome(p.view, x.ref).kind !== 'denied'
}

/**
 * The readback is not private: the credential-free or outsider replay of `ownerAfter` is no bound denial, or a
 * credential-free exchange other than the probe carries `r_anon`'s value, or any carries `r_auth`'s, in its response
 * body or, when served, in any request plane it chose (QA c60-c52718f3c5: `GET /files/<r_anon>` served an opaque body
 * that never echoes the id; QA-9D39-A: the id in a request header or body, read through {@link principalPlanesOf}). Each
 * plane is read raw and percent-decoded (`decodedPlaneSpellings`); an unreadable body may carry anything (fail closed).
 * QA-CAAB-B: every response header name and value is a served plane too (a `302 Location: /files/<r_anon>` hands the id
 * out with no body), read beside the primitive's raw response wire whether or not the exchange was served. Every
 * exchange not attested signed in is scanned, so a guest-cookie or custody-unattested read vetoes too. `others`: the same
 * scan for every other inserted row (CL-17k), `null` for a `sole` pair.
 */
function publicReadback(
  input: DbRowInsertStageInput,
  values: { readonly anon: string; readonly auth: string },
  others: ReturnType<typeof otherInsertedValues> | null,
): boolean {
  const { p, arms: a } = input
  if (!boundDenial(p, a.anonReadback, a.ownerAfter)) return true
  if (!boundDenial(p, a.outsiderReadback, a.ownerAfter)) return true
  const carries = (text: string, x: CustodyArm) =>
    carriesToken(text, values.auth) ||
    others?.shownAuth(text) ||
    (x.ref !== a.probe.ref && (carriesToken(text, values.anon) || others?.shownAnon(text)))
  return input.ledger.some(x => {
    if (credentialed(x)) return false
    const planes = principalPlanesOf(x.fact)
    if (planes.response.kind === 'unreadable' || carries(planes.response.text, x)) return true
    const headers = Object.entries(x.fact.responseHeaders).map(([n, v]) => `${n}: ${v}`)
    if (carries(decodedPlaneSpellings(headers.join('\n'), ''), x)) return true
    if (!served(p, x)) return false
    const req = planes.request
    if (req.kind === 'unsealed') return true
    const chosen = [req.target, ...req.headers.flat(), req.bodyText].join('\n')
    return carries(decodedPlaneSpellings(chosen, req.bodyText), x)
  })
}

/** Judges one row-insert bracket (module doc); every guard fails closed. */
export function evaluateDbRowInsertStage(input: DbRowInsertStageInput): DbRowInsertStageOutcome {
  const { p, bracket: b, arms: a } = input
  const reads = verifiedReads(b, input.signingKey)
  if (reads === null) return reject('db_row_insert_snapshot_unsound')
  if (!quiesced(b)) return reject('db_row_insert_origin_not_quiesced')
  if (!ordered(b, a)) return reject('db_row_insert_order_violation')
  if (!windowQuiet(input)) return reject('db_row_insert_window_intruded')
  if (!armsFit(p, a, input.ledger)) return reject('db_row_insert_arm_unfit')
  if (!siblingGuarded(p, a, input.ledger)) return reject('db_row_insert_sibling_guard_unproven')
  const ins = domainInserts(reads)
  if (typeof ins === 'string') return reject(ins)
  const c = corroborated(p, a, ins, reads)
  if (c === null) return reject('db_row_insert_readback_uncorroborated')
  const isSole = c.table === ins.sole
  if (publicReadback(input, c, isSole ? null : otherInsertedValues(ins, reads)))
    return reject('db_row_insert_readback_public')
  const unfit = isSole ? null : severalRowsUnfit(input, ins, reads)
  if (unfit !== null) return reject(unfit)
  return Object.freeze({
    confirmed: true,
    credit: Object.freeze({
      kind: 'row_insert',
      table: c.table,
      authPk: c.rows.auth.pk,
      anonPk: c.rows.anon.pk,
      column: c.column,
    }),
  })
}

/** The causal stage each reject fails in (total: a new reject code cannot compile unclassified). */
const STAGE_OF: Readonly<Record<Code, CausalRejectCode>> = Object.freeze({
  db_row_insert_snapshot_unsound: 'causal_spec_malformed',
  db_row_insert_order_violation: 'causal_spec_malformed',
  db_row_insert_arm_unfit: 'causal_spec_malformed',
  db_row_insert_origin_not_quiesced: 'causal_boundary_uncontrolled',
  db_row_insert_window_intruded: 'causal_boundary_uncontrolled',
  db_row_insert_sibling_guard_unproven: 'causal_boundary_uncontrolled',
  db_row_insert_readback_public: 'causal_boundary_uncontrolled',
  db_row_insert_noise_table: 'causal_effect_unwitnessed',
  db_row_insert_no_shared_domain_table: 'causal_effect_unwitnessed',
  db_row_insert_not_durable: 'causal_effect_unwitnessed',
  db_row_insert_readback_uncorroborated: 'causal_effect_unwitnessed',
})

/** The stage-level re-witness move of each causal stage (`CausalStageMoveByCode`). */
function stageMiss(code: Code): CausalProofFail {
  const base = {
    ok: false,
    kind: 'primitive',
    primitive: 'typed_state_delta',
    reason: code,
  } as const
  const unsat: CausalPrimitiveMiss = (() => {
    const stage = STAGE_OF[code]
    switch (stage) {
      case 'causal_spec_malformed':
        return { ...base, nextMove: 'cite_projected_arms' }
      case 'causal_boundary_uncontrolled':
        return { ...base, nextMove: 'witness_dimension_control' }
      case 'causal_effect_unwitnessed':
        return { ...base, nextMove: 'redraw_host_entropy' }
      case 'causal_premise_unmet':
        return { ...base, nextMove: 'reobserve_premise' }
      default: {
        const unreachable: never = stage
        throw new TypeError(`unknown causal stage ${JSON.stringify(unreachable)}`)
      }
    }
  })()
  return Object.freeze({
    ok: false,
    confirmed: false,
    rejectCode: STAGE_OF[code],
    unsat: Object.freeze(unsat),
  })
}

/**
 * A cited premise the insert witness never consumes: the stage discharges no cross-round premise, so a request citing
 * one fails closed (`causal_premise_unmet`) instead of confirming with the premise silently dropped from its evidence.
 */
const PREMISE_UNCONSUMED: CausalProofFail = Object.freeze({
  ok: false,
  confirmed: false,
  rejectCode: 'causal_premise_unmet',
  unsat: Object.freeze({
    ok: false,
    kind: 'primitive',
    primitive: 'premise_chain',
    reason: 'db_row_insert_premise_unconsumed',
    nextMove: 'reobserve_premise',
  }),
})

/**
 * The stage outcome as the `missing_authentication` family's causal evaluation (an insert carries no host entropy and
 * consumes no premise: any cited `premises` handoff rejects).
 */
export function dbRowInsertEvaluation(
  outcome: DbRowInsertStageOutcome,
  premises: readonly PremiseHandoff[],
): CausalProofEvaluation {
  if (premises.length !== 0) return PREMISE_UNCONSUMED
  if (!outcome.confirmed) return stageMiss(outcome.reasonCode)
  return Object.freeze({
    ok: true,
    confirmed: true,
    verdict: Object.freeze({ confirmed: true, reason: 'causal_proof_confirmed' }),
    evidence: Object.freeze({
      dimension: 'authn',
      control: 'anon_read_denied',
      effect: 'typed_state_delta',
      entropyBits: 0,
      premises: Object.freeze([]),
    }),
  })
}

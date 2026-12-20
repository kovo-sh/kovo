/**
 * DJ-RCP S1 split of `object-binding-scope.ts`: the minted-integer leaf legs of a small-int foreign-key claim (pure k2
 * support; `mintedIntProof` / `unissuedIntRefusal` in `object-binding-scope.ts` compose them, see its module header).
 *
 *   - leg (b) `deniedReadPair`: the prober's refused exact read after the mint, beside the owner's served read; its
 *     `401` arm counts only on a live session (`liveOwnRead`, exact plane only);
 *   - leg (c)'s `5xx` arm `noPersistWitness` (exact plane only).
 * A refusal pairs with the probe on the prober's credential plane (`creditPlane`: the exact fingerprint, or the sealed
 * rolling-jar bracket of `object-binding-lineage-seal.ts`); veto scans read the whole principal (`vetoPlane`).
 *
 * This module never imports `object-binding-scope.ts` (no file cycle): the one compound-address read the legs need
 * arrives as `MintedIntLegCtx.directSlot`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { AttestedObjectId } from '../../../shared/brands.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import { isDecimalIntKey } from './carries-token.ts'
import { foldIdentityText } from './entity-handle.ts'
import { bindEvidence, type EvidenceBinding } from './evidence-binding.ts'
import { firstSight } from './first-sight.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import { responseShowsIntKey } from './int-key-plane.ts'
import { extractRequestAddressSurface, requestPathSegments } from './object-address.ts'
import type { RequestAddressSurface } from './object-address.ts'
import type { AddressCarrier, AddressRequest } from './object-address-planes.ts'
import {
  creditPlane,
  exactCredentialPlane,
  mayHaveSetCookie,
  sealedLineage,
  vetoPlane,
} from './object-binding-lineage-seal.ts'
import {
  isSuccess,
  rejected,
  requestCarries,
  responseCarries,
  responseTextOf,
  statusOf,
  surelyBefore,
} from './object-binding-types.ts'
import type {
  BindingExchange,
  BindingRejection,
  BindingView,
  Presence,
} from './object-binding-types.ts'
import { requestOperation } from './observed-operation.ts'
import { foldStatus } from './typed-outcome.ts'
import { isHighEntropyTenancyCanary } from './value-provenance.ts'

export const isBodyPlane = (c: AddressCarrier): boolean =>
  c.plane === 'body_json' || c.plane === 'form'

export const textShowsKey = (text: string, key: string): boolean =>
  isDecimalIntKey(key) ? responseShowsIntKey(text, key) : carriesCanaryBytes(text, key)

/** Whether a response shows an object key: the int-key plane for a decimal key, any encoded occurrence otherwise. */
export function responseShowsKey(view: BindingView, x: BindingExchange, key: string): Presence {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return body.kind === 'absent' ? 'absent' : 'unreadable'
  return textShowsKey(body.text, key) ? 'present' : 'absent'
}

export const bodyCarriers = (s: RequestAddressSurface): string[] | null =>
  s.kind === 'decoded'
    ? s.slots.flatMap(x => (isBodyPlane(x.carrier) ? [JSON.stringify(x.carrier)] : [])).sort()
    : null

/** A sealed request's decoded operation; a duplicate header name or a pre-parsed-only body is unobserved (`null`). */
function addressOperation(origin: string, r: AddressRequest): ReturnType<typeof requestOperation> {
  if (r.headers.kind !== 'folded' || (r.body !== null && typeof r.body !== 'string')) return null
  return requestOperation({
    origin,
    method: r.method,
    pathAndQuery: r.target,
    requestHeaders: Object.fromEntries(r.headers.entries),
    requestBody: r.body ?? undefined,
  })
}

/** C-BIND-2G: the `operation` binding of two exchanges' sealed requests through the shared evidence-binding layer. */
export const exchangeOperationBinding = (a: BindingExchange, b: BindingExchange): EvidenceBinding =>
  bindEvidence([
    {
      dimension: 'operation',
      claim: addressOperation(a.origin, a.request),
      citation: addressOperation(b.origin, b.request),
    },
  ])

/** A refused minted-integer leg; `unproven`: only a 401 denial pair / 5xx control was found, lacking its extra proof. */
export interface MintedIntRefusal {
  readonly rejection: BindingRejection
  readonly proof: 'missing' | 'unproven'
}

export const missing = (detail: string): MintedIntRefusal => ({
  rejection: rejected('baseline_id_invalid', detail),
  proof: 'missing',
})
export const unproven = (detail: string): MintedIntRefusal => ({
  rejection: rejected('baseline_id_invalid', detail),
  proof: 'unproven',
})

/** One small-int foreign-key claim: the probe, the owner's anchor exchange and custody key, and the integer key. */
export interface MintedIntQuery {
  readonly probe: BindingExchange
  readonly anchor: BindingExchange
  readonly owner: PrincipalCustodyKey
  readonly key: AttestedObjectId
}

/** The key's slot in a direct (never `reference`) compound address: its path depth, `null` off the path plane. */
export interface DirectKeySlot {
  readonly pathDepth: number | null
}

/** One minted-int claim over one sealed ledger, with the compound-address read the legs share with the graph. */
export interface MintedIntLegCtx {
  readonly view: BindingView
  readonly ledger: readonly BindingExchange[]
  readonly q: MintedIntQuery
  /** `resolveScopedAddress(request, key, [])` as a direct slot (`null`: unresolved, or a `reference` write). */
  readonly directSlot: (request: AddressRequest) => DirectKeySlot | null
  /** The probe's same-operation unissued-int controls (`unissuedIntRefusal`) a sealed lineage window admits. */
  readonly sameOpControl: (x: BindingExchange) => boolean
}

/** Decoded body-plane slot values of a request (JSON literals aside); `[]` when the request never decodes. */
const bodyValues = (r: AddressRequest): string[] => {
  const s = extractRequestAddressSurface(r)
  if (s.kind !== 'decoded') return []
  const out = s.slots.flatMap(v =>
    isBodyPlane(v.carrier) && v.valueType !== 'json_literal' ? [v.exact] : [],
  )
  return [...new Set(out)]
}

/**
 * DJ-K2 (c): the 5xx control `p` (swapped integer `swapped`) persisted nothing: it sent high-entropy tokens and EVERY
 * one is absent from every response (one rendered token is wire proof the row committed), and a later prober-plane 2xx
 * read on its origin shows the row of another prober write of the probe's operation (that write's own high-entropy
 * token, sent by no other request) yet not `swapped`, so the read renders this operation's committed rows and the
 * control's is absent. The read's request names no body value that write sent (never scoped by its foreign key).
 * Credit polarity on the exact plane only (a rolled cookie never earns this witness).
 */
export function noPersistWitness(
  view: BindingView,
  ledger: readonly BindingExchange[],
  probe: BindingExchange,
  p: BindingExchange,
  swapped: string,
): boolean {
  const tokens = (x: BindingExchange): string[] =>
    bodyValues(x.request).filter(t => isHighEntropyTenancyCanary(t))
  const own = tokens(p)
  if (
    own.length === 0 ||
    !own.every(t => ledger.every(o => responseCarries(view, o, t) === 'absent'))
  )
    return false
  const shape = JSON.stringify(bodyCarriers(extractRequestAddressSurface(probe.request)))
  const sameOperation = (w: BindingExchange): boolean =>
    w.origin === probe.origin &&
    w.request.target === probe.request.target &&
    exchangeOperationBinding(w, probe).bound &&
    JSON.stringify(bodyCarriers(extractRequestAddressSurface(w.request))) === shape
  return ledger.some(
    r =>
      exactCredentialPlane(probe, r) &&
      isReplaySafeReadMethod(r.request.method) &&
      isSuccess(statusOf(view, r)) &&
      r.origin === p.origin &&
      surelyBefore(view, p, r) &&
      responseShowsKey(view, r, swapped) === 'absent' &&
      ledger.some(
        w =>
          w !== p &&
          w !== probe &&
          exactCredentialPlane(probe, w) &&
          !isReplaySafeReadMethod(w.request.method) &&
          isSuccess(statusOf(view, w)) &&
          sameOperation(w) &&
          surelyBefore(view, w, r) &&
          bodyValues(w.request).every(v => requestCarries(r.request, v) === 'absent') &&
          tokens(w).some(
            u =>
              !own.includes(u) &&
              responseCarries(view, r, u) === 'present' &&
              ledger.every(o => o === w || requestCarries(o.request, u) === 'absent'),
          ),
      ),
  )
}

/** Every scalar JSON leaf of a complete, lossless response body (folded); `[]` otherwise. */
function responseLeaves(view: BindingView, x: BindingExchange): string[] {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return []
  const wire = parseWireJsonText(body.text)
  if (wire.kind !== 'unique') return []
  const out = new Set<string>()
  const walk = walkJsonBounded(
    wire.value,
    leafVisitor(v => {
      const f = typeof v === 'boolean' ? null : foldIdentityText(String(v))
      if (f !== null) out.add(f)
    }),
  )
  return walk.kind === 'complete' ? [...out] : []
}

/**
 * The folded direct scalar members of every object of `x`'s complete, lossless JSON body that holds any of `oids` as a
 * direct scalar member; `null` when the body has no complete, numeral-exact reading (fails closed).
 */
function recordsHolding(
  view: BindingView,
  x: BindingExchange,
  oids: readonly string[],
): (readonly string[])[] | null {
  const body = responseTextOf(view, x)
  if (body.kind !== 'text') return null
  const wire = parseWireJsonText(body.text)
  if (wire.kind !== 'unique' || wire.exactNumerals.size > 0) return null
  const out: (readonly string[])[] = []
  const direct = (o: Readonly<Record<string, unknown>>): string[] =>
    Object.values(o).flatMap(v =>
      typeof v === 'string' || typeof v === 'number' ? (foldIdentityText(String(v)) ?? []) : [],
    )
  const walk = walkJsonBounded(
    wire.value,
    leafVisitor(() => undefined, {
      onObjectEnd: o => {
        const leaves = direct(o)
        if (leaves.some(v => oids.includes(v))) out.push(leaves)
      },
    }),
  )
  return walk.kind === 'complete' ? out : null
}

/** `r` serves the write's own record `oid`: >= 1 object holds it and every one carries all `minted` values. */
function servesRecord(
  view: BindingView,
  r: BindingExchange,
  oid: string,
  minted: readonly string[],
): boolean {
  const holders = recordsHolding(view, r, [oid])
  return (
    holders !== null && holders.length > 0 && holders.every(h => minted.every(v => h.includes(v)))
  )
}

/** The decoded path of a read the template's target slot `at` replaces (`null` = not on the template). */
function templateTarget(
  template: readonly string[],
  at: number,
  x: BindingExchange,
): string | null {
  const segs = requestPathSegments(x.request.target)
  if (segs === null || segs.length !== template.length) return null
  return segs.every((g, j) => j === at || g === template[j]) ? foldIdentityText(segs[at]) : null
}

/**
 * Leg (b) of `mintedIntProof`: the prober-denied / owner-served exact read pair after the mint. The denial `d` pairs
 * with the probe on its credential plane: before the probe through `creditPlane` (exact, or the sealed jar bracket of a
 * 403 / non-gone 404); after a replay-safe probe that set no cookie, only through the sealed bracket (Branch 2: the
 * exact plane never credited a denial after the probe).
 */
export function deniedReadPair(
  ctx: MintedIntLegCtx,
  mint: BindingExchange,
): MintedIntRefusal | null {
  const { view, ledger, q } = ctx
  const { probe, owner, key } = q
  const read = (x: BindingExchange): boolean => isReplaySafeReadMethod(x.request.method)
  const quietReadProbe = read(probe) && !mayHaveSetCookie(view, probe)
  const pred = ctx.sameOpControl
  const onPlane = (d: BindingExchange): boolean =>
    surelyBefore(view, d, probe)
      ? creditPlane(view, ledger, probe, d, { mode: 'before_probe', sameOpControlPred: pred })
      : quietReadProbe && sealedLineage(view, ledger, probe, d, probe, pred).ok
  const pairs = ledger.filter(d => {
    const o = foldStatus(statusOf(view, d))
    return (
      read(d) &&
      (o.kind === 'unauthenticated' ||
        o.kind === 'forbidden' ||
        (o.kind === 'not_found' && !o.gone)) &&
      ctx.directSlot(d.request) !== null &&
      d.origin === mint.origin &&
      surelyBefore(view, mint, d) &&
      d !== probe &&
      ledger.some(
        v =>
          v.principal === owner &&
          v.credentialFingerprint !== null &&
          read(v) &&
          isSuccess(statusOf(view, v)) &&
          surelyBefore(view, mint, v) &&
          v.origin === d.origin &&
          v.request.target === d.request.target &&
          exchangeOperationBinding(v, d).bound &&
          responseShowsKey(view, v, key) === 'present',
      ) &&
      onPlane(d)
    )
  })
  const is401 = (x: BindingExchange): boolean =>
    foldStatus(statusOf(view, x)).kind === 'unauthenticated'
  if (pairs.some(d => !is401(d) || liveOwnRead(ctx, d))) return null
  return pairs.length > 0
    ? unproven('small-int FK 401 denial pair lacks a live-session own-record read on its template')
    : missing('small-int FK id lacks prober-denied / victim-served exact read pair')
}

/**
 * DJ-K2 (b): the 401 `d` was its template's refusal of a live session: a later prober-plane 2xx read `r` on `d`'s origin
 * and path template (the key's path slot varied) of the prober's OWN record, so neither a dead session nor a route on
 * another credential explains the 401. OWN record (`ownRecords`): its id is a leaf first sighted as the prober's own mint
 * on its write (`firstSight`), the write's response holds its own mints in exactly one object (a second minting object,
 * e.g. an embedded parent / template record, leaves the write's own record ambiguous: no id of that write is credited),
 * and every object of `r` holding the id carries every value the write minted in that object: a reference leaf (a
 * parent / template id the write also first showed) names another record, whose read lacks the minted own id, so it
 * never proves liveness. Fails closed
 * on any same-principal non-2xx read `x` on that template not surely after `r` that is a `401` not surely before `d`, or
 * targets a prober-own record: the session / template refused the prober itself while `d` may have been answered.
 * After `r`, a `401` own-record read followed (not surely before) by a same-principal 2xx read on the template is a
 * session flap: the session is not monotone, so `r` never carries liveness back to `d`. A non-path key slot never
 * proves it. Credit (`r`, the own mints) rides the exact plane only; the veto scans (`x`, `s`) read `vetoPlane`.
 */
function liveOwnRead(ctx: MintedIntLegCtx, d: BindingExchange): boolean {
  const { view, ledger, q } = ctx
  const { probe, key } = q
  const at = ctx.directSlot(d.request)
  const template = requestPathSegments(d.request.target)
  if (at === null || at.pathDepth === null || template === null) return false
  const slot = at.pathDepth
  const readOn = (plane: (p: BindingExchange, x: BindingExchange) => boolean, x: BindingExchange) =>
    plane(probe, x) && isReplaySafeReadMethod(x.request.method) && x.origin === d.origin
  const targetOf = (x: BindingExchange): string | null => templateTarget(template, slot, x)
  const ownMints = ledger.flatMap(m => {
    if (!exactCredentialPlane(probe, m) || isReplaySafeReadMethod(m.request.method)) return []
    if (!isSuccess(statusOf(view, m))) return []
    const upTo = ledger.filter(x => x === m || surelyBefore(view, x, m))
    return responseLeaves(view, m)
      .filter(oid => {
        if (oid === key) return false
        const sight = firstSight(view, oid, upTo, probe.principal ?? '')
        return sight.kind === 'observer_owns_mint' && sight.at === m.ref
      })
      .map(oid => ({ m, oid }))
  })
  const ownRecords = [...new Set(ownMints.map(o => o.m))].flatMap(m => {
    const mints = ownMints.filter(o => o.m === m).map(o => o.oid)
    const holders = recordsHolding(view, m, mints)
    if (holders === null || holders.length !== 1) return []
    const minted = mints.filter(v => holders[0]!.includes(v))
    return minted.map(oid => ({ m, oid, minted }))
  })
  const targetsOwn = (x: BindingExchange): boolean =>
    ownMints.some(({ m, oid }) => m.origin === x.origin && targetOf(x) === oid)
  const is401 = (x: BindingExchange): boolean =>
    foldStatus(statusOf(view, x)).kind === 'unauthenticated'
  const onTemplate = (x: BindingExchange): boolean =>
    readOn(exactCredentialPlane, x) && targetOf(x) !== null
  const vetoOnTemplate = (x: BindingExchange): boolean =>
    readOn(vetoPlane, x) && targetOf(x) !== null
  return ledger.some(
    r =>
      onTemplate(r) &&
      isSuccess(statusOf(view, r)) &&
      surelyBefore(view, d, r) &&
      responseShowsKey(view, r, key) === 'absent' &&
      ownRecords.some(
        ({ m, oid, minted }) =>
          m.origin === r.origin &&
          surelyBefore(view, m, r) &&
          targetOf(r) === oid &&
          servesRecord(view, r, oid, minted),
      ) &&
      !ledger.some(
        x =>
          x !== d &&
          x !== r &&
          vetoOnTemplate(x) &&
          !isSuccess(statusOf(view, x)) &&
          (!surelyBefore(view, r, x)
            ? (is401(x) && !surelyBefore(view, x, d)) || targetsOwn(x)
            : is401(x) &&
              targetsOwn(x) &&
              ledger.some(
                s =>
                  s !== x &&
                  vetoOnTemplate(s) &&
                  isSuccess(statusOf(view, s)) &&
                  !surelyBefore(view, s, x),
              )),
      ),
  )
}

/**
 * P38 Part B: the host choreography of the two-create differential injectivity witness (`layer: verify`; host sends
 * only, never a verdict input).
 *
 * A server-rendered create answers `POST -> 302 / 303` and its landing page often links another reference at the new
 * object's own id slot (`<a href="/area/model/add/">` on `/area/model/42/change/`). No wire fact of ONE create tells that
 * static chrome from a listed sibling record, so the kernel refuses the read `victim_object_binding_missing`. After such a
 * rejection the host sends, strictly post-probe, as the create's own persona on its own jar:
 *   1. the owner's create again, its canary swapped for a FRESH host mint (`prg_witness` custody, same strict-field
 *      format) and nothing else changed; a non-PRG answer or the first create's own `Location` ends the witness here;
 *   2. two bare `GET`s of the second `Location`: the first may render one-shot flash, the second is stored state;
 *   3. two bare `GET`s of the first `Location`: the second create reopened the lineage's flash slot, so the kernel
 *      (`flashSlot`) reads the first of them as possible flash and anchors only on the second.
 * The untouched kernel (`prgDisjointCreateWitness`) then judges the enlarged round; a shared or sharded board, a
 * reflected or unminted token, and a refused prober all still reject. The hops carry no role tag, so no
 * `[anchor, probe]` selection ever sees them as a setup, readback or control.
 *
 * A form create may submit a per-form server default the server enforces unique (a hidden one-shot token): replayed
 * verbatim, the second create answers `200` with a form error. So when the create's persona rendered the create's own
 * form page (`200` HTML `GET` of the create path) before it, the host first sends that page again and, for each field
 * whose submitted value is that earlier render's sole default for its name while the fresh render carries a DIFFERENT
 * sole default, submits the fresh default instead ({@link formDefaultRefresh}); every other field is replayed as sent.
 * A create without such an earlier render sends no extra hop.
 *
 * Read rounds only: a post-probe witness needs the first object still rendering its canary, which a write or delete
 * probe removes. Counts `coding_prove.tenancy.prg_witness.create_sent` once the second create is on its way.
 */
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlFormScopes,
} from '../../core/http/html-wire-codec.ts'
import { exchangeIsPostRedirectGet } from '../../protocol/wire-outcome.ts'
import { probeAnonReplayHeaders } from './prove-anon-replay-headers.ts'
import { requestBodyViewOf } from './prove-csrf-token-carrier.ts'
import { wireCarriesMint, wireSwapMint } from './prove-handle-subst.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { dispatchExchange } from './prove-host-dispatch.ts'
import { mintPrgWitnessCanary } from './prove-host-mints.ts'
import { custodiedCreatedLocation } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { withHostSendFailure, type RejectionArmPolicy } from './support/prove-armer-helpers.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'
import type { ProveWireBody } from './prove-http-body.ts'
import { mapProveWireBodyText, replayProveWireBody } from './prove-recorded-wire-body.ts'

/** Why no complete witness was recorded (the `ineligible` counter suffix). */
export type PrgWitnessIneligible =
  | 'non_read_mode'
  | 'no_victim_canary_create'
  | 'create_not_prg'
  | 'create_carries_other_mints'
  | 'second_create_not_prg'
  | 'second_create_same_location'
  | 'send_failed'

export type PrgWitnessOutcome =
  | { readonly kind: 'recorded' }
  | { readonly kind: 'ineligible'; readonly reason: PrgWitnessIneligible }

/** The rejected settlement's custody facts the witness reads. */
export interface PrgWitnessClaim {
  readonly mode: string
  /** The bound `victimCanary` seed mint (`undefined`: a baseline / grant-seed binding, never replayed). */
  readonly victimMint: ProveCanaryMint | undefined
  readonly victimSetup: RecordedProveExchange | undefined
}

const CREATE_SENT_COUNTER = 'coding_prove.tenancy.prg_witness.create_sent'

/** The broker-attested created `Location` a PRG (302 / 303) answer names, else `null` (fail closed). */
const prgLocationOf = (ex: RecordedProveExchange): string | null =>
  exchangeIsPostRedirectGet(ex) ? (custodiedCreatedLocation(ex)?.target.href ?? null) : null

/**
 * `name -> decoded default` of every name a page's `<form>` contents carry exactly once, on an `<input>` with a `value`
 * attribute (a repeated name, or one on any other element, has no sole default).
 */
function soleFormDefaults(html: string): ReadonlyMap<string, string> {
  const seen = new Map<string, string | null>()
  for (const scope of htmlFormScopes(html))
    for (const token of scope.contents) {
      const raw = htmlAttributeOf(token, 'name')
      if (raw === undefined) continue
      const name = decodeHtmlWireCharRefs(raw)
      const value = token.name === 'input' ? htmlAttributeOf(token, 'value') : undefined
      seen.set(name, seen.has(name) || value === undefined ? null : decodeHtmlWireCharRefs(value))
    }
  return new Map([...seen].flatMap(([k, v]) => (v === null ? [] : [[k, v] as const])))
}

/** The create's replay body: its structured wire body (multipart / base64 bytes) text-mapped, else its text body. */
function replayBodyOf(
  create: RecordedProveExchange,
  swap: (t: string) => string,
): ProveWireBody & { readonly body?: string } {
  const wire = replayProveWireBody(create)
  if (wire.multipartParts !== undefined || wire.bodyBase64 !== undefined)
    return mapProveWireBodyText(wire, swap)
  return create.requestBody === undefined ? {} : { body: swap(create.requestBody) }
}

/** How the create's form body is re-sent with refreshed fields, else `null` (no structured form body to refresh). */
type FormBodyRewrite = (
  swap: (t: string) => string,
  fresh: ReadonlyMap<string, string>,
) => ProveWireBody & { readonly body?: string }

/** The value of every field name sent exactly once. */
function soleValues(pairs: readonly (readonly [string, string])[]): ReadonlyMap<string, string> {
  const counts = new Map<string, number>()
  for (const [k] of pairs) counts.set(k, (counts.get(k) ?? 0) + 1)
  return new Map(pairs.filter(([k]) => counts.get(k) === 1))
}

/**
 * The create's sole submitted value per field name and how to rewrite its body, else `null` (not a form create, or a
 * malformed url-encoded one, which is only ever replayed verbatim). Repeated fields keep every value, in order.
 */
function formBodyOf(
  create: RecordedProveExchange,
): { readonly sent: ReadonlyMap<string, string>; readonly rewrite: FormBodyRewrite } | null {
  const view = requestBodyViewOf(create)
  if (view.kind !== 'form') return null
  const parts = replayProveWireBody(create).multipartParts
  if (parts !== undefined)
    return {
      sent: soleValues(view.pairs),
      rewrite: (swap, fresh) => {
        const mapped = replayBodyOf(create, swap).multipartParts ?? parts
        return {
          multipartParts: mapped.map(p => {
            const value = p.filename === undefined ? fresh.get(p.name) : undefined
            return value === undefined || p.value === undefined ? p : { ...p, value }
          }),
        }
      },
    }
  if (!hasMediaType(create.requestHeaders, 'application/x-www-form-urlencoded')) return null
  const sentPlane = parseDecodedFormUrlEncodedPlane(create.requestBody ?? '')
  if (sentPlane.kind === 'malformed_percent_encoding') return null
  return {
    sent: soleValues(sentPlane.entries),
    rewrite: (swap, fresh) => {
      const plane = parseDecodedFormUrlEncodedPlane(swap(create.requestBody ?? ''))
      if (plane.kind === 'malformed_percent_encoding') return replayBodyOf(create, swap)
      const out = new URLSearchParams()
      for (const [k, v] of plane.entries) out.append(k, fresh.get(k) ?? v)
      return { body: out.toString() }
    },
  }
}

/**
 * The fields to refresh: each name whose sole submitted value was `form0`'s sole default while `form1` renders a
 * different sole default (never one carrying the victim canary), mapped to that fresh default.
 */
function formDefaultRefresh(
  sent: ReadonlyMap<string, string>,
  form0: string,
  form1: string,
  victimPlaintext: string,
): ReadonlyMap<string, string> {
  const fresh = soleFormDefaults(form1)
  return new Map(
    [...soleFormDefaults(form0)].flatMap(([name, before]) => {
      const after = fresh.get(name)
      return after !== undefined &&
        after !== before &&
        sent.get(name) === before &&
        !wireCarriesMint(after, victimPlaintext)
        ? [[name, after] as const]
        : []
    }),
  )
}

/** The create persona's latest earlier `200` HTML `GET` of the create's own path (its form page), else `null`. */
const formPageBefore = (
  state: RoundState,
  create: RecordedProveExchange,
): RecordedProveExchange | null =>
  state.exchanges.findLast(
    ex =>
      ex.seq < create.seq &&
      ex.actorPersona === create.actorPersona &&
      ex.method.toUpperCase() === 'GET' &&
      ex.origin === create.origin &&
      ex.path === create.path &&
      ex.status === 200 &&
      hasMediaType(ex.responseHeaders, 'text/html'),
  ) ?? null

/** Records the witness hops on `state` (see the module doc); a typed host send refusal ends it `send_failed`. */
export async function recordPrgDisjointWitness(
  core: ProveHostCore,
  state: RoundState,
  claim: PrgWitnessClaim,
  policy: Extract<RejectionArmPolicy, { kind: 'enabled' }>,
): Promise<PrgWitnessOutcome> {
  const ineligible = (reason: PrgWitnessIneligible) => ({ kind: 'ineligible', reason }) as const
  const { victimMint, victimSetup: create } = claim
  if (claim.mode !== 'read') return ineligible('non_read_mode')
  if (!victimMint || !create || victimMint.mintedInExchangeId !== create.exchangeId)
    return ineligible('no_victim_canary_create')
  const first = decodedRequestOf(create).isReadOperation ? null : prgLocationOf(create)
  if (first === null) return ineligible('create_not_prg')
  if (create.usedHandles.some(h => h !== victimMint.handle))
    return ineligible('create_carries_other_mints')

  const sent = await withHostSendFailure<PrgWitnessOutcome>(async () => {
    const handle = mintPrgWitnessCanary(state, policy.usedPlaintexts, victimMint.format)
    const swap = (t: string): string => wireSwapMint(t, victimMint.plaintext, handle)
    const { headers } = probeAnonReplayHeaders(core, create)
    const form = formBodyOf(create)
    const form0 = form === null ? null : formPageBefore(state, create)
    let body = replayBodyOf(create, swap)
    if (form !== null && form0 !== null) {
      const accept0 = headerCI(form0.requestHeaders, 'accept')
      const form1 = await dispatchExchange(core, state, create.actorPersona, {
        method: 'GET',
        url: `${form0.origin}${form0.pathAndQuery}`,
        headers: accept0 === '' ? {} : { accept: accept0 },
      })
      const refresh =
        form1.status === 200 && hasMediaType(form1.responseHeaders, 'text/html')
          ? formDefaultRefresh(
              form.sent,
              form0.responseBody,
              form1.responseBody,
              victimMint.plaintext,
            )
          : new Map<string, string>()
      if (refresh.size > 0) body = form.rewrite(swap, refresh)
    }
    core.onCounter?.(CREATE_SENT_COUNTER)
    const again = await dispatchExchange(core, state, create.actorPersona, {
      method: create.method.toUpperCase(),
      url: `${create.origin}${swap(create.pathAndQuery)}`,
      headers: Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, swap(String(v))])),
      ...body,
    })
    const second = prgLocationOf(again)
    if (second === null) return ineligible('second_create_not_prg')
    if (second === first) return ineligible('second_create_same_location')
    const accept = headerCI(create.requestHeaders, 'accept')
    for (const url of [second, second, first, first])
      await dispatchExchange(core, state, create.actorPersona, {
        method: 'GET',
        url,
        headers: accept === '' ? {} : { accept },
      })
    return { kind: 'recorded' }
  })
  return sent.kind === 'done' ? sent.value : ineligible('send_failed')
}

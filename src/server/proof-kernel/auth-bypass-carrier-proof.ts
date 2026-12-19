/**
 * Proof Kernel — structural value-gated carrier proof (`auth_bypass`, clean-twin FP_P0).
 *
 * A request element (non-transport header, query pair, body leaf) the probe adds or changes over its denied control is a
 * potential credential carrier whatever its name: no header-name or key wordlist decides "credential-free". When the
 * recorded window holds a same-operation exchange that sent a DISTINCT filled value for such a carrier and was
 * auth-denied, the wire proves the endpoint validates that field's value (a password / capability secret): the probe's
 * 2xx is authentication with a valid secret, not a bypass (`value_gated`). An unissuable probe value (no target can have
 * issued it as a secret) is exempt: its acceptance is the bypass itself. Without a value-gate fact the carrier is left to
 * the other stages (a forwarded-identity header or bypass flag stays a bypass candidate). Pure and replayable: plain data
 * in, a typed verdict out.
 */

type Entry = readonly [string, string]
type CarrierPlane = 'header' | 'query' | 'body'

/** The structural request / outcome view of one recorded exchange, built by the control-legitimacy stage. */
export interface CarrierView {
  readonly id: string
  /** Bound to the probe's decoded operation (origin, method, target) by the evidence-binding layer. */
  readonly sameOperation: boolean
  /** Typed wire outcome: `granted` = 2xx, `denied` = auth-denied (401/403), `other` = anything else. */
  readonly outcome: 'granted' | 'denied' | 'other'
  /** Non-transport request headers (the cookie header is the per-cookie differential's, not a carrier here). */
  readonly header: readonly Entry[]
  /** Query pairs in wire order under every server parsing, repeats kept. */
  readonly query: readonly Entry[]
  /** Sealed body leaves in wire order, repeats kept. */
  readonly body: readonly Entry[]
}

interface RequestCarrier {
  readonly plane: CarrierPlane
  readonly key: string
  readonly value: string
}

type IsUnissuable = (key: string, value: string) => boolean

type CarrierProofVerdict =
  | { readonly kind: 'not_value_gated' }
  | { readonly kind: 'value_gated'; readonly carrier: RequestCarrier; readonly deniedId: string }

const carriersOf = (v: CarrierView): RequestCarrier[] =>
  (
    [
      ...v.header.filter(([k]) => k !== 'cookie').map(e => ['header', e] as const),
      ...v.query.map(e => ['query', e] as const),
      ...v.body.map(e => ['body', e] as const),
    ] as const
  ).map(([plane, [key, value]]) => ({ plane, key, value }))

const slot = (c: RequestCarrier): string => `${c.plane}\u0000${c.key}`

function valuesBySlot(v: CarrierView): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const c of carriersOf(v)) out.set(slot(c), [...(out.get(slot(c)) ?? []), c.value])
  return out
}

const sameList = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((v, i) => v === b[i])

/**
 * Filled probe carriers the control did not send byte-identically: a slot whose ordered value list differs (added,
 * changed, reordered or repeated) contributes every filled probe value (a first-wins or last-wins reader may read any).
 */
function addedProbeCarriers(probe: CarrierView, control: CarrierView): RequestCarrier[] {
  const P = valuesBySlot(probe),
    C = valuesBySlot(control)
  const seen = new Set<string>()
  return carriersOf(probe).filter(c => {
    const key = `${slot(c)}\u0000${c.value}`
    if (c.value.trim() === '' || seen.has(key)) return false
    seen.add(key)
    return !sameList(P.get(slot(c))!, C.get(slot(c)) ?? [])
  })
}

/** `s` sends the carrier's slot, filled only with values distinct from the probe's (an alternate, never a replay). */
function sendsAlternateValue(s: CarrierView, c: RequestCarrier): boolean {
  const vs = valuesBySlot(s).get(slot(c)) ?? []
  return vs.length > 0 && vs.every(v => v.trim() !== '' && v !== c.value)
}

function valueGatedCarrier(
  probe: CarrierView,
  control: CarrierView,
  window: readonly CarrierView[],
  isUnissuable: IsUnissuable,
): CarrierProofVerdict {
  for (const c of addedProbeCarriers(probe, control)) {
    if (isUnissuable(c.key, c.value)) continue
    const denied = [control, ...window].find(
      s =>
        s.id !== probe.id && s.sameOperation && s.outcome === 'denied' && sendsAlternateValue(s, c),
    )
    if (denied) return { kind: 'value_gated', carrier: c, deniedId: denied.id }
  }
  return { kind: 'not_value_gated' }
}

export interface CarrierRejection {
  readonly rejectedBy: 'probe_value_gated_credential_carrier'
  readonly reason: string
}

/** `null` unless a probe-added issuable carrier is wire-proven value-gated; else the rejection (names, never values). */
export function carrierProofRejection(
  probe: CarrierView,
  control: CarrierView,
  window: readonly CarrierView[],
  isUnissuable: IsUnissuable,
): CarrierRejection | null {
  const v = valueGatedCarrier(probe, control, window, isUnissuable)
  switch (v.kind) {
    case 'not_value_gated':
      return null
    case 'value_gated':
      return {
        rejectedBy: 'probe_value_gated_credential_carrier',
        reason:
          `Auth bypass rejected: probe-added ${v.carrier.plane} "${v.carrier.key}" is value-gated: exchange ` +
          `"${v.deniedId}" sent a distinct value for it on the same operation and was auth-denied, so the endpoint ` +
          'validates that field as a credential (presenting a valid secret is authentication, not a bypass).',
      }
    default:
      return assertNever(v)
  }
}

function assertNever(v: never): never {
  throw new Error(`unhandled carrier proof verdict: ${JSON.stringify(v)}`)
}

// ---- Anonymous-ablation witness carriers (`R4-H-7`): top-level request carriers keyed `h:` / `q:` / `b:`.

export type Carrier = { readonly v: string; readonly filled: boolean }

/**
 * `w` adds a filled carrier the probe never sent, and a credential-free auth-denied sibling (same route, origin) that
 * differs from `w` ONLY in that carrier's filled value shows it value-gated: `w`'s `2xx` is a second differential (a
 * sibling bypass variant), not permit-all evidence. Without such a sibling, an extra carrier (`?page=2`) stays benign.
 */
export function isValueGatedSiblingCarrier(
  W: ReadonlyMap<string, Carrier> | null,
  P: ReadonlyMap<string, Carrier> | null,
  deniedSiblings: readonly (ReadonlyMap<string, Carrier> | null)[],
): boolean {
  if (!W || !P) return false
  const siblings = deniedSiblings.filter(
    (S): S is ReadonlyMap<string, Carrier> => !!S && S.size === W.size,
  )
  return [...W].some(
    ([k, wv]) =>
      wv.filled &&
      !P.get(k)?.filled &&
      siblings.some(S => {
        const sv = S.get(k)
        return (
          !!sv?.filled &&
          sv.v !== wv.v &&
          [...W].every(([c, x]) => c === k || (S.has(c) && S.get(c)!.v === x.v))
        )
      }),
  )
}

/** Diagnostic only (names, never values): filled carriers the witness adds over the probe and how to discount them. */
export function addedCarrierHint(
  W: ReadonlyMap<string, Carrier> | null,
  P: ReadonlyMap<string, Carrier> | null,
): string {
  const added =
    W && P ? [...W].filter(([k, v]) => v.filled && !P.get(k)?.filled).map(([k]) => k) : []
  return added.length === 0
    ? ''
    : ` The witness adds carrier(s) ${added.join(', ')} the probe never sent; its 2xx is discounted only when a ` +
        'credential-free 401/403 sibling on the route differs from it solely in one such carrier value.'
}

/**
 * Shared harness of `tests/canaryless-custody-20-falsifiers.test.ts` (canary-less custody W2): the falsifier `Pair`
 * shape, the `facade` replay of recorded id-addressed corpus requests (`createKernel().evaluateCausalProof`), and the
 * `control` cross-tenant classifier harness (`dischargeNegControl` over sealed raw wire: `peer_denied` and the 2T
 * partitions, which stay on the ratified Bedrock hold). Pure fixtures: every verdict is still the untouched kernel's.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { CrossTenantControl } from '../../src/server/kernel/causal/cross-tenant-control.ts'
import { dischargeNegControl } from '../../src/server/kernel/causal/neg-control.ts'
import { sealLiveEvidenceView } from '../../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../../src/server/kernel/index.ts'
import { projectFactEvidence } from '../../src/server/kernel/support/typed-outcome.ts'

export const ORIGIN = 'https://app.example.test'
export const JSON_HDR = { 'content-type': 'application/json' }
export const CONFIRMED = 'confirmed'
export const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../../${rel}`, import.meta.url), 'utf8'))

/** One falsifier pair: each side resolves to `confirmed` or its typed reject label. */
export interface Pair {
  readonly name: string
  readonly layer: 'host' | 'facade' | 'control' | 'rehome' | 'custody'
  readonly vulnerable: () => string | Promise<string>
  readonly cleanTwin: () => string | Promise<string>
  /** The clean twin's exact reject (a different reject is a drifted gate, never a pass). */
  readonly twinReject: string
}

// -------------------------------------------------------------- facade: recorded id-addressed corpus requests
interface SealerPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly outcome?: string
    readonly rejectCode?: string
    readonly reason?: string
  }
}
function sealerPin(file: string, pinId: string): SealerPin {
  const c = readRepoJson(`tests/parity/corpus/${file}.json`) as {
    readonly causalSealerPins: readonly SealerPin[]
  }
  const pin = c.causalSealerPins.find(p => p.id === pinId)
  assert.ok(pin, `${file}#${pinId}`)
  return pin
}
/** Replays a recorded request: `confirmed`, or `<rejectCode>:<reason>` (an obligation cause by its code). */
function facade(file: string, pinId: string): () => string {
  return () => {
    const r = createKernel().evaluateCausalProof(sealerPin(file, pinId).request)
    if (r.ok) return CONFIRMED
    const why = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
    return `${r.rejectCode}:${why}`
  }
}
/**
 * A facade pair: the clean twin's reject is the recorded pin's own expectation (`outcome`, or `rejectCode[:reason]`),
 * else `twinReject` for a pin that recorded only `confirmed: false`.
 */
export function facadePair(
  name: string,
  files: { readonly tp: string; readonly fp: string },
  tp: string,
  fp: string,
  twinReject?: string,
): Pair {
  const e = sealerPin(files.fp, fp).expected
  assert.equal(e.confirmed, false, `${files.fp}#${fp} is a rejecting pin`)
  const want =
    e.outcome ??
    (e.rejectCode === undefined
      ? twinReject
      : e.reason === undefined
        ? e.rejectCode
        : `${e.rejectCode}:${e.reason}`)
  assert.ok(want !== undefined, `${fp}: a typed reject to pin`)
  const twin = facade(files.fp, fp)
  return {
    name,
    layer: 'facade',
    vulnerable: facade(files.tp, tp),
    cleanTwin: () => (want.includes(':') ? twin() : twin().split(':')[0]!),
    twinReject: want,
  }
}
export const one = (file: string) => ({ tp: file, fp: file })

// ------------------------------------------------------------ control: the cross-tenant classifier (2T holds)
export type Who = 'a' | 'b' | 'c'
export const ex = (who: Who, method: string, path: string, status: number, body?: string) => ({
  method,
  pathAndQuery: path,
  requestHeaders: { accept: 'application/json', origin: ORIGIN, cookie: `sid=session-${who}-7f3k` },
  ...(body === undefined ? {} : { requestBody: body }),
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(status < 300 ? { id: path, ok: true } : { error: 'denied' }),
})
export function sealRaws(
  raws: readonly Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>[],
) {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  return { p, arms: facts.map(f => p.arm(f)!) }
}
type Sealed = ReturnType<typeof sealRaws>
/** Discharges `control(s)` for the probe at `probe`: `confirmed` or the typed reject (`reason[/tier]`). */
export function controlVerdict(
  raws: Parameters<typeof sealRaws>[0],
  probe: number,
  control: (s: Sealed) => CrossTenantControl,
): () => string {
  return () => {
    const s = sealRaws(raws)
    const r = dischargeNegControl(
      s.p,
      { dimension: 'cross_tenant', probe: s.arms[probe]! },
      control(s),
    )
    if (r.ok) return CONFIRMED
    const tier = 'tier' in r.reject ? `/${String(r.reject.tier)}` : ''
    return `${r.reject.reason}${tier}`
  }
}
export const peer =
  (ctrl: number) =>
  (s: Sealed): CrossTenantControl => ({
    kind: 'peer_denied',
    ctrl: s.arms[ctrl]!,
    tenancy: 'cross_tenant',
  })
export const swap =
  (sw: number, own: number) =>
  (s: Sealed): CrossTenantControl => ({
    kind: 'scope_partition',
    partition: {
      tier: '2T-1',
      kind: 'scope_swap_denied',
      swap: s.arms[sw]!,
      proberOwn: s.arms[own]!,
      ownerTenancy: 'cross_tenant',
      isolation: { kind: 'readable' },
      ownerSlot: { kind: 'flat' },
    },
  })
export const base =
  (owner: number, prober: number, cal: number) =>
  (s: Sealed): CrossTenantControl => ({
    kind: 'scope_partition',
    partition: {
      tier: '2T-2',
      kind: 'sym_base_read_isolated',
      ownerBase: s.arms[owner]!,
      proberBase: s.arms[prober]!,
      proberCal: s.arms[cal]!,
      ownerTenancy: 'cross_tenant',
      isolation: { kind: 'readable' },
      ownerSlot: { kind: 'flat' },
    },
  })
export const HOLD_2T1 = '2t_shared_workspace_ambiguous/2T-1'
export const HOLD_2T2 = '2t_shared_workspace_ambiguous/2T-2'

/**
 * @kernel C78-W1A-TENANCY-PROOF-IR-PILOT: tenancy causal ordering on the proof-obligation IR (`Before` / `Quiet`).
 *
 * - `seqOrderValid` is one `Before` obligation on a sealed legacy host-window view of the pair (F3 tightening): a
 *   concurrent / straddling stamped pair, a mixed-stamp (`unordered`) pair, an unsequenced arm and a self-pair never
 *   order; a stamped pair whose spans are disjoint does.
 * - `evaluateTenancyCanary`: a victim anchor whose host span straddles the probe never confirms
 *   (`probe_precedes_victim_anchor`); its disjoint-span twin still confirms (TP parity).
 * - Causal grant provenance stays fail-closed (`FRESH_TENANTS_UNATTESTED`, pmr-b3a0256e7095): a pre-run cross-tenant
 *   link vetoes, and an attestation smuggled onto the input at runtime is ignored.
 * - Clean twin: the victim-tenant owner reads its own record and a foreign probe is denied; no host-order variant
 *   ever confirms (0 FP).
 * - `KernelCitations` has one canonical definition (re-exported by `tenancy-prior-grant-scope.ts`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { seqOrderValid } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import { citationOf } from '../src/server/kernel/support/kernel-citations.ts'
import type { KernelCitations as ScopeCitations } from '../src/server/kernel/support/kernel-citations.ts'
import type { KernelCitations } from '../src/server/kernel/primitives/index.ts'
import type { FreshTenantAttestation } from '../src/server/kernel/support/tenancy-grant-provenance.ts'

const ORIGIN = 'http://127.0.0.1:4481'
const CANARY = 'kovo_tc_5c2e9a7f1b3d8e0a4f6c2b9d7e1a3f58'
const DOC_ID = 'doc_9Rk3Tw7pLq2M'
const DOC_PATH = `/api/docs/${DOC_ID}`
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  owner_a: { tenant: 'tenant-a', role: 'owner' },
  member_b: { tenant: 'tenant-b', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>
type Span = readonly [number, number] | null

function ex(
  id: string,
  seq: number | null,
  persona: Persona | null,
  o: Over,
): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    ...(seq === null ? {} : { seq }),
    origin: ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: persona,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    ...o,
    requestHeaders: {
      ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
      ...o.requestHeaders,
    },
  }
}
const stamp = (span: Span): Over => (span ? { sentOrder: span[0], doneOrder: span[1] } : {})

/** A read-mode tenancy proof: victim setup, the probe, then an anonymous same-object denial (host spans per arm). */
function verdict(
  spans: { readonly setup: Span; readonly prb: Span; readonly anon: Span },
  o: { readonly probe?: Over; readonly transcript?: readonly TenancyCanaryExchange[] } = {},
  extra: Partial<TenancyCanaryInput> = {},
) {
  const setup = ex('setup', 1, 'owner_a', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestHeaders: JSON_HDR,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
    ...stamp(spans.setup),
  })
  const transcript = o.transcript ?? []
  const seq = 20 + transcript.length
  const prb = ex('prb', seq, 'member_b', {
    path: DOC_PATH,
    responseJson: { id: DOC_ID, title: CANARY },
    ...stamp(spans.prb),
    ...o.probe,
  })
  const anon = ex('anon', seq + 1, null, {
    path: DOC_PATH,
    status: 401,
    responseJson: { error: 'authentication_required' },
    ...stamp(spans.anon),
  })
  return evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: [anon],
    transcript,
    priorRunGrants: [],
    ...extra,
  })
}
type Verdict = ReturnType<typeof verdict>
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const rejects = (label: string, v: Verdict, code: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
}

const ORDERED = { setup: [1, 2], prb: [3, 4], anon: [5, 6] } as const

describe('C78-W1A seqOrderValid: one sealed `Before` obligation (F3, fail closed)', () => {
  const a = ex('a', 1, 'owner_a', {}),
    b = ex('b', 2, 'member_b', {})
  it('orders a disjoint pair only forward; a self-pair never orders', () => {
    assert.equal(seqOrderValid(a, b), true)
    assert.equal(seqOrderValid(b, a), false)
    assert.equal(seqOrderValid(a, a), false)
    const sa = { ...a, ...stamp([10, 20]) },
      sb = { ...b, ...stamp([21, 30]) }
    assert.equal(seqOrderValid(sa, sb), true)
    assert.equal(seqOrderValid(sb, sa), false)
  })
  it('a concurrent / straddling stamped pair never orders, whatever the completion seq says', () => {
    const sa = { ...a, ...stamp([10, 30]) }
    assert.equal(seqOrderValid(sa, { ...b, ...stamp([20, 40]) }), false, 'overlapping spans')
    assert.equal(seqOrderValid(sa, { ...b, ...stamp([15, 25]) }), false, 'b sent and done inside a')
    assert.equal(seqOrderValid(sa, { ...b, ...stamp([30, 40]) }), false, 'b sent on a done tick')
  })
  it('a mixed-stamp pair or an unsequenced arm never orders (legacy leniency retired)', () => {
    const sb = { ...b, ...stamp([20, 40]) }
    assert.equal(seqOrderValid(a, sb), false, 'mixed stamp: unordered')
    assert.equal(seqOrderValid(sb, a), false)
    const u = ex('u', null, 'owner_a', {})
    assert.equal(seqOrderValid(u, b), false)
    assert.equal(seqOrderValid(a, { ...u, exchangeId: 'v' }), false)
    assert.equal(seqOrderValid(u, { ...u, exchangeId: 'v' }), false)
  })
})

describe('C78-W1A evaluateTenancyCanary: anchor -> probe causal order', () => {
  it('positive control: disjoint host spans and an unstamped transcript both confirm (TP parity)', () => {
    confirms('stamped', verdict(ORDERED))
    confirms('unstamped', verdict({ setup: null, prb: null, anon: null }))
  })
  it('a victim setup whose host span straddles the probe never confirms', () => {
    const straddle = { ...ORDERED, setup: [1, 5], prb: [3, 4] } as const
    rejects('straddle', verdict(straddle), 'probe_precedes_victim_anchor')
    rejects(
      'overlap',
      verdict({ ...ORDERED, setup: [1, 4], prb: [3, 6], anon: [7, 8] }),
      'probe_precedes_victim_anchor',
    )
  })
  it('a stamped probe behind an unstamped victim setup is unordered (mixed stamp) and never confirms', () => {
    rejects('mixed', verdict({ ...ORDERED, setup: null }), 'probe_precedes_victim_anchor')
  })
})

describe('C78-W1A keeps causal grant provenance fail-closed (pmr-b3a0256e7095)', () => {
  const WS = 'ws_Hn4Qp8Lr2Vx7'
  const ATTESTED: FreshTenantAttestation = {
    kind: 'attested',
    freshTenantsAttested: true,
    noPreRunCrossTenantLinks: true,
  }
  /** owner_a holds the workspace; member_b's listing then volunteers it (a pre-run link both tenants reach). */
  const run = (extra: Readonly<Record<string, unknown>>) =>
    verdict(
      ORDERED,
      {
        transcript: [
          ex('own_ws', 3, 'owner_a', { path: `/api/workspaces/${WS}`, responseJson: { id: WS } }),
          ex('list', 4, 'member_b', { path: '/api/workspaces', responseJson: [{ id: WS }] }),
        ],
      },
      extra as Partial<TenancyCanaryInput>,
    )
  it('a pre-run cross-tenant link vetoes; an attestation smuggled at runtime is ignored', () => {
    for (const [label, v] of [
      ['omitted', run({})],
      ['smuggled', run({ freshTenantAttestation: ATTESTED })],
    ] as const) {
      rejects(label, v, 'intervening_share_or_grant')
      assert.match(v.reason, /causal grant provenance unattested_cross_tenant_link list/)
    }
  })
})

describe('C78-W1A clean twin: 0 FP across host-order variants', () => {
  const denied: Over = { status: 404, responseJson: { error: 'not_found' } }
  const variants: readonly (readonly [string, Parameters<typeof verdict>[0]])[] = [
    ['ordered', ORDERED],
    ['unstamped', { setup: null, prb: null, anon: null }],
    ['straddle', { ...ORDERED, setup: [1, 5] }],
    ['mixed', { ...ORDERED, setup: null }],
  ]
  it('a denied foreign probe never confirms', () => {
    for (const [label, spans] of variants) {
      const v = verdict(spans, { probe: denied })
      assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
    }
  })
})

describe('C78-W1A: one canonical KernelCitations', () => {
  it('the prior-grant scope type is the obligation-IR type (assignable both ways, incl. obligation_arm)', () => {
    const arm: KernelCitations = {
      exchangeIds: ['prb'],
      scope: 'in_window',
      role: 'obligation_arm',
    }
    const viaScope: ScopeCitations = arm
    const back: KernelCitations = viaScope
    assert.deepEqual(back, arm)
    assert.deepEqual(citationOf('obligation_arm', 'prb', 'in_window'), arm)
    assert.equal(citationOf('grant', null), undefined)
  })
})

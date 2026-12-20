// @kernel
/**
 * DJ-RG S3 (Rung-1, < 5s, defensive clean-twin QA over offline kernel inputs): an earlier round's prober read of an
 * object an earlier owner create minted under a SHORT INTEGER id (`{"resourceId":9}` / `Location: /accounts/9`) is the
 * same claimed leak as the settling probe. Slot identity (`returnsAtSlot`, bound to the settling create's route template
 * and response slot) binds it for a sub-floor id, while every value-level guard of the RSR-W1 exemption stays intact
 * (the settling probe discloses the value, no owner request sends it, a fresh in-run owner mint precedes the read).
 * Clean twins: an unminted (pre-existing) object, a settling write that does not disclose the value, a read-only
 * workspace listing volunteering an owner container id, a cross-route short-int alias and a moved response slot all
 * keep `unattested_cross_tenant_link`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { returnsAtSlot } from '../src/server/kernel/support/prior-round-mint-slot.ts'
import {
  causalGrantProvenanceVeto,
  causalGrantProvenanceVetoWitness,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'

const CANARY = 'kovo_tc_5c2e8a0f6d3b9e1a7c4f2d8b0e6a3c91'
/** The server-assigned owner value every round's read discloses (the claimed leak). */
const X = 'org_Rk7Tn2Qx9Lm4'

interface Spec {
  readonly role?: ProvenanceExchange['role']
  readonly scope?: ProvenanceExchange['scope']
  readonly principal: ProvenanceExchange['principal']
  readonly write?: boolean
  readonly target: string
  readonly body?: unknown
  /** Decoded JSON response (`undefined`: none). */
  readonly res?: unknown
  /** Raw response text; defaults to the JSON rendering. */
  readonly resText?: string
}
const SEQ = new WeakMap<ProvenanceExchange, number>()
function px(id: string, seq: number, s: Spec): ProvenanceExchange {
  const port: ProvenanceExchange = Object.freeze({
    id,
    role: s.role ?? 'timeline',
    scope: s.scope ?? 'run',
    // Not the probe's decoded operation: only the RSR-W1 any-operation leak-read path can exempt the hop.
    sameOperationAsProbe: false,
    sameTargetAsRunOwner: false,
    principal: s.principal,
    refused: false,
    committedWrite: s.write ?? false,
    requestText: [s.target, ...(s.body === undefined ? [] : [JSON.stringify(s.body)])].join('\n'),
    responseJson: s.res,
    responseText: s.resText ?? (s.res === undefined ? '' : JSON.stringify(s.res)),
  })
  SEQ.set(port, seq)
  return port
}
const before = (a: ProvenanceExchange, b: ProvenanceExchange): boolean =>
  a.scope === b.scope && SEQ.get(a)! < SEQ.get(b)!
const input = (xs: readonly ProvenanceExchange[]) => ({
  exchanges: xs,
  before,
  attestation: FRESH_TENANTS_UNATTESTED,
  hostMinted: new Set([CANARY]),
  probedObjectIds: new Set(['12']),
})

// Earlier round: the owner creates account 9 (JSON body slot); its response also names the owner org.
const createJson = (id: number) =>
  px('r_create', 1, {
    principal: 'owner',
    write: true,
    target: '/accounts',
    body: { name: 'first' },
    res: { resourceId: id, orgId: X },
  })
// Earlier round: the owner creates account 9 with an empty `201` body and a `Location` slot; an owner read names the org.
const createLocation = () => [
  px('r_org', 0, { principal: 'owner', target: '/org', res: { orgId: X } }),
  px('r_create', 1, {
    principal: 'owner',
    write: true,
    target: '/accounts',
    body: { name: 'first' },
    resText: '/accounts/9',
  }),
]
const priorRead = (target = '/accounts/9', res: unknown = { resourceId: 9, orgId: X }) =>
  px('r_read', 2, { principal: 'prober', target, res })
// Settling proof: the owner creates account 12 (host canary), the prober reads it and receives the same org.
const anchor = px('setup', 10, {
  role: 'anchor',
  scope: 'proof',
  principal: 'owner',
  write: true,
  target: '/accounts',
  body: { name: CANARY },
  res: { resourceId: 12, name: CANARY, orgId: X },
})
// The same settling create on an app that mints at a `Location` slot (empty `201` body; the org rides a header line).
const anchorLocation = px('setup', 10, {
  role: 'anchor',
  scope: 'proof',
  principal: 'owner',
  write: true,
  target: '/accounts',
  body: { name: CANARY },
  resText: `/accounts/12\nx-org: ${X}`,
})
const readProbe = px('prb', 11, {
  role: 'probe',
  scope: 'proof',
  principal: 'prober',
  target: '/accounts/12',
  res: { resourceId: 12, name: CANARY, orgId: X },
})
const writeProbe = px('prb', 11, {
  role: 'probe',
  scope: 'proof',
  principal: 'prober',
  write: true,
  target: '/accounts/12',
  body: { name: 'renamed' },
  res: { ok: true },
})
const LINK = { kind: 'unattested_cross_tenant_link', exchangeId: 'r_read' } as const

describe('DJ-RG S3 returnsAtSlot (mint slot for any id shape)', () => {
  it('locates a short integer at a JSON slot and a Location segment; never a lossy double', () => {
    assert.equal(returnsAtSlot(createJson(9), '9'), true)
    assert.equal(returnsAtSlot(createLocation()[1]!, '9'), true)
    assert.equal(returnsAtSlot(createJson(7), '9'), false)
    const lossy = '18014398509481984'
    const big = px('big', 1, { principal: 'owner', target: '/a', resText: `/a/${lossy}` })
    assert.equal(returnsAtSlot(big, lossy), false)
  })
})

describe('DJ-RG S3 paired TPs: an earlier round read of a short-int owner mint is the same claimed leak', () => {
  it('TP-1: JSON-body slot `{"resourceId":9}` confirms', () => {
    assert.equal(
      causalGrantProvenanceVeto(input([createJson(9), priorRead(), anchor, readProbe])),
      null,
    )
  })
  it('TP-2: `201` empty body with `Location: /accounts/9` confirms', () => {
    const xs = [...createLocation(), priorRead(), anchorLocation, readProbe]
    assert.equal(causalGrantProvenanceVeto(input(xs)), null)
  })
  it('TP-3: the witness names the exact prober hop, value, owner carrier and scope of a link', () => {
    const w = causalGrantProvenanceVetoWitness(
      input([createJson(7), priorRead(), anchor, readProbe]),
    )
    assert.deepEqual(w.veto, LINK)
    assert.deepEqual(w.link, {
      proberExchangeId: 'r_read',
      value: X.toLowerCase(),
      ownerExchangeId: 'setup',
      ownerScope: 'proof',
    })
    const clean = causalGrantProvenanceVetoWitness(
      input([createJson(9), priorRead(), anchor, readProbe]),
    )
    assert.deepEqual(clean, { veto: null, link: null })
  })
})

describe('DJ-RG S3 clean-twin negative controls keep `unattested_cross_tenant_link`', () => {
  it('NC-1: no in-run owner create returned 9 (a pre-existing object) vetoes', () => {
    assert.deepEqual(
      causalGrantProvenanceVeto(input([createJson(7), priorRead(), anchor, readProbe])),
      LINK,
    )
  })
  it('NC-2: a settling write-mode probe whose response does not disclose the value vetoes', () => {
    assert.deepEqual(
      causalGrantProvenanceVeto(input([createJson(9), priorRead(), anchor, writeProbe])),
      LINK,
    )
  })
  it('NC-3: a read-only workspace listing volunteering an owner container id vetoes', () => {
    const listing = priorRead('/workspaces', { items: [{ orgId: X }] })
    assert.deepEqual(
      causalGrantProvenanceVeto(input([createJson(9), listing, anchor, readProbe])),
      LINK,
    )
  })
  it('NC-4: a short-int alias on another route (`/exports/9`, `/accounts/7/9`) never binds the minted slot', () => {
    for (const target of ['/exports/9', '/accounts/7/9', '/accounts/9/owner']) {
      const xs = [createJson(9), priorRead(target), anchor, readProbe]
      assert.deepEqual(causalGrantProvenanceVeto(input(xs)), LINK, target)
    }
  })
  it('NC-5: a short int minted at another response slot than the settling create vetoes', () => {
    const moved = px('r_create', 1, {
      principal: 'owner',
      write: true,
      target: '/accounts',
      body: { name: 'first' },
      res: { data: { resourceId: 9 }, orgId: X },
    })
    assert.deepEqual(
      causalGrantProvenanceVeto(input([moved, priorRead(), anchor, readProbe])),
      LINK,
    )
    // A `Location` mint never matches a settling JSON-body mint (and vice versa).
    const xs = [...createLocation(), priorRead(), anchor, readProbe]
    assert.deepEqual(causalGrantProvenanceVeto(input(xs)), LINK)
  })
})

/**
 * EP-PROBE-ISO M3 (`ep-w0-h2-mint-slot`): prior-round mint-slot matching and shared `born_in_proof` post-probe custody.
 *
 * Rejecting FP bypass pins (each with its clean twin):
 *   - a pre-seeded workspace `PATCH`ed with a host canary (explicit `/workspaces/<id>` or implicit `/workspace`) and
 *     volunteered by a post-probe listing is `pre_existing`: both `tenancy-grant-provenance.ts` and `grant-window.ts`
 *     reject; so does a collection `POST` that echoes a workspace id (R3-05 review: an upsert of a pre-run shared
 *     workspace is wire-identical to a fresh create, and no sealed plane proves a create, so nothing is `born_in_proof`);
 *   - parent / FK id aliasing across collections (`/clients/<n>` vs `/savingsaccounts/<n>`) is no prior-round probe;
 *   - a lossy `> 2^53` JSON double never names a minted slot;
 *   - a create by a non-owner, or a read, never mints a prior-round slot.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateGrantWindow,
  type GrantWindowHop,
} from '../src/server/kernel/causal/grant-window.ts'
import { sealOfflineSnapshotForTests } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealInput } from '../src/server/kernel/evidence-view/types.ts'
import {
  matchPriorRoundMintSlot,
  requestTargetPath,
  NO_PROVABLE_CREATE_SLOT,
  valueBirth,
  type BirthCustody,
} from '../src/server/kernel/support/prior-round-mint-slot.ts'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'

const CANARY = 'kovo_tc_3a7e1c9f5b2d8e4a6c0f1b3d7e9a2c58'
const CANARY2 = 'kovo_tc_8d2f6b0a4c9e1f7b3d5a2c8e0f6b4d19'
const WS = 'ws_Pq8Lm3Xz7Kc2'
const DOC = 'doc_Km8Px3Vn6Rz2'
const ORG = 'org_Hq7Tn3Kx9Wd'

interface XSpec {
  readonly role?: ProvenanceExchange['role']
  readonly scope?: ProvenanceExchange['scope']
  readonly principal: ProvenanceExchange['principal']
  readonly write?: boolean
  readonly refused?: boolean
  readonly sameOp?: boolean
  readonly target: string
  readonly body?: unknown
  readonly res: unknown
  readonly resText?: string
}

const SEQ = new WeakMap<ProvenanceExchange, number>()
function x(id: string, seq: number, s: XSpec): ProvenanceExchange {
  const port: ProvenanceExchange = Object.freeze({
    id,
    role: s.role ?? 'timeline',
    scope: s.scope ?? 'proof',
    sameOperationAsProbe: s.sameOp ?? false,
    sameTargetAsRunOwner: false,
    principal: s.principal,
    refused: s.refused ?? false,
    committedWrite: s.write ?? false,
    requestText: [s.target, s.body === undefined ? '' : JSON.stringify(s.body)].join('\n'),
    responseJson: s.res,
    responseText: s.resText ?? JSON.stringify(s.res),
  })
  SEQ.set(port, seq)
  return port
}

/** Sealed order within one scope; cross-scope pairs are never `before` (no shared host stamps, fail closed). */
const before = (a: ProvenanceExchange, b: ProvenanceExchange): boolean =>
  a.scope === b.scope && SEQ.get(a)! < SEQ.get(b)!

function provenance(xs: readonly ProvenanceExchange[], probedIds: readonly string[]) {
  return causalGrantProvenanceVeto({
    exchanges: xs,
    before,
    attestation: FRESH_TENANTS_UNATTESTED,
    hostMinted: new Set([CANARY, CANARY2]),
    probedObjectIds: new Set(probedIds),
  })
}

const link = (id: string) => ({ kind: 'unattested_cross_tenant_link', exchangeId: id })

// --- grant-window twins (the same wire, as `GrantWindowHop` planes) ---
interface HopSpec {
  readonly principal: GrantWindowHop['principal']
  readonly write?: boolean
  readonly sent: readonly string[]
  readonly issued: readonly string[]
}
const hop = (id: string, s: HopSpec): GrantWindowHop =>
  Object.freeze({
    id,
    principal: s.principal,
    effect: s.write ? 'write' : 'safe_read',
    outcome: 'served',
    sent: { kind: 'read' as const, held: new Set(s.sent), readings: new Set<string>() },
    addressed: null,
    route: null,
    content: 'representation',
    headerIssued: new Set<string>(),
    issued: new Set(s.issued),
    setCookie: 'none',
  })
const sealOf = (id: string, seq: number): SealInput => ({
  exchangeId: id,
  epoch: { id: 'e1' },
  seq,
  sent: null,
  done: null,
  target: `/x/${id}`,
  status: 200,
  responseBody: { kind: 'absent' },
})
function grantWindow(
  seqHops: readonly (readonly [number, GrantWindowHop])[],
  probedIds: readonly string[],
) {
  const hops = seqHops.map(([, h]) => h)
  const anchor = hops.find(h => h.id === 'setup')!
  const probe = hops.find(h => h.id === 'prb')!
  return evaluateGrantWindow({
    view: sealOfflineSnapshotForTests(seqHops.map(([seq, h]) => sealOf(h.id, seq))),
    scope: { kind: 'cross_tenant' },
    anchor,
    probe,
    others: hops.filter(h => h !== anchor && h !== probe),
    hostMinted: new Set([CANARY, CANARY2]),
    probedObjectIds: new Set(probedIds),
  })
}

describe('EP-PROBE-ISO M3: born_in_proof post-probe custody (provenance + grant window)', () => {
  // A flat-path document in a workspace the owner wrote to; the prober lists its workspaces AFTER the probe.
  const flat = (wsWrite: ProvenanceExchange) => [
    wsWrite,
    x('setup', 2, {
      role: 'anchor',
      principal: 'owner',
      write: true,
      target: '/api/docs',
      body: { title: CANARY2, workspace: WS },
      res: { id: DOC, workspace: WS, title: CANARY2 },
    }),
    x('prb', 3, {
      role: 'probe',
      principal: 'prober',
      target: `/api/docs/${DOC}`,
      res: { id: DOC, workspace: WS, title: CANARY2 },
    }),
    x('list', 4, { principal: 'prober', target: '/api/workspaces', res: [{ id: WS }] }),
  ]

  it('rejects a PATCH into a pre-seeded workspace (explicit id) volunteered post-probe, in BOTH primitives', () => {
    const patch = x('ws_patch', 1, {
      principal: 'owner',
      write: true,
      target: `/api/workspaces/${WS}`,
      body: { name: CANARY },
      res: { id: WS, name: CANARY },
    })
    // The PATCH sent WS, so it neither mints nor exonerates it: provenance rejects (WS reads as a prober identity value).
    assert.deepEqual(provenance(flat(patch), [DOC]), {
      kind: 'prober_identity_in_anchor',
      exchangeId: 'setup',
    })
    // An earlier owner read exonerates WS from identity: the post-probe listing is then the H2 link itself.
    const ownRead = x('own_ws', 0, {
      principal: 'owner',
      target: '/api/workspaces',
      res: [{ id: WS }],
    })
    assert.deepEqual(provenance([ownRead, ...flat(patch)], [DOC]), link('list'))
    const gw = grantWindow(
      [
        [
          1,
          hop('ws_patch', {
            principal: 'grantor',
            write: true,
            sent: [WS, CANARY],
            issued: [WS, CANARY],
          }),
        ],
        [
          2,
          hop('setup', {
            principal: 'grantor',
            write: true,
            sent: [CANARY2, WS],
            issued: [DOC, WS, CANARY2],
          }),
        ],
        [3, hop('prb', { principal: 'prober', sent: [DOC], issued: [DOC, WS, CANARY2] })],
        [4, hop('list', { principal: 'prober', sent: [], issued: [WS] })],
      ],
      [DOC],
    )
    assert.deepEqual(gw, { kind: 'vetoed', code: 'grant_window_unattested_link', hopId: 'list' })
  })

  it('rejects a PATCH into an implicit current workspace (id never sent) volunteered post-probe, in BOTH primitives', () => {
    const patch = x('ws_patch', 1, {
      principal: 'owner',
      write: true,
      target: '/api/workspace',
      body: { name: CANARY },
      res: { id: WS, name: CANARY },
    })
    // No sealed request ever addresses WS under `/api/workspace`: no REST create slot, so WS stays `pre_existing`.
    assert.deepEqual(provenance(flat(patch), [DOC]), link('list'))
    const gw = grantWindow(
      [
        [
          1,
          hop('ws_patch', {
            principal: 'grantor',
            write: true,
            sent: [CANARY],
            issued: [WS, CANARY],
          }),
        ],
        [
          2,
          hop('setup', {
            principal: 'grantor',
            write: true,
            sent: [CANARY2, WS],
            issued: [DOC, WS, CANARY2],
          }),
        ],
        [3, hop('prb', { principal: 'prober', sent: [DOC], issued: [DOC, WS, CANARY2] })],
        [4, hop('list', { principal: 'prober', sent: [], issued: [WS] })],
      ],
      [DOC],
    )
    assert.deepEqual(gw, { kind: 'vetoed', code: 'grant_window_unattested_link', hopId: 'list' })
  })

  it('R3-05 review: a collection POST echoing a workspace id (create OR upsert of a pre-run shared one) never births it', () => {
    const create = x('ws_create', 1, {
      principal: 'owner',
      write: true,
      target: '/api/workspaces',
      body: { name: CANARY },
      res: { id: WS, name: CANARY },
    })
    const nested = [
      create,
      x('setup', 2, {
        role: 'anchor',
        principal: 'owner',
        write: true,
        target: `/api/workspaces/${WS}/docs`,
        body: { title: CANARY2 },
        res: { id: DOC, workspace: WS, title: CANARY2 },
      }),
      x('prb', 3, {
        role: 'probe',
        principal: 'prober',
        target: `/api/workspaces/${WS}/docs/${DOC}`,
        res: { id: DOC, workspace: WS, title: CANARY2 },
      }),
      x('list', 4, { principal: 'prober', target: '/api/workspaces', res: [{ id: WS }] }),
    ]
    // A find-or-create `POST /api/workspaces` returning a pre-run shared WS is this exact wire: the listing stays a link.
    assert.deepEqual(provenance(nested, [DOC]), link('list'))
    // One-fact variants: no host canary on the write, an earlier carrier, or a non-owner write keep WS pre_existing too.
    const noCanary = x('ws_create', 1, {
      principal: 'owner',
      write: true,
      target: '/api/workspaces',
      body: { name: 'Quarterly' },
      res: { id: WS, name: 'Quarterly' },
    })
    assert.deepEqual(provenance([noCanary, ...nested.slice(1)], [DOC]), link('list'))
    const earlier = x('own_ws', 0, {
      principal: 'owner',
      target: '/api/workspaces',
      res: [{ id: WS }],
    })
    assert.deepEqual(provenance([earlier, ...nested], [DOC]), link('list'))
    // A non-owner create is no owner custody.
    const outsiderCreate = x('ws_create', 1, {
      principal: 'outsider',
      write: true,
      target: '/api/workspaces',
      body: { name: CANARY },
      res: { id: WS, name: CANARY },
    })
    assert.deepEqual(provenance([outsiderCreate, ...nested.slice(1)], [DOC]), link('list'))
  })

  it('grant window: hop planes carry no ordered target, so even a fresh create stays pre_existing (fail closed)', () => {
    const gw = grantWindow(
      [
        [
          1,
          hop('ws_create', {
            principal: 'grantor',
            write: true,
            sent: [CANARY],
            issued: [WS, CANARY],
          }),
        ],
        [
          2,
          hop('setup', {
            principal: 'grantor',
            write: true,
            sent: [WS, CANARY2],
            issued: [DOC, WS, CANARY2],
          }),
        ],
        [3, hop('prb', { principal: 'prober', sent: [WS, DOC], issued: [DOC, WS, CANARY2] })],
        [4, hop('list', { principal: 'prober', sent: [], issued: [WS] })],
      ],
      [DOC],
    )
    assert.equal(gw.kind, 'vetoed')
  })
})

describe('EP-PROBE-ISO M3: prior-round mint-slot matching (any id shape)', () => {
  /** Settling proof: owner creates `<route>` -> id 5; the prober reads `<route>/5`; ORG rides both responses. */
  const proof = (route: string) => [
    x('setup', 10, {
      role: 'anchor',
      principal: 'owner',
      write: true,
      target: `/api/${route}`,
      body: { name: CANARY2 },
      res: { id: 5, name: CANARY2, orgId: ORG },
    }),
    x('prb', 11, {
      role: 'probe',
      principal: 'prober',
      sameOp: true,
      target: `/api/${route}/5`,
      res: { id: 5, name: CANARY2, orgId: ORG },
    }),
  ]
  const runCreate = (route: string, over: Partial<XSpec> = {}) =>
    x('r_create', 1, {
      scope: 'run',
      principal: 'owner',
      write: true,
      target: `/api/${route}`,
      body: { name: 'Acme Ltd' },
      res: { id: 4, orgId: ORG },
      ...over,
    })
  const priorProbe = (route: string, id: string | number = 4) =>
    x('r_prb', 2, {
      scope: 'run',
      principal: 'prober',
      sameOp: true,
      target: `/api/${route}/${String(id)}`,
      res: { id, orgId: ORG },
    })

  it('clean twin: an earlier round probe of a sibling short-integer object at the same mint slot is the same attack', () => {
    assert.equal(
      provenance([runCreate('clients'), priorProbe('clients'), ...proof('clients')], ['5']),
      null,
    )
  })

  it('rejects parent / FK id aliasing across collections (`/clients/<n>` vs `/savingsaccounts/<n>`)', () => {
    const xs = [runCreate('clients'), priorProbe('savingsaccounts'), ...proof('savingsaccounts')]
    assert.deepEqual(provenance(xs, ['5']), link('r_prb'))
  })

  it('rejects a create-into-collection by a non-owner, a refused create, and a read', () => {
    for (const over of [{ principal: 'outsider' }, { refused: true }, { write: false }] as const) {
      const xs = [runCreate('clients', over), priorProbe('clients'), ...proof('clients')]
      // Never a prior-round probe (a refused create also leaves ORG a prober identity value): always rejected.
      assert.notEqual(provenance(xs, ['5']), null, JSON.stringify(over))
    }
  })

  it('rejects a slot moved to another response key, and a prior hop sending a proof-owner value', () => {
    const moved = runCreate('clients', { res: { data: { id: 4 }, orgId: ORG } })
    assert.deepEqual(
      provenance([moved, priorProbe('clients'), ...proof('clients')], ['5']),
      link('r_prb'),
    )
    const sends = x('r_prb', 2, {
      scope: 'run',
      principal: 'prober',
      sameOp: true,
      target: `/api/clients/4?org=${ORG}`,
      res: { id: 4, orgId: ORG },
    })
    // Not an earlier round: it redeems the proof create's freshly issued ORG (no prior-round exemption).
    assert.deepEqual(provenance([runCreate('clients'), sends, ...proof('clients')], ['5']), {
      kind: 'minted_value_redeemed_by_prober',
      exchangeId: 'setup',
    })
  })

  it('P0-1a clean twin: a nested create under a sibling parent id is the same route template', () => {
    for (const [prior, proofParent] of [
      ['parents/10265121/children', 'parents/10265119/children'],
      [
        'parents/3f2a9c1e-7b4d-4e8a-9c2f-1a6b8d0e5f37/children',
        'parents/8c1d4e7a-2b9f-4a3c-8e6d-5f0b1a9c2d74/children',
      ],
    ] as const) {
      const xs = [runCreate(prior), priorProbe(prior), ...proof(proofParent)]
      assert.equal(provenance(xs, ['5']), null, prior)
    }
  })

  it('P0-1a rejects template drift: a parent word, a collection word, or an id-shape change never matches', () => {
    for (const [prior, proofParent] of [
      ['parents/archive/children', 'parents/current/children'],
      ['parents/10265121/children', 'parents/10265119/attachments'],
      ['parents/10265121/children', 'parents/3f2a9c1e-7b4d-4e8a-9c2f-1a6b8d0e5f37/children'],
      ['parents/9007199254740992/children', 'parents/9007199254740990/children'],
    ] as const) {
      const xs = [runCreate(prior), priorProbe(prior), ...proof(proofParent)]
      assert.deepEqual(provenance(xs, ['5']), link('r_prb'), prior)
    }
  })

  it('rejects a lossy > 2^53 JSON double slot; a safe integer twin still matches', () => {
    const port = (lossy: string) => {
      const create = runCreate('clients', { res: { id: lossy, orgId: ORG } })
      const prior = priorProbe('clients', lossy)
      const [setup, prb] = proof('clients')
      const xs = [create, prior, setup!, prb!]
      return matchPriorRoundMintSlot<ProvenanceExchange>({
        probe: prb!,
        prior,
        proofCreates: [setup!],
        runCreates: [create],
        probedIds: new Set(['5']),
        pathOf: e => requestTargetPath(e.requestText),
        freshlyMintedBy: (c, v, p) =>
          String((c.responseJson as { id: unknown }).id) === v &&
          before(c, p) &&
          !xs.some(e => e !== c && e !== p && (requestTargetPath(e.requestText) ?? []).includes(v)),
        inProofOwnerContext: () => false,
        priorSendsProofOwnerValue: false,
      })
    }
    // `9007199254740993` decodes to (and renders as) `9007199254740992`: ~256 wire ids share that one string.
    assert.equal(port('9007199254740992'), false)
    assert.equal(port('9007199254740991'), true)
  })
})

describe('EP-PROBE-ISO M3: mint-slot primitives', () => {
  it('reads the request target from the first line; an unreadable target is null', () => {
    assert.deepEqual(requestTargetPath('/API/Clients/5?x=1\n{"a":1}'), ['api', 'clients', '5'])
    assert.deepEqual(requestTargetPath('https://h.example/api/clients'), ['api', 'clients'])
    assert.equal(requestTargetPath(null), null)
    assert.equal(requestTargetPath('query { me { id } }'), null)
  })

  it('no sealed plane proves a create today', () => {
    assert.deepEqual(NO_PROVABLE_CREATE_SLOT(), [])
  })

  it('valueBirth is born_in_proof only through a create slot', () => {
    const custody = (slots: boolean): BirthCustody<string> => ({
      exchanges: ['c', 'p'],
      ownerWrites: ['c'],
      idOf: e => e,
      before: (a, b) => a === 'c' && b === 'p',
      sendsHostCanary: () => true,
      returns: (e, v) => e === 'c' && v === 'v',
      maySend: () => false,
      mayCarry: (e, v) => v === 'v',
      createSlots: () => (slots ? [{ kind: 'json_key', key: '/id' }] : []),
    })
    assert.deepEqual(valueBirth(custody(true), 'v', 'p'), { kind: 'born_in_proof', createId: 'c' })
    assert.deepEqual(valueBirth(custody(false), 'v', 'p'), { kind: 'pre_existing' })
  })
})

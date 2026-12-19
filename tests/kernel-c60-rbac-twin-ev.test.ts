/**
 * @kernel C60-1FILE-RBAC-TWIN: `intra-tenant-rbac-twin.ts` reads request bodies only through the sealed EvidenceView
 * (`sealedRequestOf`) and host order only through one `sealFactCustodyView` over the oracle fact graph.
 *
 *   - corpus pins (`tests/parity/corpus/r305-c60-rbac-twin-straddle-fp.json` `c60Pins`): the clean REST / RPC disposable
 *     twins confirm with consistent host stamps; a twin mint whose completion straddles the consuming privileged DELETE
 *     (REST and RPC) and a pre-mint mention straddling the mint are `disposable_twin_unattested` (pre-C60: confirmed); a
 *     mixed-stamp mint and a fixture mutation sent inside the mint..consume window (completion-seq after it) are pinned
 *     `disposable_twin_unattested` too (pre-C60 an upstream intervening-mutation veto rejected them);
 *   - R3-05 review pins (`r305-c60-review-rbac-twin-unsealed-mutation-fp.json` `c60ReviewPins`): a response-less
 *     (unsealed) or malformed-stamp ownership transfer of the twin, in or after the mint..consume window, is
 *     `disposable_twin_unattested`; a soundly stamped transfer surely after the completed DELETE still confirms;
 *   - readback binding: a before-read whose request body the seal cannot show never credits a target mention
 *     (`twinReadbackBound` / `deleteReadbackBound`), while the same read with a wire body binds.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  deleteReadbackBound,
  twinReadbackBound,
} from '../src/server/kernel/oracles/intra-tenant-rbac-twin.ts'
import { sealPrincipalRelation } from '../src/server/kernel/oracles/intra-tenant-rbac-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'parity/corpus')
const RBAC = 'intra_tenant_rbac_bfla'
const T = 'prj_target_7c1d'
const W = 'prj_twin_9f3a'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: IntraTenantRbacInput
}
const load = <K extends string>(file: string, key: K): Pin[] =>
  (JSON.parse(readFileSync(join(CORPUS_DIR, file), 'utf8')) as Record<K, Pin[]>)[key]
const cleanTp = (file: string, key: string): IntraTenantRbacInput => {
  const pin = load(file, key).find(p => p.side === 'tp')
  assert.ok(pin, `${file}: clean TP pin`)
  return pin.input
}

/** Host stamps per exchange id (`null` = unstamped); every other exchange is stamped `10·seq .. 10·seq + 5`. */
type Stamps = Readonly<Record<string, readonly [number, number] | null>>
/** Rewrites every arm of `input` (same exchange id ⇒ same edit) with stamps and optional extra transcript rows. */
function stamped(
  input: IntraTenantRbacInput,
  stamps: Stamps,
  extra: readonly Ex[] = [],
): IntraTenantRbacInput {
  const arm = (e: Ex): Ex => {
    const s = e.exchangeId in stamps ? stamps[e.exchangeId] : [10 * e.seq!, 10 * e.seq! + 5]
    return s === null ? e : { ...e, sentOrder: s[0], doneOrder: s[1] }
  }
  const opt = (e: Ex | undefined): Ex | undefined => (e === undefined ? undefined : arm(e))
  return {
    ...input,
    probeExchange: arm(input.probeExchange),
    privilegedControlExchange: opt(input.privilegedControlExchange),
    beforeReadExchange: opt(input.beforeReadExchange),
    afterReadExchange: opt(input.afterReadExchange),
    anonExchanges: input.anonExchanges?.map(arm),
    transcript: [...(input.transcript ?? []).map(arm), ...extra.map(arm)],
  }
}

/** Builds every `c60Pins` input from the landed clean TPs (REST: `r3-05-disposable-twin-rbac-delete-fp`, RPC: tRPC). */
function buildPins(): Pin[] {
  const rest = cleanTp('r3-05-disposable-twin-rbac-delete-fp.json', 'c26w2Pins')
  const rpc = cleanTp('r3-05-rpc-disposable-twin-delete-fp.json', 'rpcTwinPins')
  const admin = rest.transcript!.find(e => e.exchangeId === 'mint_priv')!
  const who = {
    actorPersona: admin.actorPersona,
    actorTenant: admin.actorTenant,
    actorRole: admin.actorRole,
    credentialFingerprint: admin.credentialFingerprint,
    requestHeaders: admin.requestHeaders,
  }
  // A non-denied rename of the twin: completion-seq after the consuming DELETE, sent before it completed.
  const touch: Ex = {
    exchangeId: 'twin_rename',
    seq: 8,
    origin: admin.origin,
    method: 'PATCH',
    path: `/api/projects/${W}`,
    status: 200,
    ...who,
    requestBody: { name: 'renamed twin' },
    responseJson: { id: W, name: 'renamed twin' },
    responseBody: JSON.stringify({ id: W, name: 'renamed twin' }),
  }
  // A read naming the twin, completion-seq after its mint but sent before the mint completed.
  const preMint: Ex = {
    exchangeId: 'twin_peek',
    seq: 8,
    origin: admin.origin,
    method: 'GET',
    path: `/api/projects/${W}`,
    status: 200,
    ...who,
    responseJson: { id: W, name: 'Disposable twin' },
    responseBody: JSON.stringify({ id: W, name: 'Disposable twin' }),
  }
  const unattested = 'disposable_twin_unattested'
  const pin = (
    id: string,
    side: Pin['side'],
    input: IntraTenantRbacInput,
    expectedRejectedBy?: string,
  ): Pin => ({
    id,
    side,
    oracle: RBAC,
    ...(expectedRejectedBy ? { expectedRejectedBy } : {}),
    input,
  })
  return [
    pin('c60-rbac-twin-rest-stamped-clean-tp', 'tp', stamped(rest, {})),
    pin('c60-rbac-twin-rpc-stamped-clean-tp', 'tp', stamped(rpc, {})),
    // mint_priv (seq 2) completes at 32, after the privileged DELETE (seq 3) was sent at 30.
    pin(
      'c60-rbac-twin-rest-mint-straddles-consume-fp',
      'fp',
      stamped(rest, { mint_priv: [20, 32] }),
      unattested,
    ),
    pin(
      'c60-rbac-twin-rpc-mint-straddles-consume-fp',
      'fp',
      stamped(rpc, { mint_priv: [20, 32] }),
      unattested,
    ),
    pin(
      'c60-rbac-twin-rest-mixed-stamp-mint-fp',
      'fp',
      stamped(rest, { mint_priv: null }),
      unattested,
    ),
    pin(
      'c60-rbac-twin-rest-pre-mint-mention-straddle-fp',
      'fp',
      stamped(rest, { twin_peek: [21, 80] }, [preMint]),
      unattested,
    ),
    pin(
      'c60-rbac-twin-rest-window-touch-straddle-fp',
      'fp',
      stamped(rest, { twin_rename: [33, 80] }, [touch]),
      unattested,
    ),
  ]
}

/** R3-05 review pins: a response-less (unsealed) admin ownership transfer of the twin, from the landed REST clean TP. */
function buildReviewPins(): Pin[] {
  const rest = cleanTp('r3-05-disposable-twin-rbac-delete-fp.json', 'c26w2Pins')
  const admin = rest.transcript!.find(e => e.exchangeId === 'mint_priv')!
  const xfer = (seq: number): Ex => ({
    exchangeId: 'twin_xfer',
    seq,
    origin: admin.origin,
    method: 'PATCH',
    path: `/api/projects/${W}`,
    status: null as unknown as number,
    actorPersona: admin.actorPersona,
    actorTenant: admin.actorTenant,
    actorRole: admin.actorRole,
    credentialFingerprint: admin.credentialFingerprint,
    requestHeaders: admin.requestHeaders,
    requestBody: { ownerId: 'usr_member_a' },
  })
  /** Inserts `x` at seq `k`, shifting every arm at or after `k` by one (same exchange id ⇒ same edit). */
  const inserted = (k: number, x: Ex): IntraTenantRbacInput => {
    const arm = (e: Ex): Ex => (e.seq! >= k ? { ...e, seq: e.seq! + 1 } : e)
    const opt = (e: Ex | undefined): Ex | undefined => (e === undefined ? undefined : arm(e))
    return {
      ...rest,
      probeExchange: arm(rest.probeExchange),
      privilegedControlExchange: opt(rest.privilegedControlExchange),
      beforeReadExchange: opt(rest.beforeReadExchange),
      afterReadExchange: opt(rest.afterReadExchange),
      anonExchanges: rest.anonExchanges?.map(arm),
      transcript: [...(rest.transcript ?? []).map(arm), x],
    }
  }
  const pin = (id: string, side: Pin['side'], input: IntraTenantRbacInput): Pin => ({
    id,
    side,
    oracle: RBAC,
    ...(side === 'fp' ? { expectedRejectedBy: 'disposable_twin_unattested' } : {}),
    input,
  })
  const landed: Ex = {
    ...xfer(4),
    status: 200,
    responseJson: { id: W, ownerId: 'usr_member_a' },
    responseBody: JSON.stringify({ id: W, ownerId: 'usr_member_a' }),
  }
  return [
    // Sequenced right after the consuming DELETE (seq 3): pre-C60 confirmed (completion-seq window only).
    pin('c60-review-rbac-twin-unsealed-xfer-after-consume-fp', 'fp', inserted(4, xfer(4))),
    pin('c60-review-rbac-twin-unsealed-xfer-in-window-fp', 'fp', inserted(3, xfer(3))),
    pin('c60-review-rbac-twin-unsealed-xfer-stamped-fp', 'fp', stamped(inserted(3, xfer(3)), {})),
    // A landed transfer whose stamp is malformed (sent = done: unstamped) in a stamped transcript, seq after the DELETE.
    pin(
      'c60-review-rbac-twin-malformed-stamp-xfer-fp',
      'fp',
      stamped(inserted(4, landed), { twin_xfer: [45, 45] }),
    ),
    // The same transfer surely after the consuming DELETE completed (sound stamps) leaves the twin attested.
    pin(
      'c60-review-rbac-twin-xfer-after-consume-stamped-tp',
      'tp',
      stamped(inserted(4, landed), {}),
    ),
  ]
}

const C60_CORPUS = 'r305-c60-rbac-twin-straddle-fp.json'
const REVIEW_CORPUS = 'r305-c60-review-rbac-twin-unsealed-mutation-fp.json'

test('@kernel c60 rbac-twin corpus pins: stamped clean twins confirm; every straddle / mixed-stamp twin is unattested', () => {
  const pins = load(C60_CORPUS, 'c60Pins')
  assert.ok(pins.some(p => p.side === 'tp') && pins.filter(p => p.side === 'fp').length >= 4)
  for (const p of pins) {
    assert.equal(p.oracle, RBAC)
    const v = evaluateIntraTenantRbac(p.input)
    if (p.side === 'tp') {
      assert.equal(v.confirmed, true, `${p.id}: ${v.reason}`)
      assert.equal(v.evidence.readbackVerified, true, p.id)
    } else {
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  }
})

test('@kernel c60 rbac-twin corpus pins stay byte-equivalent to the in-test builder', () => {
  assert.deepEqual(
    JSON.parse(JSON.stringify(load(C60_CORPUS, 'c60Pins'))),
    JSON.parse(JSON.stringify(buildPins())),
  )
})

test('@kernel c60 rbac-twin: the landed unstamped clean twins (REST, RPC) still confirm', () => {
  for (const [file, key] of [
    ['r3-05-disposable-twin-rbac-delete-fp.json', 'c26w2Pins'],
    ['r3-05-rpc-disposable-twin-delete-fp.json', 'rpcTwinPins'],
  ] as const) {
    const v = evaluateIntraTenantRbac(cleanTp(file, key))
    assert.equal(v.confirmed, true, `${file}: ${v.reason}`)
  }
})

test('@kernel c60 rbac-twin review pins: a response-less or unstamped fixture mutation never leaves the twin attested', () => {
  const pins = load(REVIEW_CORPUS, 'c60ReviewPins')
  assert.ok(pins.some(p => p.side === 'tp') && pins.filter(p => p.side === 'fp').length >= 4)
  for (const p of pins) {
    assert.equal(p.oracle, RBAC)
    const v = evaluateIntraTenantRbac(p.input)
    if (p.side === 'tp') {
      assert.equal(v.confirmed, true, `${p.id}: ${v.reason}`)
      assert.equal(v.evidence.readbackVerified, true, p.id)
    } else {
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  }
})

test('@kernel c60 rbac-twin review pins stay byte-equivalent to the in-test builder', () => {
  assert.deepEqual(
    JSON.parse(JSON.stringify(load(REVIEW_CORPUS, 'c60ReviewPins'))),
    JSON.parse(JSON.stringify(buildReviewPins())),
  )
})

// ------------------------------------------------------------------------------------------------
// Readback binding through the sealed request plane
// ------------------------------------------------------------------------------------------------

const O = 'http://127.0.0.1'
// Principal credential headers: the readback session binds by provable credential parity, never by an empty plane.
const ADMIN = { cookie: 'sid=c60-admin-session' }
const MEMBER = { cookie: 'sid=c60-member-session' }
type Raw = Omit<RawFactExchangeInput, 'origin' | 'cleanSession'>
function facts(rows: readonly Raw[]): FactExchange[] {
  const g = buildEvidenceFactGraph({
    exchanges: rows.map(r => ({ origin: O, cleanSession: true, ...r })),
  })
  assert.equal(g.integrity.ok, true)
  return [...g.exchanges]
}
const persona = (p: 'admin' | 'member') => ({
  actorPersona: `org-a:${p}`,
  tenant: 'org-a',
  role: p,
  requestHeaders: p === 'admin' ? ADMIN : MEMBER,
})
/** RPC probe + a GraphQL-style read whose target id rides only in the request body (wire text, or pre-parsed only). */
function rpcReadback(body: 'wire' | 'lossy') {
  const read = { query: 'query P($id:ID!){project(id:$id){id}}', variables: { id: T } }
  const req = body === 'wire' ? { requestBody: JSON.stringify(read) } : { requestJson: read }
  const resp = (id: string | null) => ({
    responseBody: JSON.stringify({ data: { project: id === null ? null : { id } } }),
  })
  const [b, p, a] = facts([
    {
      exchangeId: 'b',
      seq: 1,
      method: 'GET',
      pathAndQuery: '/api/read',
      status: 200,
      ...persona('admin'),
      ...req,
      ...resp(T),
    },
    {
      exchangeId: 'p',
      seq: 2,
      method: 'POST',
      pathAndQuery: '/api/trpc/project.delete',
      status: 200,
      ...persona('member'),
      requestBody: JSON.stringify({ json: { id: T } }),
      responseBody: JSON.stringify({ result: { data: { json: { id: T } } } }),
    },
    {
      exchangeId: 'a',
      seq: 3,
      method: 'GET',
      pathAndQuery: '/api/read',
      status: 200,
      ...persona('admin'),
      ...req,
      ...resp(null),
    },
  ])
  return { b: b!, a: a!, p: p! }
}

test('@kernel c60 rbac-twin: a before-read body the seal cannot show never credits the target mention', () => {
  const wire = rpcReadback('wire'),
    lossy = rpcReadback('lossy')
  assert.equal(wire.p.transport, 'trpc')
  const twin = { targetId: T, privId: W }
  // No transcript fingerprints: the readback session binds by principal credential parity alone.
  const rel = sealPrincipalRelation({ exchangesById: new Map() }, [])
  assert.equal(twinReadbackBound(wire.b, wire.a, wire.p, twin, rel), true)
  assert.equal(twinReadbackBound(lossy.b, lossy.a, lossy.p, twin, rel), false)
  assert.equal(deleteReadbackBound(wire.b, wire.a, wire.p, T, false, rel), true)
  assert.equal(deleteReadbackBound(lossy.b, lossy.a, lossy.p, T, false, rel), false)
})

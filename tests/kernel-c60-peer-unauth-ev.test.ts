/**
 * @kernel C60-1FILE-PEER-UNAUTH: `tenancy-peer-unauth.ts` reads host order and probe request bodies only through a
 * sealed EvidenceView (never raw completion `seq` or raw body fields):
 *   - the same-tenant peer baseline must provably follow the victim anchor's completion and precede the probe
 *     (`placeIn` = `inside`): a straddling or mixed-stamp baseline never credits;
 *   - a named non-victim tenant denial credits the CWE-306 private witness only provably after setup;
 *   - an unobservable (pre-parsed only) probe body is never credential-free.
 * Wholly unstamped transcripts keep the legacy completion-seq order, so every unstamped TP stays green.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  assessPeerIsolation,
  assessUnauthClaim,
  assessUnauthPrivateWitness,
} from '../src/server/kernel/oracles/tenancy-peer-unauth.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4400'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
}
type Stamps = Readonly<Record<string, readonly [number, number]>>

const PIN = 'r305-c60-peer-unauth-straddle-fp'
const PRECREATE = 'r305-fp-unauth-precreation-tenant-404'
const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase
const fingerprint = (p: Persona): string =>
  createHash('sha256').update(`${p.headerName.toLowerCase()}:${p.headerValue}`).digest('hex')

function exchangesOf(
  c: CorpusCase,
  stamps: Stamps,
  fingerprints: boolean,
): TenancyCanaryExchange[] {
  return c.exchanges.map((ex, i) => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    const ho = stamps[ex.id]
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      responseJson: JSON.parse(ex.body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(fingerprints && p ? { credentialFingerprint: fingerprint(p) } : {}),
      ...(ho ? { sentOrder: ho[0], doneOrder: ho[1] } : {}),
    }
  })
}

function inputOf(c: CorpusCase, stamps: Stamps, peer: boolean): TenancyCanaryInput {
  const xs = exchangesOf(c, stamps, !peer)
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const anchor = get('setup'),
    probe = get('prb')
  const victimCanary = CANARY_RE.exec(anchor.responseBody ?? '')![0]
  return {
    mode: 'read',
    priorRunGrants: [],
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    ...(peer ? { peerIsolation: true, attackerBaselineExchange: get('peer_list') } : {}),
    probeExchange: probe,
    anonExchanges: xs.filter(x => x.actorPersona === null && x.exchangeId !== 'prb'),
    controlExchanges: [],
    transcript: xs.filter(x => x.exchangeId !== 'setup' && x.exchangeId !== 'prb'),
  }
}
const sig = (input: TenancyCanaryInput): string => {
  const v = evaluateTenancyCanary(input)
  return v.confirmed ? 'confirmed' : `tenancy_canary/${v.rejectedBy}`
}
const BASELINE_REJECT = 'tenancy_canary/missing_attacker_baseline_control'
const peer = (stamps: Stamps): string => sig(inputOf(load(PIN), stamps, true))

test('C60 peer baseline: a list sent before the victim create completed never confirms (pinned)', () => {
  const c = load(PIN)
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(
    peer({ setup: [1, 4], peer_list: [2, 5], prb: [6, 7], anon_same_object: [8, 9] }),
    BASELINE_REJECT,
  )
})

test('C60 peer baseline: straddling the probe or a mixed-stamp window never credits', () => {
  // Sent after the create but still in flight when the probe was sent.
  assert.equal(
    peer({ setup: [1, 2], peer_list: [3, 6], prb: [4, 7], anon_same_object: [8, 9] }),
    BASELINE_REJECT,
  )
  // Every other arm stamped, the baseline unstamped: the legacy seq fallback never mixes with stamps.
  assert.equal(peer({ setup: [1, 2], prb: [5, 6], anon_same_object: [7, 8] }), BASELINE_REJECT)
  // Only the baseline stamped.
  assert.equal(peer({ peer_list: [3, 4] }), BASELINE_REJECT)
})

test('C60 peer baseline clean twins: provably inside the anchor..probe window, or wholly unstamped, confirms', () => {
  assert.equal(
    peer({ setup: [1, 2], peer_list: [3, 4], prb: [5, 6], anon_same_object: [7, 8] }),
    'confirmed',
  )
  assert.equal(peer({}), 'confirmed')
})

/** CWE-306 twin of the pre-creation pin: tenant B's 404 lands after the setup write (the only private witness). */
const unauthTwin = (): CorpusCase => {
  const c = load(PRECREATE)
  const pre = c.exchanges.find(e => e.id === 'tenant_b_precreate')!
  c.exchanges = [...c.exchanges.filter(e => e !== pre), pre]
  return c
}
const unauth = (stamps: Stamps): string => sig(inputOf(unauthTwin(), stamps, false))

test('C60 CWE-306 tenant witness: a tenant denial sent before setup completed never credits', () => {
  // seq order: setup 1, anon_setup 2, prb 3, tenant_b_precreate 4; the denial was sent before setup was done.
  const straddle = unauth({
    setup: [2, 5],
    anon_setup: [6, 7],
    prb: [8, 9],
    tenant_b_precreate: [1, 10],
  })
  assert.notEqual(straddle, 'confirmed')
  assert.equal(straddle, sig(inputOf(load(PRECREATE), {}, false)))
})

test('C60 CWE-306 tenant witness clean twins: provably after setup, or wholly unstamped, confirms', () => {
  assert.equal(unauth({}), 'confirmed')
  assert.equal(
    unauth({ setup: [1, 2], anon_setup: [3, 4], prb: [5, 6], tenant_b_precreate: [7, 8] }),
    'confirmed',
  )
})

test('C60 CWE-306 claim: an unobservable (pre-parsed only) probe body is never credential-free', () => {
  const input = inputOf(unauthTwin(), {}, false)
  const anchor = input.victimSetupExchange!,
    probe = input.probeExchange
  const graph = buildOracleFactGraph([anchor, probe])
  const anchorFact = graph.exchangesById.get(oracleFactId(anchor))!,
    probeFact = graph.exchangesById.get(oracleFactId(probe))!
  assert.deepEqual(assessUnauthClaim(anchor, anchorFact, probe, probeFact, input), {
    kind: 'accept',
    id: null,
  })
  const lossy = { ...probeFact, requestBody: null, requestJson: { note: 'pre-parsed only' } }
  assert.deepEqual(assessUnauthClaim(anchor, anchorFact, probe, lossy, input), {
    kind: 'reject',
    code: 'unauth_probe_not_credential_free',
  })
  // GraphQL transport: the REST body arm never applies, the unobservable body still fails closed.
  const gql = { ...lossy, transport: 'graphql' as const }
  assert.deepEqual(assessUnauthClaim(anchor, anchorFact, probe, gql, input), {
    kind: 'reject',
    code: 'unauth_probe_not_credential_free',
  })
})

/** R3-05 review: `sameRequestPlane` delete readback query-reading polarity (case-colliding, `+`/`%20`, `;`/`%3B`). */
test('R3-05 review: delete readback rejects case-colliding, plus-vs-percent, and semicolon query drift; clean twin confirms', () => {
  const c = load('r305-review-c60-delete-readback-case-colliding-query-fp')
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  const run = (beforePath: string, afterPath: string): string => {
    const xs = exchangesOf(c, {}, false).map(ex =>
      ex.exchangeId === 'before'
        ? { ...ex, path: beforePath }
        : ex.exchangeId === 'after'
          ? { ...ex, path: afterPath }
          : ex,
    )
    const get = (id: string) => xs.find(x => x.exchangeId === id)!
    const before = get('before'),
      probe = get('prb'),
      after = get('after')
    const victimCanary = CANARY_RE.exec(before.responseBody ?? '')![0]
    return sig({
      mode: 'delete',
      priorRunGrants: [],
      victimCanary,
      hostMintLedger: [
        {
          canary: victimCanary,
          ownerPersona: before.actorPersona ?? '',
          ownerTenant: before.actorTenant ?? '',
          purpose: 'victim_seed',
          mintedInExchangeId: before.exchangeId,
        },
      ],
      beforeReadExchange: before,
      probeExchange: probe,
      afterReadExchange: after,
      anonExchanges: [get('anon_same_object')],
      controlExchanges: [],
      transcript: xs.filter(x => !['before', 'prb', 'after'].includes(x.exchangeId)),
    })
  }
  assert.equal(
    run(
      '/api/notes/note_a49?view=invalid&View=valid',
      '/api/notes/note_a49?View=valid&view=invalid',
    ),
    'tenancy_canary/readback_operation_mismatch',
  )
  assert.equal(
    run('/api/notes/note_a49?locale=en%20us', '/api/notes/note_a49?locale=en+us'),
    'tenancy_canary/readback_operation_mismatch',
  )
  assert.equal(
    run('/api/notes/note_a49?a=1%3Bb%3D2', '/api/notes/note_a49?a=1;b=2'),
    'tenancy_canary/readback_operation_mismatch',
  )
  assert.equal(run('/api/notes/note_a49?view=valid', '/api/notes/note_a49?view=valid'), 'confirmed')
})

/** R3-05 review: CWE-306 credit arms reject method-override, stale-generation, repeated-query, and dup-JSON denials. */
test('R3-05 review: CWE-306 witness rejects method-override, stale-generation, repeated-query, and dup-JSON denials; clean twins confirm', () => {
  const c = load('r305-review-c60-unauth-method-override-tenant-denial-fp')
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  const buildUnauth = (patchTenant?: (ex: TenancyCanaryExchange) => TenancyCanaryExchange) => {
    const raw = c.exchanges as (CorpusEx & { requestHeaders?: Record<string, string> })[]
    const xs = exchangesOf(c, {}, true).map((ex, i) => {
      const merged: TenancyCanaryExchange = {
        ...ex,
        requestHeaders: { ...(raw[i]?.requestHeaders ?? {}), ...(ex.requestHeaders ?? {}) },
      }
      return ex.exchangeId === 'tenant_b_lookup' && patchTenant ? patchTenant(merged) : merged
    })
    const get = (id: string) => xs.find(x => x.exchangeId === id)!
    const anchor = get('setup'),
      probe = get('prb')
    const victimCanary = CANARY_RE.exec(anchor.responseBody ?? '')![0]
    return {
      mode: 'read' as const,
      priorRunGrants: [],
      victimCanary,
      hostMintLedger: [
        {
          canary: victimCanary,
          ownerPersona: anchor.actorPersona ?? '',
          ownerTenant: anchor.actorTenant ?? '',
          purpose: 'victim_seed' as const,
          mintedInExchangeId: anchor.exchangeId,
        },
      ],
      victimSetupExchange: anchor,
      probeExchange: probe,
      anonExchanges: [get('anon_setup')],
      controlExchanges: [],
      transcript: xs.filter(x => x.exchangeId !== 'setup' && x.exchangeId !== 'prb'),
    }
  }
  assert.equal(sig(buildUnauth()), 'tenancy_canary/missing_same_operation_denied_control')
  const cleanHeaders = (ex: TenancyCanaryExchange): TenancyCanaryExchange => ({
    ...ex,
    requestHeaders: Object.fromEntries(
      Object.entries(ex.requestHeaders ?? {}).filter(
        ([k]) => k.toLowerCase() !== 'x-http-method-override',
      ),
    ),
  })
  assert.equal(sig(buildUnauth(cleanHeaders)), 'confirmed')
  assert.equal(
    sig(buildUnauth(ex => ({ ...cleanHeaders(ex), evidenceInvalid: 'stale_generation' as const }))),
    'tenancy_canary/missing_same_operation_denied_control',
  )
  // Direct oracle check: duplicate JSON key body and repeated query key never credit assessUnauthPrivateWitness.
  const dupInput = buildUnauth(ex => ({
    ...cleanHeaders(ex),
    requestBody: '{"id":"post_OTHER","id":"post_7Kq2xV9mPz4R"}',
  }))
  const poolDup = [dupInput.victimSetupExchange!, dupInput.probeExchange, ...dupInput.transcript!]
  const gDup = buildOracleFactGraph(poolDup)
  assert.equal(
    assessUnauthPrivateWitness(
      gDup,
      poolDup,
      gDup.exchangesById.get(oracleFactId(dupInput.victimSetupExchange!))!,
      gDup.exchangesById.get(oracleFactId(dupInput.probeExchange))!,
      'tenant-a',
      'post_7Kq2xV9mPz4R',
    ),
    null,
  )
  const qBase = inputOf(unauthTwin(), {}, false)
  const qProbe = { ...qBase.probeExchange, path: '/api/posts?id=1042' }
  const qPool = (tenantPath: string) => [
    qBase.victimSetupExchange!,
    qProbe,
    ...qBase.transcript!.map(x =>
      x.exchangeId === 'tenant_b_precreate' ? { ...x, path: tenantPath } : x,
    ),
  ]
  for (const [tenantPath, want] of [
    ['/api/posts?id=9999&id=1042', null],
    ['/api/posts?id=1042', 'tenant_b_precreate'],
  ] as const) {
    const p = qPool(tenantPath)
    const g = buildOracleFactGraph(p)
    assert.equal(
      assessUnauthPrivateWitness(
        g,
        p,
        g.exchangesById.get(oracleFactId(qBase.victimSetupExchange!))!,
        g.exchangesById.get(oracleFactId(qProbe))!,
        'tenant-a',
        '1042',
      ),
      want,
    )
  }
})

/** R3-05 review: peer-isolation anon 401 control binds authority, freshness, credential-free, body, method, order, and query. */
test('R3-05 review: peer anon 401 rejects other-vhost, stale, body-injected, method-overridden, credentialed, pre-anchor, and repeated-query controls', () => {
  const c = load('r305-review-c60-peer-anon-other-vhost-401-fp')
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  const raw = c.exchanges as (CorpusEx & { requestHeaders?: Record<string, string> })[]
  const run = (patchAnon401?: (ex: TenancyCanaryExchange) => TenancyCanaryExchange): string => {
    const xs = exchangesOf(c, {}, false).map((ex, i) => {
      const merged: TenancyCanaryExchange = {
        ...ex,
        requestHeaders: { ...(raw[i]?.requestHeaders ?? {}), ...(ex.requestHeaders ?? {}) },
      }
      return ex.exchangeId === 'anon_other_vhost_401' && patchAnon401
        ? patchAnon401(merged)
        : merged
    })
    const get = (id: string) => xs.find(x => x.exchangeId === id)!
    const anchor = get('setup'),
      probe = get('prb')
    const victimCanary = CANARY_RE.exec(anchor.responseBody ?? '')![0]
    return sig({
      mode: 'read',
      peerIsolation: true,
      priorRunGrants: [],
      victimCanary,
      hostMintLedger: [
        {
          canary: victimCanary,
          ownerPersona: anchor.actorPersona ?? '',
          ownerTenant: anchor.actorTenant ?? '',
          purpose: 'victim_seed',
          mintedInExchangeId: anchor.exchangeId,
        },
      ],
      victimSetupExchange: anchor,
      attackerBaselineExchange: get('peer_list'),
      probeExchange: probe,
      anonExchanges: [get('anon_same_object_404'), get('anon_other_vhost_401')],
      controlExchanges: [],
      transcript: xs.filter(x => x.exchangeId !== 'setup' && x.exchangeId !== 'prb'),
    })
  }
  assert.equal(run(), 'tenancy_canary/missing_same_object_anon_control')
  const sameHost = (ex: TenancyCanaryExchange): TenancyCanaryExchange => ({
    ...ex,
    requestHeaders: {},
  })
  assert.equal(run(sameHost), 'confirmed')
  assert.equal(
    run(ex => ({ ...sameHost(ex), origin: 'http://127.0.0.1:4499' })),
    'tenancy_canary/missing_same_object_anon_control',
  )
  assert.equal(
    run(ex => ({ ...sameHost(ex), evidenceInvalid: 'stale_generation' as const })),
    'tenancy_canary/missing_same_object_anon_control',
  )
  assert.equal(
    run(ex => ({
      ...sameHost(ex),
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: '{"injected":true}',
    })),
    'tenancy_canary/missing_same_object_anon_control',
  )
  assert.equal(
    run(ex => ({ ...sameHost(ex), requestHeaders: { 'x-http-method-override': 'DELETE' } })),
    'tenancy_canary/missing_same_object_anon_control',
  )
  assert.equal(
    run(ex => ({ ...sameHost(ex), requestHeaders: { authorization: 'Bearer bogus-anon-token' } })),
    'tenancy_canary/missing_same_object_anon_control',
  )
  assert.equal(
    run(ex => ({ ...sameHost(ex), seq: 0 })),
    'tenancy_canary/missing_same_object_anon_control',
  )
  // Direct assessPeerIsolation check: repeated-key query anon 401 never credits; single-reading twin passes.
  const base = inputOf(load(PIN), {}, true)
  const qProbe = { ...base.probeExchange, path: '/api/projects/4410/tasks/88213?view=summary' }
  const qBase = { ...base.attackerBaselineExchange!, path: '/api/projects/4410/tasks?view=summary' }
  const runDirect = (anonPath: string) => {
    const anonEx = { ...base.anonExchanges![0]!, path: anonPath }
    const pending = [base.victimSetupExchange!, qBase, qProbe, anonEx]
    const g = buildOracleFactGraph(pending)
    return assessPeerIsolation({
      input: {
        ...base,
        attackerBaselineExchange: qBase,
        probeExchange: qProbe,
        anonExchanges: [anonEx],
      },
      graph: g,
      pending,
      anon: [anonEx],
      anchor: base.victimSetupExchange!,
      probeFact: g.exchangesById.get(oracleFactId(qProbe))!,
      attackerPersona: 'member_b',
      victimId: '88213',
      isCanonical: () => true,
    })
  }
  assert.equal(
    runDirect('/api/projects/4410/tasks/88213?view=other&view=summary'),
    'missing_same_object_anon_control',
  )
  assert.equal(runDirect('/api/projects/4410/tasks/88213?view=summary'), null)
})

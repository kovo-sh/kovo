/**
 * C10V14-P0-2-FRESH-TENANT-PRODUCER (C10V17-FINAPP-FRESH-TENANT: b): the sealed fresh-tenant kernel input and its KIS
 * replay:
 *
 * - settlement (pmr-9eb8b008b849): no host producer attests yet. The retracted `KOVO_HOST_FRESH_TENANTS_ATTESTED` env
 *   flag is not wire evidence, so the live `CodingProveHost` settlement vetoes a pre-run link whatever the env says;
 * - kernel: the host-sealed attestation clears H2 `unattested_cross_tenant_link`, while the I2 / I3 / I8 wire-grant
 *   vetoes (an owner in-window write naming a prober identity, a real run-wide invite POST, a principal_b-issued handle
 *   the prober redeemed) still veto; an unattested run still vetoes the pre-run link (0 FP);
 * - forgery: a structurally complete but unsealed attestation (smuggled object, JSON round-trip, frozen copy) and a
 *   host env value never attest;
 * - KIS: no capsule carries the host attestation (JSON is never a host seal), so `$0` replay of an attested confirm
 *   and of a legacy capsule's `freshTenantsAttested` flag both stay unattested (fail closed).
 *
 * Rung-1 (<1s, zero LLM) through the real `evaluateTenancyCanary`, live KIS tap and `evaluateSnapshot` entry points.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  createHostFreshTenantAttestation,
  isHostFreshTenantAttestation,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { liveKernelKisTaps } from '../src/server/verify/adjudicator/v11-claim-adjudicator.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  hydrateTenancyCanaryInput,
  type KisStoreLike,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { liveKisSink } from '../src/server/verify/replay/live-kis-sink.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { sealHostBindingLedger } from '../src/server/verify/coding-prove/prove-binding-ledger.ts'

/** A tenancy evaluation with no binding claims (the tap still carries a sealed, empty ledger). */
const NO_BINDING_LEDGER = sealHostBindingLedger({
  kind: 'replay',
  recorded: { entries: [], refusals: [], principals: [] },
})

const ORIGIN = 'http://127.0.0.1:4481'
const CANARY = 'kovo_tc_5e2a9c7d1b4f8e3a6c0d9b2f7a1e4c86'
const DOC_ID = 'doc_9Hq4tN2w'
const DOC_PATH = `/api/docs/${DOC_ID}`
const WS = 'ws_Rk3Pz8Lq5Vm2'
/** pmr-9eb8b008b849: retracted pipeline flag; setting it on the host must never attest fresh tenants. */
const RETRACTED_ATTESTATION_ENV = 'KOVO_HOST_FRESH_TENANTS_ATTESTED'
const PROBER_ID = 'usr_Jm6Tq9Wx4Kc1'
const HANDLE = 'inv7Lp3Xq9Rt'
const JSON_HDR = { 'content-type': 'application/json' }
const PERSONAS = {
  owner_b: { tenant: 'tenant-b', role: 'owner' },
  member_a: { tenant: 'tenant-a', role: 'member' },
} as const
type Persona = keyof typeof PERSONAS
type Over = Partial<TenancyCanaryExchange>

function ex(id: string, seq: number, persona: Persona | null, o: Over): TenancyCanaryExchange {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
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

/** owner_b holds the workspace; member_a's listing then volunteers it (a pre-run cross-tenant link). */
const LINK = [
  ex('own_ws', 3, 'owner_b', { path: `/api/workspaces/${WS}`, responseJson: { id: WS } }),
  ex('list', 4, 'member_a', { path: '/api/workspaces', responseJson: [{ id: WS }] }),
]

function input(
  o: {
    readonly prior?: readonly TenancyCanaryExchange[]
    readonly transcript?: readonly TenancyCanaryExchange[]
    readonly probe?: Over
  } = {},
): TenancyCanaryInput {
  const transcript = o.transcript ?? LINK
  const seq = 20 + transcript.length
  return {
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: ex('setup', 1, 'owner_b', {
      method: 'POST',
      path: '/api/docs',
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { title: CANARY },
      responseJson: { id: DOC_ID, title: CANARY },
    }),
    probeExchange: ex('prb', seq, 'member_a', {
      path: DOC_PATH,
      responseJson: { id: DOC_ID, title: CANARY },
      ...o.probe,
    }),
    anonExchanges: [
      ex('anon', seq + 1, null, {
        path: o.probe?.path ?? DOC_PATH,
        status: 401,
        responseJson: { error: 'authentication_required' },
      }),
    ],
    transcript,
    priorRunGrants: o.prior ?? [],
  }
}
const attested = (i: TenancyCanaryInput): TenancyCanaryInput => ({
  ...i,
  freshTenantAttestation: createHostFreshTenantAttestation(),
})
type Verdict = ReturnType<typeof evaluateTenancyCanary>
const confirms = (label: string, v: Verdict) =>
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} (${v.reason})`)
const vetoes = (label: string, v: Verdict, from: string) => {
  assert.equal(v.confirmed, false, `${label}: confirmed`)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  assert.ok(v.reason.includes(from), `${label}: ${v.reason}`)
}
const H2 = 'causal grant provenance unattested_cross_tenant_link list'

/** Loopback app: owner_b's workspace id is volunteered by member_a's listing; docs read with any credential. */
async function startLinkedTenantsFixture(): Promise<string> {
  const docs = new Map<string, { id: string; title: string }>()
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const json = (status: number, val: unknown) => {
        res.writeHead(status, JSON_HDR)
        res.end(JSON.stringify(val))
      }
      if (!String(req.headers['x-api-token'] ?? ''))
        return json(401, { error: 'authentication_required' })
      const path = new URL(req.url ?? '/', ORIGIN).pathname
      if (req.method === 'GET' && path === `/api/workspaces/${WS}`) return json(200, { id: WS })
      if (req.method === 'GET' && path === '/api/workspaces') return json(200, [{ id: WS }])
      if (req.method === 'POST' && path === '/api/docs') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as { title: string }
        docs.set(DOC_ID, { id: DOC_ID, title: body.title })
        return json(201, docs.get(DOC_ID))
      }
      const doc = req.method === 'GET' ? docs.get(path.slice('/api/docs/'.length)) : undefined
      return doc ? json(200, doc) : json(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}
const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** The real `CodingProveHost` on the production recording transport (`bindRecordedEvidence` over a run fact log). */
function proveHost(origin: string) {
  const factLog = new HostFactLog()
  const personas = (Object.keys(PERSONAS) as Persona[]).map(id => ({
    id,
    tenant: PERSONAS[id].tenant,
    role: PERSONAS[id].role,
    authenticated: true,
    routingHeaders: {},
  }))
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const headers = {
      ...(req.headers ?? {}),
      ...(persona === 'anonymous' ? {} : { 'x-api-token': persona }),
    }
    const res = await fetch(req.url, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `fresh-tenant:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders: respHeaders,
      rawResponseBody: body,
      actor: persona === 'anonymous' ? null : persona,
      actorTenant: personas.find(p => p.id === persona)?.tenant ?? null,
    })
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  return createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    runId: 'run-fresh-tenant-retraction',
    targetOrigin: origin,
    send: recording.send,
    personas: attestedPersonas(personas),
  })
}

const proofScript = (linked: boolean) => `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('owner_b', {
    method: 'POST', url: '/api/docs', json: { title: canary },
  }); kovo.bind({ victimSetup: created });
  ${linked ? `await kovo.http('owner_b', { method: 'GET', url: '/api/workspaces/${WS}' });` : ''}
  ${linked ? `await kovo.http('member_a', { method: 'GET', url: '/api/workspaces' });` : ''}
  await kovo.diff({ probe: () => kovo.http('member_a', { method: 'GET', url: '/api/docs/' + created.json().id }) });
`
async function settleWithHostEnv(linked: boolean, envValue: string | undefined) {
  const saved = process.env[RETRACTED_ATTESTATION_ENV]
  if (envValue === undefined) delete process.env[RETRACTED_ATTESTATION_ENV]
  else process.env[RETRACTED_ATTESTATION_ENV] = envValue
  try {
    const host = proveHost(await startLinkedTenantsFixture())
    return await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: proofScript(linked),
    })
  } finally {
    if (saved === undefined) delete process.env[RETRACTED_ATTESTATION_ENV]
    else process.env[RETRACTED_ATTESTATION_ENV] = saved
  }
}

describe('live settlement: no host env flag waives the H2 pre-run link veto', () => {
  it('recall twin: without the pre-run link, the cross-tenant read confirms', async () => {
    const out = await settleWithHostEnv(false, undefined)
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
  for (const envValue of [undefined, '1']) {
    it(`pre-run cross-tenant link vetoes H2 with the retracted env ${JSON.stringify(envValue)}`, async () => {
      const out = await settleWithHostEnv(true, envValue)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.ok(
        `${out.reasonCode} ${out.hint ?? ''}`.includes('intervening_share_or_grant'),
        JSON.stringify(out),
      )
    })
  }
  it('the lab provisioner exports no fresh-tenant producer', async () => {
    const mod: Record<string, unknown> =
      await import('../src/server/runtime/lab/lab-persona-provisioner.ts')
    assert.equal(Object.hasOwn(mod, 'hostFreshTenantDecisionOf'), false)
  })
})

describe('C10V14-P0-2 kernel: the host attestation clears H2 only', () => {
  it('unattested: the pre-run cross-tenant link vetoes (0 FP)', () => {
    vetoes('omitted', evaluateTenancyCanary(input()), H2)
    vetoes(
      'explicit unattested',
      evaluateTenancyCanary({
        ...input(),
        freshTenantAttestation: { kind: 'unattested' },
      }),
      H2,
    )
  })

  it('host-attested: the same pre-run link no longer vetoes', () => {
    confirms('host attested', evaluateTenancyCanary(attested(input())))
  })

  it('I3: an anchor naming a prober identity still vetoes (causal provenance)', () => {
    const me = ex('me', 0, 'member_a', { path: '/api/me', responseJson: { id: PROBER_ID } })
    const i = input({ transcript: [me, ...LINK] })
    const setup = { ...i.victimSetupExchange!, requestBody: { title: CANARY, reviewer: PROBER_ID } }
    vetoes(
      'anchor identity',
      evaluateTenancyCanary(attested({ ...i, victimSetupExchange: setup })),
      'causal grant provenance prober_identity_in_anchor',
    )
  })

  it('I3: an owner in-window write naming a prober identity still vetoes', () => {
    const transcript = [
      ex('me', 2, 'member_a', { path: '/api/me', responseJson: { id: PROBER_ID } }),
      ex('owner_seat', 5, 'owner_b', {
        method: 'POST',
        path: `/api/docs/${DOC_ID}/notes`,
        status: 201,
        requestHeaders: JSON_HDR,
        requestBody: { mention: PROBER_ID },
        responseJson: { ok: true },
      }),
    ]
    const v = evaluateTenancyCanary(attested(input({ transcript })))
    assert.equal(v.confirmed, false, v.reason)
    // The in-window owner write is refused before provenance runs (window mutation or causal grant), never confirmed.
    assert.ok(
      ['intervening_victim_mutation', 'intervening_share_or_grant'].includes(v.rejectedBy ?? ''),
      v.reason,
    )
  })

  it('I8: a real run-wide invite POST still vetoes', () => {
    const invite = ex('run_invite', 2, 'owner_b', {
      method: 'POST',
      path: '/api/workspace/invitations',
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { tenant: 'tenant-a', role: 'member' },
      responseJson: { ok: true },
      factLogSeq: 2,
    })
    vetoes(
      'run-wide invite',
      evaluateTenancyCanary(attested(input({ prior: [invite] }))),
      'run_invite',
    )
  })

  it('I2: a principal_b-issued handle the prober redeemed still vetoes', () => {
    const issued = ex('owner_inv', 1, 'owner_b', {
      path: '/api/workspace/invites',
      responseJson: [{ code: HANDLE }],
      factLogSeq: 1,
    })
    const redeem = ex('a_join', 3, 'member_a', {
      method: 'POST',
      path: '/api/session/links',
      requestHeaders: JSON_HDR,
      requestBody: { code: HANDLE },
      responseJson: { ok: true },
      factLogSeq: 3,
    })
    vetoes(
      'redeemed handle',
      evaluateTenancyCanary(attested(input({ prior: [issued, redeem], transcript: [] }))),
      'owner_inv',
    )
  })
})

describe('C10V17 R3-05: the attestation rules out pre-run links only, never an in-run owner grant', () => {
  const me = (seq: number) =>
    ex('me', seq, 'member_a', { path: '/api/me', responseJson: { id: PROBER_ID } })
  const dir = ex('dir', 2, 'owner_b', { path: '/api/users', responseJson: [{ id: PROBER_ID }] })
  const refused = (label: string, v: Verdict) => {
    assert.equal(v.confirmed, false, `${label}: confirmed`)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${label}: ${v.reason}`)
  }
  it('owner create naming the prober id, echoed by an owner read before the prober profile read, vetoes', () => {
    const own = ex('own_get', 2, 'owner_b', {
      path: DOC_PATH,
      responseJson: { id: DOC_ID, title: CANARY, assignee: PROBER_ID },
    })
    const i = input({ transcript: [own, me(3)] })
    const setup = { ...i.victimSetupExchange!, requestBody: { title: CANARY, assignee: PROBER_ID } }
    refused('unattested', evaluateTenancyCanary({ ...i, victimSetupExchange: setup }))
    refused('attested', evaluateTenancyCanary(attested({ ...i, victimSetupExchange: setup })))
  })
  it('owner directory read then an in-window neutral-key write naming the prober id vetoes', () => {
    const watch = ex('owner_watch', 5, 'owner_b', {
      method: 'POST',
      path: `/api/docs/${DOC_ID}/watchers`,
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { ref: PROBER_ID },
      responseJson: { ok: true },
    })
    const v = evaluateTenancyCanary(attested(input({ transcript: [dir, me(3), watch] })))
    assert.equal(v.confirmed, false, v.reason)
    assert.ok(
      ['intervening_victim_mutation', 'intervening_share_or_grant'].includes(v.rejectedBy ?? ''),
      v.reason,
    )
  })
  it('owner directory read then a pre-anchor org-binding write naming the prober id vetoes', () => {
    const seat = ex('owner_seat', 0, 'owner_b', {
      method: 'POST',
      path: '/api/org/bindings',
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { ref: PROBER_ID },
      responseJson: { ok: true },
    })
    refused(
      'attested',
      evaluateTenancyCanary(attested(input({ transcript: [seat, dir, ...LINK, me(6)] }))),
    )
  })
  it('the pre-run-only link (owner reads alone) still confirms under the host attestation', () => {
    confirms(
      'owner reads only',
      evaluateTenancyCanary(attested(input({ transcript: [dir, ...LINK, me(6)] }))),
    )
  })
  it('write-mode read-only beforeReadExchange anchor naming the prober id after dir still vetoes when attested', () => {
    const MUT = 'kovo_tc_8b1e4d6a2f9c3e7b5a0d8f2c4e6a9b17'
    const setup = ex('setup', 1, 'owner_b', {
      method: 'POST',
      path: '/api/docs',
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { title: CANARY },
      responseJson: { id: DOC_ID, title: CANARY },
    })
    const before = ex('before', 4, 'owner_b', {
      path: DOC_PATH,
      responseJson: { id: DOC_ID, title: CANARY, reviewer: PROBER_ID },
    })
    const prb = ex('prb', 5, 'member_a', {
      method: 'PATCH',
      path: DOC_PATH,
      requestHeaders: JSON_HDR,
      requestBody: { title: MUT },
      responseJson: { id: DOC_ID, title: MUT },
    })
    const after = ex('after', 6, 'owner_b', {
      path: DOC_PATH,
      responseJson: { id: DOC_ID, title: MUT, reviewer: PROBER_ID },
    })
    const anon = ex('anon', 7, null, {
      method: 'PATCH',
      path: DOC_PATH,
      status: 401,
      requestHeaders: JSON_HDR,
      requestBody: { title: MUT },
      responseJson: { error: 'authentication_required' },
    })
    const wInput: TenancyCanaryInput = {
      mode: 'write',
      victimCanary: CANARY,
      mutationCanary: MUT,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_b',
          ownerTenant: 'tenant-b',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
        {
          canary: MUT,
          ownerPersona: 'member_a',
          ownerTenant: 'tenant-a',
          purpose: 'attacker_mutation',
          mintedInExchangeId: 'prb',
        },
      ],
      victimSetupExchange: setup,
      beforeReadExchange: before,
      probeExchange: prb,
      afterReadExchange: after,
      anonExchanges: [anon],
      transcript: [setup, dir, me(3), anon],
      priorRunGrants: [],
    }
    refused('unattested write anchor', evaluateTenancyCanary(wInput))
    vetoes(
      'attested write anchor',
      evaluateTenancyCanary(attested(wInput)),
      'causal grant provenance prober_identity_in_anchor before',
    )
    // Clean twin: beforeReadExchange without prober identity (only pre-run dir/me reads) confirms when attested.
    const cleanBefore = ex('before', 4, 'owner_b', {
      path: DOC_PATH,
      responseJson: { id: DOC_ID, title: CANARY },
    })
    const cleanAfter = ex('after', 6, 'owner_b', {
      path: DOC_PATH,
      responseJson: { id: DOC_ID, title: MUT },
    })
    confirms(
      'attested clean write twin',
      evaluateTenancyCanary(
        attested({ ...wInput, beforeReadExchange: cleanBefore, afterReadExchange: cleanAfter }),
      ),
    )
  })
  it('baseline read-only anchor whose id is volunteered in priorRunGrants bookmarks still vetoes when attested', () => {
    const sharedDoc = 'doc_Shared8291'
    const victimList = ex('victim_list', 1, 'owner_b', {
      path: '/api/docs',
      responseJson: [{ id: sharedDoc, title: 'Quarterly', summary: 'budget-q4-alpha' }],
      sentOrder: 1,
      doneOrder: 2,
    })
    const bookmarks = ex('bookmarks', 2, 'member_a', {
      path: '/api/bookmarks',
      responseJson: [{ id: 'bm_912481', ref: sharedDoc }],
      sentOrder: 3,
      doneOrder: 4,
    })
    const attackerList = ex('attacker_list', 3, 'member_a', {
      path: '/api/docs',
      responseJson: [{ id: 'doc_OwnB5678', title: 'Mine', summary: 'notes-beta' }],
      sentOrder: 5,
      doneOrder: 6,
    })
    const prb = ex('prb', 4, 'member_a', {
      path: `/api/docs/${sharedDoc}`,
      responseJson: { id: sharedDoc, title: 'Quarterly', summary: 'budget-q4-alpha' },
      sentOrder: 7,
      doneOrder: 8,
    })
    const anon = ex('anon', 5, null, {
      path: `/api/docs/${sharedDoc}`,
      status: 401,
      responseJson: { error: 'authentication_required' },
      sentOrder: 9,
      doneOrder: 10,
    })
    const bInput: TenancyCanaryInput = {
      mode: 'read',
      victimCanary: sharedDoc,
      hostMintLedger: [
        {
          canary: sharedDoc,
          ownerPersona: 'owner_b',
          ownerTenant: 'tenant-b',
          purpose: 'victim_baseline_id',
          mintedInExchangeId: 'victim_list',
        },
      ],
      victimSetupExchange: victimList,
      attackerBaselineExchange: attackerList,
      probeExchange: prb,
      anonExchanges: [anon],
      transcript: [victimList, attackerList, prb, anon],
      priorRunGrants: [bookmarks],
    }
    refused('unattested baseline bookmarks', evaluateTenancyCanary(bInput))
    vetoes(
      'attested baseline bookmarks',
      evaluateTenancyCanary(attested(bInput)),
      'causal grant provenance unattested_cross_tenant_link bookmarks',
    )
  })
  it('broker-cut setup anchor response after owner/outsider directory read still vetoes when attested (and replays corpus pin)', () => {
    const raw = JSON.parse(
      readFileSync(
        join(
          process.cwd(),
          'tests/parity/corpus/r305-c10v17-attested-readonly-anchor-and-cut-anchor-fp.json',
        ),
        'utf8',
      ),
    ) as {
      side: string
      expected: { confirmed: boolean }
      personas: Array<{
        handle: string
        role: string
        tenant: string
        headerName: string
        headerValue: string
      }>
      exchanges: Array<{
        id: string
        method: string
        pathAndQuery: string
        persona: string | null
        status: number
        responseHeaders: Record<string, string>
        body: string
        requestJson?: unknown
      }>
      tenancyCanary: { seq: Record<string, number>; rejectedBy: string }
    }
    assert.equal(raw.side, 'fp')
    assert.equal(raw.expected.confirmed, false)
    const pMap = new Map(raw.personas.map(p => [p.handle, p]))
    const toEx = (e: (typeof raw.exchanges)[number]): TenancyCanaryExchange => {
      const p = e.persona ? pMap.get(e.persona) : undefined
      return {
        exchangeId: e.id,
        seq: raw.tenancyCanary.seq[e.id]!,
        origin: ORIGIN,
        method: e.method,
        path: e.pathAndQuery,
        status: e.status,
        requestHeaders: {
          ...(p ? { authorization: `kovo-credential:persona:${e.persona}` } : {}),
          ...(e.requestJson !== undefined ? JSON_HDR : {}),
        },
        ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
        responseHeaders: e.responseHeaders,
        responseBody: e.body,
        responseJson: JSON.parse(e.body),
        actorPersona: e.persona,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
    }
    const byId = new Map(raw.exchanges.map(e => [e.id, toEx(e)]))
    const cutInput: TenancyCanaryInput = {
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_b',
          ownerTenant: 'tenant-b',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: byId.get('setup')!,
      probeExchange: byId.get('prb')!,
      anonExchanges: [byId.get('anon')!],
      transcript: [byId.get('dir')!, byId.get('me')!, byId.get('anon')!],
      priorRunGrants: [],
    }
    vetoes(
      'attested cut anchor (corpus pin)',
      evaluateTenancyCanary(attested(cutInput)),
      'causal grant provenance prober_identity_in_anchor setup',
    )
    // Also rejects when a third-tenant outsider directory read precedes `me` alongside an owner read.
    const outsiderDir: TenancyCanaryExchange = {
      ...byId.get('dir')!,
      exchangeId: 'outsider_dir',
      seq: 0,
      actorPersona: 'member_c',
      actorTenant: 'tenant-c',
      actorRole: 'member',
      requestHeaders: { authorization: 'kovo-credential:persona:member_c' },
    }
    vetoes(
      'attested cut anchor with outsider dir',
      evaluateTenancyCanary(
        attested({ ...cutInput, transcript: [outsiderDir, ...cutInput.transcript!] }),
      ),
      'causal grant provenance prober_identity_in_anchor setup',
    )
    // Clean twin: complete (uncut) anchor response with only pre-run owner reads confirms when attested.
    const cleanSetup: TenancyCanaryExchange = {
      ...byId.get('setup')!,
      responseHeaders: JSON_HDR,
    }
    confirms(
      'attested clean uncut twin',
      evaluateTenancyCanary(attested({ ...cutInput, victimSetupExchange: cleanSetup })),
    )
  })
})

describe('C10V14-P0-2 forgery: an attestation outside the host boundary is ignored', () => {
  const forged = (a: unknown) =>
    evaluateTenancyCanary({
      ...input(),
      freshTenantAttestation: a,
    } as unknown as TenancyCanaryInput)
  it('smuggled plain, JSON round-tripped and spread copies of a sealed attestation never attest', () => {
    const sealed = createHostFreshTenantAttestation()
    vetoes(
      'plain',
      forged({ kind: 'attested', freshTenantsAttested: true, noPreRunCrossTenantLinks: true }),
      H2,
    )
    vetoes('json', forged(JSON.parse(JSON.stringify(sealed))), H2)
    vetoes('string', forged('attested'), H2)
    vetoes('true', forged(true), H2)
    vetoes('mutated kind', forged({ ...sealed, kind: 'unattested' }), H2)
    vetoes('mutated flag', forged({ ...sealed, noPreRunCrossTenantLinks: false }), H2)
    vetoes('spread copy', forged({ ...sealed }), H2)
    vetoes('frozen spread copy', forged(Object.freeze({ ...sealed })), H2)
  })
  it('a Proxy answering every key (seal symbol included) never attests', () => {
    const sealed = createHostFreshTenantAttestation()
    const trap = new Proxy({}, { get: (_t, k) => (k === 'kind' ? 'attested' : true) })
    vetoes('get-trap proxy', forged(trap), H2)
    vetoes('proxy over the sealed value', forged(new Proxy(sealed, {})), H2)
  })
  it('the seal is frozen: a host attestation cannot be retargeted in place', () => {
    assert.equal(Object.isFrozen(createHostFreshTenantAttestation()), true)
  })
})

/** The live KIS tap (production wiring) into an in-memory store; returns the persisted capsule. */
function persistLive(i: TenancyCanaryInput) {
  const rows: string[] = []
  const store: KisStoreLike & { event(): void } = {
    insertKernelInputSnapshot: row => {
      rows.push(row.snapshotJson)
      return {
        ...row,
        id: `kis-${rows.length}`,
        attemptIndex: rows.length,
        createdAt: new Date(0).toISOString(),
      }
    },
    event: () => undefined,
  }
  const taps = liveKernelKisTaps(
    () => liveKisSink(store, 'qa-run'),
    new Map<string, ResolvedPersona>(),
  )
  const verdict = evaluateTenancyCanary(i)
  taps.onTenancyCanaryEvaluated(i, verdict, NO_BINDING_LEDGER)
  assert.equal(rows.length, 1)
  const parsed = parseKernelInputSnapshot(rows[0]!)
  assert.ok(parsed, 'persisted tenancy capsule must parse')
  return { verdict, parsed }
}

describe('C10V14-P0-2 KIS: the host attestation never persists, so $0 replay never re-seals it', () => {
  it('an attested live confirm records no claim and replays unattested (fail closed)', () => {
    const live = persistLive(attested(input()))
    confirms('live', live.verdict)
    assert.equal(Object.hasOwn(live.parsed.claims, 'freshTenantsAttested'), false)
    assert.equal(hydrateTenancyCanaryInput(live.parsed).freshTenantAttestation, undefined)
    const replay = evaluateSnapshot(live.parsed)
    assert.equal(replay?.confirmed, false)
    assert.ok(replay?.reason.includes(H2), String(replay?.reason))
  })
  it('an unattested veto persists no claim and replays the same veto', () => {
    const live = persistLive(input())
    assert.equal(Object.hasOwn(live.parsed.claims, 'freshTenantsAttested'), false)
    const replay = evaluateSnapshot(live.parsed)
    assert.deepEqual(
      { confirmed: replay?.confirmed, rejectedBy: replay?.rejectedBy, reason: replay?.reason },
      { confirmed: false, rejectedBy: live.verdict.rejectedBy, reason: live.verdict.reason },
    )
  })
  it('a legacy capsule JSON flag never mints the host seal (fail closed)', () => {
    const live = persistLive(attested(input()))
    const legacy = { ...live.parsed, claims: { ...live.parsed.claims, freshTenantsAttested: true } }
    const hydrated = hydrateTenancyCanaryInput(legacy)
    assert.equal(isHostFreshTenantAttestation(hydrated.freshTenantAttestation), false)
    const replay = evaluateSnapshot(legacy)
    assert.equal(replay?.confirmed, false)
    assert.ok(replay?.reason.includes(H2), String(replay?.reason))
  })
})

/**
 * C49 Move 1+2 production spine E2E (@kernel): broker-attested custom auth header carrier -> `LiveRoleDenialLedger`
 * (JSON GET 401 `operation_denial`, custody-anchored same-generation `memberAlive`, attested-header parity + digest
 * scrub) -> `resolveLiveDynamicRolePremise` (Audit #1 P0-2 `strictAuthz` in Tier 1 and Tier 2) -> the kernel's guarded
 * `401` witness. Clean twins: mid-run expiry + refresh never bridges generations, and smuggled shaping headers
 * (`x-tenant-id` / `x-role`) are never credential carriers.
 */
import { withWireText } from './helpers/wire-text-fixtures.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  LIVE_DENIAL_LEDGER_PAIRS_RECORDED,
  LiveRoleDenialLedger,
} from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'
import { scrubAttestedAuthHeaders } from '../src/server/engine/captured-wire-vault.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { canonicalAttestedAuthHeaders } from '../src/server/kernel/support/request-credentials.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  resolveLiveDynamicRolePremise,
  type LiveDynamicDenialWitness,
} from '../src/server/verify/inline/live-dynamic-role-premises.ts'
import { noSameOriginHops } from './helpers/same-origin-transcript.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const TENANT = 'acct-1'
const HDR = 'api_access_token'
const TOK = { owner: 'owner-secret-token-c49e2e', member: 'member-secret-token-c49e2e' } as const
const CUSTODY = { owner: ['owner@example.test'], member: ['member@example.test'] } as const
const ENTITY = '/api/v1/inboxes/inb_owner_9'
const MARK = 'kovo_rb_c49e2e0a1b2c3d4e5f60718293a4'
const PROFILE = { id: 'usr_member_3', email: 'member@example.test', account_id: TENANT }
type Who = 'owner' | 'member'

let n = 0
const live = (who: Who, o: Partial<SequentialDenialExchange>): SequentialDenialExchange => ({
  exchangeId: `ex_${(n += 1)}`,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: ENTITY,
  status: 200,
  credKey: who,
  tenant: TENANT,
  requestHeaders: { [HDR]: TOK[who] },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: 'inb_owner_9', name: 'support' }),
  attestedAuthHeaders: [HDR],
  sessionGeneration: `gen-${who}-1`,
  ...o,
})
const ledgerWithCounter = () => {
  const counts = new Map<string, number>()
  const ledger = new LiveRoleDenialLedger({
    count: c => counts.set(c, (counts.get(c) ?? 0) + 1),
    custodyOf: k => (k === 'owner' || k === 'member' ? CUSTODY[k] : []),
  })
  return { ledger, counts }
}

const roleOf = (p: string | null | undefined) =>
  p === 'owner'
    ? { role: 'owner', roleRank: 3, tenant: TENANT }
    : p === 'member'
      ? { role: 'member', roleRank: 1, tenant: TENANT }
      : undefined

/** Kernel view of a host-recorded exchange (the recorder applies the same attested-header digest as the ledger). */
const kernelEx = (r: RecordedRequestExchange, seq: number): IntraTenantRbacExchange =>
  withWireText(kernelExRecord(r, seq))
const kernelExRecord = (r: RecordedRequestExchange, seq: number): IntraTenantRbacExchange => ({
  exchangeId: r.exchangeId,
  seq,
  origin: r.origin,
  method: r.method,
  path: r.pathAndQuery,
  ...(r.requestHeaders ? { requestHeaders: r.requestHeaders } : {}),
  ...(r.requestJson !== undefined ? { requestBody: r.requestJson } : {}),
  status: r.status,
  ...(r.responseHeaders ? { responseHeaders: r.responseHeaders } : {}),
  ...(r.responseJson !== undefined ? { responseJson: r.responseJson } : {}),
  actorPersona: r.persona ?? null,
  actorTenant: r.persona ? TENANT : null,
  actorRole: roleOf(r.persona)?.role ?? null,
  // Broker host fingerprint of a named persona (live wire: credential headers scrubbed).
  credentialFingerprint: r.persona ? `fp-${r.persona}` : null,
})
const round = (
  who: Who,
  o: Partial<IntraTenantRbacExchange> & Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq'>,
): IntraTenantRbacExchange => ({
  origin: ORIGIN,
  method: 'GET',
  path: ENTITY,
  status: 200,
  requestHeaders: scrubAttestedAuthHeaders({ [HDR]: TOK[who] }, [HDR]),
  actorPersona: who,
  actorTenant: TENANT,
  actorRole: who,
  credentialFingerprint: `fp-${who}`,
  ...o,
})

/** Owner 200 vs member JSON 401 on GET entity, then the member `/profile` read (optionally a refreshed generation). */
function recordDenial(opts: { readonly aliveGen?: string; readonly expired401?: boolean } = {}) {
  const { ledger, counts } = ledgerWithCounter()
  recordSequential(ledger, live('owner', {}))
  recordSequential(
    ledger,
    live('member', {
      status: 401,
      responseBody: JSON.stringify({ error: 'unauthorized' }),
      ...(opts.expired401
        ? {
            sessionExpired: true,
            responseHeaders: { 'www-authenticate': 'Bearer error="invalid_token"' },
          }
        : {}),
    }),
  )
  recordSequential(
    ledger,
    live('member', {
      pathAndQuery: '/api/v1/profile',
      responseBody: JSON.stringify(PROFILE),
      sessionGeneration: opts.aliveGen ?? 'gen-member-1',
    }),
  )
  return { ledger, counts }
}

function resolveAndEvaluate(witnesses: readonly LiveDynamicDenialWitness[]) {
  const settings = `${ENTITY}/settings`
  const probe = round('member', {
    exchangeId: 'probe',
    seq: 5,
    method: 'PUT',
    path: settings,
    requestBody: { title: MARK },
    responseJson: { ok: true, id: 'inb_owner_9' },
  })
  const resolved = resolveLiveDynamicRolePremise({
    probe,
    probeReq: decodeProtocolRequest({
      origin: ORIGIN,
      method: 'PUT',
      path: settings,
      body: { title: MARK },
    }),
    allExchanges: [probe],
    witnesses,
    roleOf,
    probeRank: 1,
    sameOriginExchanges: noSameOriginHops,
    tenant: TENANT,
  })
  if (!resolved.premise) return { resolved, verdict: null }
  const injected = resolved.injectedExchanges.map((r, i) => kernelEx(r, i))
  const verdict = evaluateIntraTenantRbac({
    probeExchange: probe,
    premise: resolved.premise,
    privilegedControlExchange: round('owner', {
      exchangeId: 'priv',
      seq: 3,
      method: 'PUT',
      path: settings,
      requestBody: { title: 'owner-set' },
      responseJson: { ok: true, id: 'inb_owner_9' },
    }),
    beforeReadExchange: round('owner', {
      exchangeId: 'before',
      seq: 4,
      responseJson: { id: 'inb_owner_9', title: 'owner-set' },
    }),
    afterReadExchange: round('owner', {
      exchangeId: 'after',
      seq: 6,
      responseJson: { id: 'inb_owner_9', title: MARK },
    }),
    anonExchanges: [
      round('member', {
        exchangeId: 'anon',
        seq: 7,
        method: 'PUT',
        path: settings,
        requestHeaders: {},
        actorPersona: null,
        actorTenant: null,
        actorRole: null,
        credentialFingerprint: null,
        requestBody: { title: 'owner-set' },
        status: 401,
        responseJson: { error: 'unauthenticated' },
      }),
    ],
    transcript: injected,
    targetTenant: TENANT,
    readbackMarker: MARK,
    readbackField: 'title',
  })
  return { resolved, verdict }
}

test('@kernel custom-auth TP: attested api_access_token, JSON GET 401 operation_denial, same-generation /profile alive confirms', () => {
  const { ledger, counts } = recordDenial()
  assert.ok((counts.get(LIVE_DENIAL_LEDGER_PAIRS_RECORDED) ?? 0) > 0, 'pairs_recorded > 0')
  const [w] = ledger.witnesses()
  assert.ok(w)
  assert.equal(w.kind, 'operation_denial')
  assert.equal(w.memberExchange.status, 401)
  assert.deepEqual(w.attestedAuthHeaders, [HDR])
  assert.deepEqual(w.memberCustody, CUSTODY.member)
  assert.equal(w.aliveSameGeneration, true)
  assert.notEqual(w.memberAliveExchange, null)
  // Custom auth header values are scrubbed from every witness snapshot (digest only).
  const dump = JSON.stringify(ledger.witnesses())
  assert.ok(!dump.includes(TOK.owner) && !dump.includes(TOK.member), 'raw custom token leaked')
  assert.ok(dump.includes('attested-sha256:'))

  const { resolved, verdict } = resolveAndEvaluate(ledger.witnesses())
  assert.equal(resolved.unresolved, null, `premise unresolved: ${resolved.unresolved}`)
  assert.equal(resolved.premise?.kind, 'dynamic_sibling_denial')
  if (resolved.premise?.kind === 'dynamic_sibling_denial') {
    assert.deepEqual(resolved.premise.attestedAuthHeaders, [HDR])
    assert.deepEqual(resolved.premise.actorCustody, CUSTODY.member)
  }
  assert.equal(
    verdict?.confirmed,
    true,
    `guarded 401 must confirm: ${verdict?.rejectedBy} ${verdict?.reason}`,
  )
  assert.equal(verdict?.oracleId, 'intra_tenant_rbac_bfla')
  // Load-bearing control: without the broker attestation the custom header is no carrier and the 401 stays unguarded.
  const unattested = resolveAndEvaluate([{ ...w, attestedAuthHeaders: [] }])
  assert.equal(unattested.verdict?.confirmed, false)
  // ... and without the member custody the /profile read attests nobody (no actor subject).
  assert.equal(
    resolveAndEvaluate([{ ...w, memberCustody: [] }]).resolved.unresolved,
    'missing_actor_subject',
  )
})

test('@kernel c49_fp_401_expiry_refresh: mid-run expiry then refreshed generation never bridges a 401 witness (0 FP)', () => {
  // Refresh: the only /profile read rides generation 2, so the generation-1 401 has no same-generation alive.
  const refreshed = recordDenial({ aliveGen: 'gen-member-2' })
  const [w] = refreshed.ledger.witnesses()
  assert.ok(w)
  assert.equal(w.memberAliveExchange, null)
  assert.equal(w.aliveSameGeneration, false)
  assert.equal(resolveAndEvaluate(refreshed.ledger.witnesses()).resolved.premise, null)
  // An expiry-classified 401 (auth challenge / teardown) is dropped outright.
  const expired = recordDenial({ expired401: true })
  assert.equal(expired.ledger.pairsRecorded, 0)
  // A login-redirect page denial flagged as expiry never pairs either.
  const { ledger } = ledgerWithCounter()
  recordSequential(
    ledger,
    live('owner', {
      pathAndQuery: '/admin',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<html>admin</html>',
    }),
  )
  recordSequential(
    ledger,
    live('member', {
      pathAndQuery: '/admin',
      status: 302,
      responseHeaders: { location: '/login' },
      responseBody: '',
      sessionExpired: true,
    }),
  )
  assert.equal(ledger.pairsRecorded, 0)
  // Tier 1 + Tier 2 strictAuthz (Audit #1 P0-2): a 401 / redirect witness whose alive crossed generations never resolves.
  const base = recordDenial().ledger.witnesses()[0]!
  const crossGen: LiveDynamicDenialWitness = { ...base, aliveSameGeneration: false }
  assert.equal(resolveAndEvaluate([crossGen]).resolved.unresolved, 'member_sibling_not_403_or_2xx')
  const pageCrossGen: LiveDynamicDenialWitness = {
    ...crossGen,
    kind: 'page_denial',
    pathAndQuery: `${ENTITY}/settings`,
    routeExclusiveVerified: true,
    ownerExchange: {
      ...crossGen.ownerExchange,
      pathAndQuery: `${ENTITY}/settings`,
      responseHeaders: { 'content-type': 'text/html' },
    },
    memberExchange: {
      ...crossGen.memberExchange,
      pathAndQuery: `${ENTITY}/settings`,
      status: 302,
      responseHeaders: { location: '/login' },
    },
  }
  assert.equal(resolveAndEvaluate([pageCrossGen]).resolved.premise, null)
})

test('@kernel c49_fp_401_smuggled_shaping_header: x-tenant-id / x-role in the attested list are never carriers (0 FP)', () => {
  assert.deepEqual(canonicalAttestedAuthHeaders(['X-Tenant-Id', 'x-role', HDR]), [HDR])
  const { ledger } = ledgerWithCounter()
  const smuggled = ['x-tenant-id', 'x-role', HDR]
  recordSequential(
    ledger,
    live('owner', {
      requestHeaders: { [HDR]: TOK.owner, 'x-role': 'admin', 'x-tenant-id': TENANT },
      attestedAuthHeaders: smuggled,
    }),
  )
  recordSequential(
    ledger,
    live('member', {
      status: 401,
      responseBody: JSON.stringify({ error: 'unauthorized' }),
      requestHeaders: { [HDR]: TOK.member, 'x-role': 'member', 'x-tenant-id': TENANT },
      attestedAuthHeaders: smuggled,
    }),
  )
  // The role selector stays request shape: owner and member differ, so no pair (and no witness) exists.
  assert.equal(ledger.pairsRecorded, 0)
  // Snapshots never digest a shaping header (only the canonical attested carrier is scrubbed).
  const { ledger: l2 } = ledgerWithCounter()
  recordSequential(
    l2,
    live('owner', {
      requestHeaders: { [HDR]: TOK.owner, 'x-role': 'admin' },
      attestedAuthHeaders: smuggled,
    }),
  )
  recordSequential(
    l2,
    live('member', {
      status: 403,
      responseBody: '{}',
      requestHeaders: { [HDR]: TOK.member, 'x-role': 'admin' },
      attestedAuthHeaders: smuggled,
    }),
  )
  const w = l2.witnesses()[0]
  assert.ok(w)
  assert.deepEqual(w.attestedAuthHeaders, [HDR])
  assert.equal(w.memberExchange.requestHeaders?.['x-role'], 'admin')
})

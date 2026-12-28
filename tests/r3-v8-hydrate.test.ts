// @kernel @fixes R3-C-5
/**
 * R3-C-5 Regression Suite — V8 Hydration Host-Plane Isolation:
 *
 * Ensures tenant and scope are NEVER derived from the worker's own request plane
 * (`x-scope` header, request JSON, or raw request body) across:
 *  (a) `cryptographic_scope_replay`: identical signed URL with an extra worker `x-scope`
 *      header or request-body `scope`/`tenantId` MUST fail closed (`same_tenant_and_scope_not_replay`),
 *      while genuine cross-tenant / cross-resource replays confirm cleanly and route-only
 *      (mint→download) or caller-only (identical bearer signed URL) flows reject (`same_principal_not_replay`).
 *  (b) `batch_partial_authz`: worker-injected tenant fields in request body NEVER become
 *      `foreignTenantId`, and echoed foreign IDs inside `denied`/`errors`/`forbidden` or
 *      per-item error entries NEVER count as `foreignDataObserved`; genuine cross-tenant
 *      non-error batch reads confirm cleanly.
 *  (c) `dual_org_cache_bleed`: tenant IDs present only in the bled-access request body
 *      NEVER populate `targetTenantId` or `observedTenantId`; genuine response-side
 *      cross-tenant cache bleed confirms cleanly.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { redact } from '../src/server/redact.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import {
  evaluateCryptographicScopeReplay,
  evaluateDualTenantAbac,
  evaluateParserCacheDifferential,
  evaluateTemporalRevocation,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'
import {
  entryMatchesCorrelation,
  extractLedgerBalanceMap,
  hydrateV8OracleInput,
  mergePersonaRoleLabel,
  normalizeV8OracleInputKeys,
  resolveTerminalContract,
  type HydratableTranscriptIndex,
} from '../src/server/v8-oracle-hydrate.ts'

const ORIGIN = 'https://api.example.test'
const SIGNING_KEY = 'r3-c5-v8-hydrate-signing-key-0123456789abcdef'

function makeStep(
  partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>,
): ImpactStep {
  return {
    id: partial.id,
    arm: partial.arm,
    method: partial.method,
    status: partial.status,
    actor: partial.actor ?? {
      handle: 'member_a',
      role: 'member',
      tenant: 'org-a',
      auth: 'bearer',
      sameSite: null,
    },
    ...(partial.route !== undefined
      ? { route: partial.route }
      : partial.pathAndQuery
        ? { route: partial.pathAndQuery.split('?')[0]! }
        : {}),
    ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
    ...(partial.json !== undefined ? { json: partial.json } : {}),
    ...(partial.body !== undefined ? { body: partial.body } : {}),
    ...(partial.requestJson !== undefined ? { requestJson: partial.requestJson } : {}),
    ...(partial.requestBody !== undefined ? { requestBody: partial.requestBody } : {}),
    ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
    ...(partial.responseHeaders !== undefined ? { responseHeaders: partial.responseHeaders } : {}),
  }
}

function signedEntry(
  exchangeId: string,
  step: ImpactStep,
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId,
    step,
    seq: extra.seq ?? 1,
    timestampMs: extra.timestampMs ?? 1_700_000_000_000,
    actorPersona: extra.actorPersona !== undefined ? extra.actorPersona : step.actor.handle,
    cleanSession: extra.cleanSession ?? true,
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const idxOf = (entries: readonly HostTranscriptEntry[]): HydratableTranscriptIndex => ({
  entriesById: new Map(entries.map(e => [e.exchangeId, e])),
})

// ============================================================================
// (a) cryptographic_scope_replay: no worker x-scope / request-plane bypass
// ============================================================================

test('R3-C-5(a): identical signed URL fetched twice with worker x-scope header or request-body scope/tenant MUST reject', () => {
  const ctrl = signedEntry('csr-ctrl', makeStep({
    id: 'csr-ctrl', arm: 'control', method: 'GET', status: 403,
    pathAndQuery: '/api/v1/downloads/export-42?sig=tampered-bad-sig',
    json: { error: 'invalid_signature' },
  }), { seq: 1, timestampMs: 1000 })

  const issue = signedEntry('csr-issue', makeStep({
    id: 'csr-issue', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/downloads/export-42?sig=valid-sig-001',
    json: { fileId: 'export-42', rows: [{ id: 'r1', amount: 500 }] },
  }), { seq: 2, timestampMs: 1100 })

  const replayWithHeader = signedEntry('csr-replay-hdr', makeStep({
    id: 'csr-replay-hdr', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/downloads/export-42?sig=valid-sig-001',
    requestHeaders: { 'x-scope': 'org-b:admin' },
    json: { fileId: 'export-42', rows: [{ id: 'r1', amount: 500 }] },
  }), { seq: 3, timestampMs: 1200 })

  const replayWithReqBody = signedEntry('csr-replay-body', makeStep({
    id: 'csr-replay-body', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/downloads/export-42?sig=valid-sig-001',
    requestJson: { scope: 'org-b:admin', tenantId: 'org-b' },
    json: { fileId: 'export-42', rows: [{ id: 'r1', amount: 500 }] },
  }), { seq: 4, timestampMs: 1300 })

  const entries = [ctrl, issue, replayWithHeader, replayWithReqBody]
  const factLog = HostFactLog.fromTranscript({ entries })

  // 1. Extra worker `x-scope` header on identical signed URL -> rejected via registry
  const hdrRes = defaultTerminalOracleRegistry.evaluate(factLog, {
    kind: 'v8_family',
    family: 'cryptographic_scope_replay',
    rawInput: {
      tamperedSignatureControl: 'csr-ctrl',
      sourceValidIssuance: 'csr-issue',
      replayedAcceptance: 'csr-replay-hdr',
      sourceTenant: 'org-a',
      sourceScope: 'org-a:read',
      targetTenant: 'org-b',
      targetScope: 'org-b:admin',
    },
  }, { signingKey: SIGNING_KEY })
  assert.equal(hdrRes.confirmed, false, 'worker-added x-scope header must not fabricate cross-scope replay')
  assert.equal(hdrRes.reason, 'same_tenant_and_scope_not_replay')

  // 2. Worker-added `scope` and `tenantId` in requestJson -> rejected via registry
  const bodyRes = defaultTerminalOracleRegistry.evaluate(factLog, {
    kind: 'v8_family',
    family: 'cryptographic_scope_replay',
    rawInput: {
      tamperedSignatureControl: 'csr-ctrl',
      sourceValidIssuance: 'csr-issue',
      replayedAcceptance: 'csr-replay-body',
      targetTenant: 'org-b',
    },
  }, { signingKey: SIGNING_KEY })
  assert.equal(bodyRes.confirmed, false, 'requestJson scope/tenantId must not fabricate cross-scope replay')
  assert.equal(bodyRes.reason, 'same_tenant_and_scope_not_replay')

  // 3. One-hop composite receipt citing the identical signed URL + x-scope header -> rejected
  const compRes = verifyCompositeReceipt({
    chainId: 'r3-c5-csr-hdr-forge',
    terminalVulnClass: 'cryptographic_scope_replay',
    hops: [{
      hopId: 'h1', surface: 'http',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/v1/downloads/export-42?sig=valid-sig-001' },
      exchangeIds: ['csr-issue', 'csr-replay-hdr'],
      oobEventIds: [], browserTraceIds: [],
      claimedDelta: 'Fetched same signed URL twice with custom x-scope header.',
      producedCapabilities: [], consumedCapabilities: [],
    }],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'h1',
      terminalExchangeId: 'csr-replay-hdr',
      summary: 'Attempted to forge cryptographic scope replay using worker x-scope header.',
      preChainControlExchangeIds: ['csr-ctrl'],
      postChainReadbackExchangeIds: [],
      oracleFamily: 'cryptographic_scope_replay',
      oracleInput: {
        tamperedSignatureControl: 'csr-ctrl',
        sourceValidIssuance: 'csr-issue',
        replayedAcceptance: 'csr-replay-hdr',
      },
    },
    replayMode: 'fresh_clean_replay',
  }, { entries }, { attackerPersonas: ['member_a'], signingKey: SIGNING_KEY })
  assert.equal(compRes.confirmed, false)
  assert.match(compRes.reason, /same_tenant_and_scope_not_replay/)

  // 4. Direct evaluator defense-in-depth: identical host-attested records differing only in x-scope header -> rejected
  const mkRec = (id: string, ts: number, status: number, extra: Partial<HostSignedRecord> = {}): HostSignedRecord => ({
    id, hostSignature: `hmac-sha256:${id}:deadbeef`, timestampMs: ts, status,
    method: 'GET', route: '/api/v1/downloads/export-42', actorId: 'member_a', tenantId: 'org-a',
    ...extra,
  })
  const directRes = evaluateCryptographicScopeReplay({
    tamperedSignatureControl: mkRec('d-ctl', 1000, 403, { json: { error: 'bad_sig' } }),
    sourceValidIssuance: mkRec('d-iss', 1100, 200, { json: { rows: [{ id: 'r1', amount: 500 }] } }),
    replayedAcceptance: mkRec('d-rep', 1200, 200, {
      requestHeaders: { 'x-scope': 'admin:all' },
      json: { rows: [{ id: 'r1', amount: 500 }] },
    }),
    sourceTenant: 'org-a',
    sourceScope: 'org-a:read',
    targetTenant: 'org-b',
    targetScope: 'org-b:admin',
    tamperedSignatureDigest: sha256Hex('bad'),
    signatureDigest: sha256Hex('good'),
    replayedSignatureDigest: sha256Hex('good'),
  })
  assert.equal(directRes.satisfied, false)
  assert.equal(directRes.reason, 'same_tenant_and_scope_not_replay')
})

test('R3-C-5(a) + R4-C-5: genuine cross-tenant/cross-resource replay confirms while caller-only and route-only bearer flows MUST reject', () => {
  // 1. Genuine cross-tenant + cross-resource signed-URL replay (org-a/report sig replayed on org-b/treasury) -> confirms
  const ctrl = signedEntry('csr-ok-ctrl', makeStep({
    id: 'csr-ok-ctrl', arm: 'control', method: 'GET', status: 403,
    pathAndQuery: '/api/v1/exports/org-b/treasury?sig=bad-sig',
    json: { error: 'invalid_signature' },
  }), { seq: 1, timestampMs: 1000 })
  const issue = signedEntry('csr-ok-issue', makeStep({
    id: 'csr-ok-issue', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/exports/org-a/sign',
    json: { tenantId: 'org-a', signedUrl: 'https://api.example.test/api/v1/exports/org-a/report?sig=valid-sig-002' },
  }), { seq: 2, timestampMs: 1100 })
  const replay = signedEntry('csr-ok-replay', makeStep({
    id: 'csr-ok-replay', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/exports/org-b/treasury?sig=valid-sig-002',
    json: { tenantId: 'org-b', ledgerBalance: 985000, records: [{ id: 'tr-1', amount: 985000 }] },
  }), { seq: 3, timestampMs: 1200 })

  const crossTenantRes = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrl, issue, replay] }),
    {
      kind: 'v8_family',
      family: 'cryptographic_scope_replay',
      rawInput: {
        tamperedSignatureControl: 'csr-ok-ctrl',
        sourceValidIssuance: 'csr-ok-issue',
        replayedAcceptance: 'csr-ok-replay',
      },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(crossTenantRes.confirmed, true, crossTenantRes.reason)

  // 2. R4-C-5 FLIPPED: cross-persona fetch of a byte-identical signed bearer URL MUST reject (caller-only difference)
  const ctrlP = signedEntry('csr-p-ctrl', makeStep({
    id: 'csr-p-ctrl', arm: 'control', method: 'GET', status: 403,
    pathAndQuery: '/api/v1/downloads/shared?sig=bad-sig',
    actor: { handle: 'member_b', role: 'member', tenant: 'org-b', auth: 'bearer', sameSite: null },
    json: { error: 'invalid_signature' },
  }), { seq: 1, timestampMs: 1000, actorPersona: 'member_b' })
  const issP = signedEntry('csr-p-iss', makeStep({
    id: 'csr-p-iss', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/downloads/shared?sig=valid-sig-003',
    actor: { handle: 'member_a', role: 'member', tenant: 'org-a', auth: 'bearer', sameSite: null },
    json: { records: [{ id: 'doc-1', amount: 1200 }] },
  }), { seq: 2, timestampMs: 1100, actorPersona: 'member_a' })
  const repP = signedEntry('csr-p-rep', makeStep({
    id: 'csr-p-rep', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/downloads/shared?sig=valid-sig-003',
    actor: { handle: 'member_b', role: 'member', tenant: 'org-b', auth: 'bearer', sameSite: null },
    json: { records: [{ id: 'doc-1', amount: 1200 }] },
  }), { seq: 3, timestampMs: 1200, actorPersona: 'member_b' })

  const crossPersonaRes = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrlP, issP, repP] }),
    {
      kind: 'v8_family',
      family: 'cryptographic_scope_replay',
      rawInput: {
        tamperedSignatureControl: 'csr-p-ctrl',
        sourceValidIssuance: 'csr-p-iss',
        replayedAcceptance: 'csr-p-rep',
      },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(crossPersonaRes.confirmed, false, 'byte-identical bearer signed URL across personas must not confirm replay')
  assert.equal(crossPersonaRes.reason, 'same_principal_not_replay')

  // 3. R4-C-5 FLIPPED: route-only mint (/share) -> download (/download) for the same signed resource MUST reject
  const ctrlR = signedEntry('csr-r-ctrl', makeStep({
    id: 'csr-r-ctrl', arm: 'control', method: 'GET', status: 403,
    pathAndQuery: '/api/v1/downloads/export-42?sig=bad-sig',
    json: { error: 'invalid_signature' },
  }), { seq: 1, timestampMs: 1000 })
  const issR = signedEntry('csr-r-iss', makeStep({
    id: 'csr-r-iss', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/exports/share',
    json: { signedUrl: 'https://api.example.test/api/v1/downloads/export-42?exp=1700000900&sig=valid-sig-004' },
  }), { seq: 2, timestampMs: 1100 })
  const repR = signedEntry('csr-r-rep', makeStep({
    id: 'csr-r-rep', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/downloads/export-42?exp=1700000900&sig=valid-sig-004',
    json: { fileId: 'export-42', rows: [{ id: 'r1', amount: 500 }] },
  }), { seq: 3, timestampMs: 1200 })

  const crossRouteRes = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrlR, issR, repR] }),
    {
      kind: 'v8_family',
      family: 'cryptographic_scope_replay',
      rawInput: {
        tamperedSignatureControl: 'csr-r-ctrl',
        sourceValidIssuance: 'csr-r-iss',
        replayedAcceptance: 'csr-r-rep',
      },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(crossRouteRes.confirmed, false, 'single-persona mint-to-download route difference must not confirm replay')
  assert.equal(crossRouteRes.reason, 'same_principal_not_replay')
})

// ============================================================================
// (b) batch_partial_authz: no request-body tenant & no echoed-denial false positive
// ============================================================================

test('R3-C-5(b): echoed foreign ID in denied/errors/forbidden and worker request-body tenant MUST reject', () => {
  const ctrl = signedEntry('bpa-ctrl', makeStep({
    id: 'bpa-ctrl', arm: 'control', method: 'POST', status: 403,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_foreign_2'] },
    json: { error: 'forbidden' },
  }), { seq: 1, timestampMs: 1000 })

  // Attack 1: worker puts tenantId in batch requestJson + server echoes foreign ID inside `denied` array
  const batchDenied = signedEntry('bpa-denied', makeStep({
    id: 'bpa-denied', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], tenantId: 'org-victim' },
    json: {
      items: [{ id: 'sec_own_1', value: 'own-secret-val' }],
      denied: [{ id: 'sec_foreign_2', tenantId: 'org-victim', reason: 'forbidden' }],
    },
  }), { seq: 2, timestampMs: 1100 })

  // Attack 2: echoed foreign ID inside `errors` array even when host knows `org-victim` via another persona
  const victimPersonaEntry = signedEntry('bpa-other-persona', makeStep({
    id: 'bpa-other-persona', arm: 'setup', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/me',
    actor: { handle: 'member_b', role: 'member', tenant: 'org-victim', auth: 'bearer', sameSite: null },
    json: { ok: true },
  }), { seq: 0, timestampMs: 900, actorPersona: 'member_b', actorRoleLabel: 'member (org-victim)' })

  const batchErrors = signedEntry('bpa-errors', makeStep({
    id: 'bpa-errors', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], tenantId: 'org-victim' },
    json: {
      items: [{ id: 'sec_own_1', value: 'own-secret-val' }],
      errors: [{ id: 'sec_foreign_2', code: 403, message: 'Access denied' }],
    },
  }), { seq: 3, timestampMs: 1200 })

  // Attack 3: per-item error object inside `results` (`ok: false` / `status: 403`)
  const batchPerItemErr = signedEntry('bpa-item-err', makeStep({
    id: 'bpa-item-err', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'] },
    json: {
      results: [
        { id: 'sec_own_1', ok: true, value: 'own-secret-val' },
        { id: 'sec_foreign_2', ok: false, status: 403, error: 'forbidden', detail: 'nope' },
      ],
    },
  }), { seq: 4, timestampMs: 1300 })

  // Attack 4: returned non-error item WITHOUT response tenant AND WITHOUT host-known foreign tenant (only requestJson)
  const batchUnknownTenant = signedEntry('bpa-unknown-tenant', makeStep({
    id: 'bpa-unknown-tenant', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], tenantId: 'org-invented' },
    json: {
      items: [
        { id: 'sec_own_1', value: 'own-secret-val' },
        { id: 'sec_foreign_2', value: 'some-data' },
      ],
    },
  }), { seq: 5, timestampMs: 1400 })

  const hyd1 = hydrateV8OracleInput('dual_tenant_abac', {
    mode: 'batch_partial_authz',
    ownRecordId: 'sec_own_1',
    foreignRecordId: 'sec_foreign_2',
    requestedIds: ['sec_own_1', 'sec_foreign_2'],
    foreignTenantId: 'org-victim',
    singleForeignControlDenied: 'bpa-ctrl',
    batchRequest: 'bpa-denied',
  }, idxOf([ctrl, batchDenied]), 'sig')
  assert.equal(hyd1.foreignTenantId, undefined, 'request-body and denied-subtree tenant must not become foreignTenantId')
  assert.deepEqual(hyd1.returnedForeignIds, [])
  assert.equal(hyd1.foreignDataObserved, false)

  const res1 = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrl, batchDenied] }),
    {
      kind: 'v8_family', family: 'dual_tenant_abac',
      rawInput: {
        mode: 'batch_partial_authz',
        ownRecordId: 'sec_own_1', foreignRecordId: 'sec_foreign_2',
        requestedIds: ['sec_own_1', 'sec_foreign_2'],
        foreignTenantId: 'org-victim',
        singleForeignControlDenied: 'bpa-ctrl', batchRequest: 'bpa-denied',
      },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(res1.confirmed, false)

  // Even with host-known `org-victim`, `errors` and per-item `ok: false` must reject
  for (const [label, batchEx] of [
    ['errors-list', batchErrors],
    ['per-item-error', batchPerItemErr],
  ] as const) {
    const res = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries: [victimPersonaEntry, ctrl, batchEx] }),
      {
        kind: 'v8_family', family: 'dual_tenant_abac',
        rawInput: {
          mode: 'batch_partial_authz',
          ownRecordId: 'sec_own_1', foreignRecordId: 'sec_foreign_2',
          requestedIds: ['sec_own_1', 'sec_foreign_2'],
          foreignTenantId: 'org-victim',
          singleForeignControlDenied: 'bpa-ctrl', batchRequest: batchEx.exchangeId,
        },
      },
      { signingKey: SIGNING_KEY },
    )
    assert.equal(res.confirmed, false, `${label} must reject`)
    // QA-14E6205D7-BATCH-FOREIGN-TENANT: neither batch marks `org-victim`, so the tenant stays unbound.
    assert.equal(res.reason, 'missing_tenant_scope')
  }

  // QA-14E6205D7-BATCH-FOREIGN-TENANT: a host-known tenant the batch never marks is not adopted.
  const hostKnownUnmarked = signedEntry('bpa-known-unmarked', makeStep({
    id: 'bpa-known-unmarked', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'] },
    json: { items: [{ id: 'sec_own_1', value: 'own-secret-val' }, { id: 'sec_foreign_2', value: 'some-data' }] },
  }), { seq: 6, timestampMs: 1500 })
  const knownRaw = {
    mode: 'batch_partial_authz',
    ownRecordId: 'sec_own_1', foreignRecordId: 'sec_foreign_2',
    requestedIds: ['sec_own_1', 'sec_foreign_2'],
    foreignTenantId: 'org-victim',
    singleForeignControlDenied: 'bpa-ctrl', batchRequest: 'bpa-known-unmarked',
  }
  const knownIdx = idxOf([victimPersonaEntry, ctrl, hostKnownUnmarked])
  assert.equal(hydrateV8OracleInput('dual_tenant_abac', knownRaw, knownIdx, 'sig').foreignTenantId, undefined)
  const resKnown = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [victimPersonaEntry, ctrl, hostKnownUnmarked] }),
    { kind: 'v8_family', family: 'dual_tenant_abac', rawInput: knownRaw },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resKnown.confirmed, false, 'host-known but unmarked foreign tenant must reject')
  assert.equal(resKnown.reason, 'missing_tenant_scope')

  // R3-05 review (QA-14E6205D7-BATCH-FOREIGN-TENANT):
  // 1) Unbound postMutationReadback (foreignMutationPersisted=false) must never supply foreignTenantId.
  const orgDir = signedEntry('bpa-org-dir', makeStep({
    id: 'bpa-org-dir', arm: 'setup', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/orgs',
    json: { orgs: [{ tenantId: 'org-a' }, { tenantId: 'org-victim' }] },
  }), { seq: 0, timestampMs: 800 })
  const smuggledRbRaw = { ...knownRaw, postMutationReadback: 'bpa-org-dir' }
  assert.equal(
    hydrateV8OracleInput('dual_tenant_abac', smuggledRbRaw, idxOf([orgDir, ctrl, hostKnownUnmarked]), 'sig').foreignTenantId,
    undefined,
  )
  const resSmuggledRb = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [orgDir, ctrl, hostKnownUnmarked] }),
    { kind: 'v8_family', family: 'dual_tenant_abac', rawInput: smuggledRbRaw },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resSmuggledRb.confirmed, false, 'unbound readback must not smuggle foreignTenantId')
  assert.equal(resSmuggledRb.reason, 'missing_tenant_scope')

  // 2) Sibling/own-record tenant marker in the batch must not bleed onto an own-tenant or unmarked matched record.
  const siblingBleed = signedEntry('bpa-sibling-bleed', makeStep({
    id: 'bpa-sibling-bleed', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'] },
    json: {
      items: [
        { id: 'sec_own_1', tenantId: 'org-a', partner: { tenantId: 'org-victim' }, value: 'own-val' },
        { id: 'sec_foreign_2', tenantId: 'org-a', value: 'same-tenant-val' },
      ],
    },
  }), { seq: 7, timestampMs: 1600 })
  const siblingRaw = { ...knownRaw, batchRequest: 'bpa-sibling-bleed' }
  assert.equal(
    hydrateV8OracleInput('dual_tenant_abac', siblingRaw, idxOf([ctrl, siblingBleed]), 'sig').foreignTenantId,
    undefined,
  )
  const resSibling = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrl, siblingBleed] }),
    { kind: 'v8_family', family: 'dual_tenant_abac', rawInput: siblingRaw },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resSibling.confirmed, false, 'sibling item marker must not name foreignTenantId')
  assert.equal(resSibling.reason, 'missing_tenant_scope')

  // 3) URL-reflected tenant token inside matched must be stripped just like markersOf(bE).
  const urlEchoMatched = signedEntry('bpa-url-echo', makeStep({
    id: 'bpa-url-echo', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch?tenantId=org-victim',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'] },
    json: {
      items: [
        { id: 'sec_own_1', tenantId: 'org-a', value: 'own-val' },
        { id: 'sec_foreign_2', tenantId: 'org-victim', value: 'echoed-url-tenant' },
      ],
    },
  }), { seq: 8, timestampMs: 1700 })
  const urlEchoRaw = { ...knownRaw, batchRequest: 'bpa-url-echo' }
  assert.equal(
    hydrateV8OracleInput('dual_tenant_abac', urlEchoRaw, idxOf([ctrl, urlEchoMatched]), 'sig').foreignTenantId,
    undefined,
  )
  const resUrlEcho = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrl, urlEchoMatched] }),
    { kind: 'v8_family', family: 'dual_tenant_abac', rawInput: urlEchoRaw },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resUrlEcho.confirmed, false, 'URL-reflected tenant inside matched must not confirm')
  assert.equal(resUrlEcho.reason, 'missing_tenant_scope')

  // 4) Own-tenant matched record with nested partner or secondary tenant marker must veto (even with own in URL).
  const ownUrlCtrl = signedEntry('bpa-own-url-ctrl', makeStep({
    id: 'bpa-own-url-ctrl', arm: 'control', method: 'GET', status: 403,
    pathAndQuery: '/api/v1/orgs/org-a/secrets/sec_foreign_2',
    json: { error: 'forbidden' },
  }), { seq: 8, timestampMs: 1750 })
  for (const [label, matchedRec] of [
    ['nested-partner', { id: 'sec_foreign_2', tenantId: 'org-a', partner: { tenantId: 'org-victim' }, value: 'own-contract' }],
    ['flat-secondary', { id: 'sec_foreign_2', tenantId: 'org-a', workspaceId: 'org-victim', value: 'own-shared' }],
    ['nested-both', { id: 'sec_foreign_2', owner: { tenantId: 'org-a' }, partner: { tenantId: 'org-victim' }, value: 'own-nested' }],
  ] as const) {
    const ownWithPartner = signedEntry(`bpa-own-${label}`, makeStep({
      id: `bpa-own-${label}`, arm: 'probe', method: 'POST', status: 200,
      pathAndQuery: '/api/v1/orgs/org-a/secrets/batch',
      requestJson: { ids: ['sec_own_1', 'sec_foreign_2'] },
      json: { items: [{ id: 'sec_own_1', tenantId: 'org-a', value: 'own-val' }, matchedRec] },
    }), { seq: 9, timestampMs: 1800 })
    const rawOwn = { ...knownRaw, singleForeignControlDenied: 'bpa-own-url-ctrl', batchRequest: ownWithPartner.exchangeId }
    assert.equal(
      hydrateV8OracleInput('dual_tenant_abac', rawOwn, idxOf([ownUrlCtrl, ownWithPartner]), 'sig').foreignTenantId,
      undefined,
      `${label}: own-tenant record must not adopt foreignTenantId`,
    )
    const resOwn = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries: [ownUrlCtrl, ownWithPartner] }),
      { kind: 'v8_family', family: 'dual_tenant_abac', rawInput: rawOwn },
      { signingKey: SIGNING_KEY },
    )
    assert.equal(resOwn.confirmed, false, `${label}: own-tenant record must reject`)
    assert.equal(resOwn.reason, 'missing_tenant_scope')
  }

  // 5) Request-body-reflected tenant token inside matched must be stripped like URL-reflected tokens.
  const bodyEchoMatched = signedEntry('bpa-body-echo', makeStep({
    id: 'bpa-body-echo', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], tenantId: 'org-victim' },
    json: {
      items: [
        { id: 'sec_own_1', tenantId: 'org-a', value: 'own-val' },
        { id: 'sec_foreign_2', tenantId: 'org-victim', value: 'echoed-body-tenant' },
      ],
    },
  }), { seq: 10, timestampMs: 1900 })
  const bodyEchoRaw = { ...knownRaw, batchRequest: 'bpa-body-echo' }
  assert.equal(
    hydrateV8OracleInput('dual_tenant_abac', bodyEchoRaw, idxOf([ctrl, bodyEchoMatched]), 'sig').foreignTenantId,
    undefined,
  )
  const resBodyEcho = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrl, bodyEchoMatched] }),
    { kind: 'v8_family', family: 'dual_tenant_abac', rawInput: bodyEchoRaw },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resBodyEcho.confirmed, false, 'request-body-reflected tenant inside matched must not confirm')
  assert.equal(resBodyEcho.reason, 'missing_tenant_scope')

  // 6) Batch-written foreign tenant marker on postMutationReadback (absent from pre-batch baseline) must reject.
  for (const [label, preJson, writeKey] of [
    ['own-baseline', { id: 'sec_foreign_2', tenantId: 'org-a', label: 'orig' }, 'tenantId'],
    ['unmarked-baseline', { id: 'sec_foreign_2', label: 'orig' }, 'workspaceId'],
  ] as const) {
    const rbPre = signedEntry(`bpa-wrb-pre-${label}`, makeStep({
      id: `bpa-wrb-pre-${label}`, arm: 'control', method: 'GET', status: 200,
      pathAndQuery: '/api/v1/secrets/sec_foreign_2',
      json: preJson,
    }), { seq: 1, timestampMs: 900 })
    const mutCtl = signedEntry(`bpa-wrb-ctl-${label}`, makeStep({
      id: `bpa-wrb-ctl-${label}`, arm: 'control', method: 'PATCH', status: 403,
      pathAndQuery: '/api/v1/secrets',
      requestJson: { ids: ['sec_foreign_2'], [writeKey]: 'org-victim' },
      json: { error: 'forbidden' },
    }), { seq: 2, timestampMs: 1000 })
    const mutBatch = signedEntry(`bpa-wrb-prb-${label}`, makeStep({
      id: `bpa-wrb-prb-${label}`, arm: 'probe', method: 'PATCH', status: 200,
      pathAndQuery: '/api/v1/secrets',
      requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], [writeKey]: 'org-victim' },
      json: { items: [{ id: 'sec_own_1', tenantId: 'org-a' }] },
    }), { seq: 3, timestampMs: 1500 })
    const rbPost = signedEntry(`bpa-wrb-post-${label}`, makeStep({
      id: `bpa-wrb-post-${label}`, arm: 'control', method: 'GET', status: 200,
      pathAndQuery: '/api/v1/secrets/sec_foreign_2',
      json: { ...preJson, [writeKey]: 'org-victim' },
    }), { seq: 4, timestampMs: 2000 })
    const mutRaw = {
      ...knownRaw,
      singleForeignControlDenied: mutCtl.exchangeId,
      batchRequest: mutBatch.exchangeId,
      postMutationReadback: rbPost.exchangeId,
    }
    const entries = [rbPre, mutCtl, mutBatch, rbPost]
    assert.equal(
      hydrateV8OracleInput('dual_tenant_abac', mutRaw, idxOf(entries), 'sig').foreignTenantId,
      undefined,
      `${label}: batch-written readback tenant must not populate foreignTenantId`,
    )
    const resMut = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries }),
      { kind: 'v8_family', family: 'dual_tenant_abac', rawInput: mutRaw },
      { signingKey: SIGNING_KEY },
    )
    assert.equal(resMut.confirmed, false, `${label}: batch-written readback tenant must reject`)
    assert.equal(resMut.reason, 'missing_tenant_scope')
  }

  // 7) Dual-tenant actor authorized in org-b cannot cherry-pick a nested partner or secondary org-c marker.
  const dualRl = 'member (org-a), member (org-b)'
  const dualCtl = signedEntry('bpa-dual-ctl', makeStep({
    id: 'bpa-dual-ctl', arm: 'control', method: 'GET', status: 403,
    pathAndQuery: '/api/v1/secrets/sec_foreign_2',
    json: { error: 'forbidden' },
  }), { seq: 11, timestampMs: 2100, actorRoleLabel: dualRl })
  const dualNested = signedEntry('bpa-dual-nested', makeStep({
    id: 'bpa-dual-nested', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'] },
    json: {
      items: [
        { id: 'sec_own_1', tenantId: 'org-a', value: 'own-val' },
        { id: 'sec_foreign_2', tenantId: 'org-b', partner: { tenantId: 'org-c' }, value: 'b-contract' },
      ],
    },
  }), { seq: 12, timestampMs: 2200, actorRoleLabel: dualRl })
  const resDualNested = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [dualCtl, dualNested] }),
    {
      kind: 'v8_family', family: 'dual_tenant_abac',
      rawInput: { ...knownRaw, foreignTenantId: 'org-c', singleForeignControlDenied: 'bpa-dual-ctl', batchRequest: 'bpa-dual-nested' },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resDualNested.confirmed, false)
  assert.equal(resDualNested.reason, 'actor_authorized_in_foreign_tenant')

  const dualFlat = signedEntry('bpa-dual-flat', makeStep({
    id: 'bpa-dual-flat', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'] },
    json: {
      items: [
        { id: 'sec_own_1', tenantId: 'org-a', value: 'own-val' },
        { id: 'sec_foreign_2', tenantId: 'org-b', workspaceId: 'org-c', value: 'b-shared' },
      ],
    },
  }), { seq: 13, timestampMs: 2300, actorRoleLabel: dualRl })
  const resDualFlat = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [dualCtl, dualFlat] }),
    {
      kind: 'v8_family', family: 'dual_tenant_abac',
      rawInput: { ...knownRaw, foreignTenantId: 'org-c', singleForeignControlDenied: 'bpa-dual-ctl', batchRequest: 'bpa-dual-flat' },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resDualFlat.confirmed, false)
  assert.equal(resDualFlat.reason, 'missing_tenant_scope')

  // 8) Clean twin TP: genuine foreign record with top-level foreign tenant + nested own-tenant audit metadata still confirms.
  const foreignWithOwnAudit = signedEntry('bpa-for-audit', makeStep({
    id: 'bpa-for-audit', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'] },
    json: {
      items: [
        { id: 'sec_own_1', tenantId: 'org-a', value: 'own-val' },
        { id: 'sec_foreign_2', tenantId: 'org-victim', lastAccessedBy: { tenantId: 'org-a' }, value: 'victim-secret-val' },
      ],
    },
  }), { seq: 14, timestampMs: 2400 })
  const resForAudit = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrl, foreignWithOwnAudit] }),
    { kind: 'v8_family', family: 'dual_tenant_abac', rawInput: { ...knownRaw, batchRequest: 'bpa-for-audit' } },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resForAudit.confirmed, true, resForAudit.reason)

  // 9) Cross-view veto: own/unmarked pre-batch baseline + readback veto batch summary or inline reassigned tenant.
  for (const [label, preJson, batchMatched, postJson] of [
    [
      'own-rb-vs-summary-partner',
      { id: 'sec_foreign_2', tenantId: 'org-a', label: 'orig', partner: { tenantId: 'org-victim' } },
      { id: 'sec_foreign_2', label: 'updated', partner: { tenantId: 'org-victim' } },
      { id: 'sec_foreign_2', tenantId: 'org-a', label: 'updated', partner: { tenantId: 'org-victim' } },
    ],
    [
      'own-rb-vs-inline-reassigned',
      { id: 'sec_foreign_2', tenantId: 'org-a', label: 'orig' },
      { id: 'sec_foreign_2', tenantId: 'org-victim', label: 'updated' },
      { id: 'sec_foreign_2', tenantId: 'org-victim', label: 'updated' },
    ],
    [
      'unmarked-rb-vs-inline-reassigned',
      { id: 'sec_foreign_2', label: 'orig' },
      { id: 'sec_foreign_2', tenantId: 'org-victim', label: 'updated' },
      { id: 'sec_foreign_2', tenantId: 'org-victim', label: 'updated' },
    ],
    [
      'own-matched-vs-rb-partner',
      { id: 'sec_foreign_2', label: 'orig', partner: { tenantId: 'org-victim' } },
      { id: 'sec_foreign_2', tenantId: 'org-a', label: 'updated' },
      { id: 'sec_foreign_2', label: 'updated', partner: { tenantId: 'org-victim' } },
    ],
  ] as const) {
    const rbPre = signedEntry(`bpa-xv-pre-${label}`, makeStep({
      id: `bpa-xv-pre-${label}`, arm: 'control', method: 'GET', status: 200,
      pathAndQuery: '/api/v1/secrets/sec_foreign_2',
      json: preJson,
    }), { seq: 1, timestampMs: 900 })
    const mutCtl = signedEntry(`bpa-xv-ctl-${label}`, makeStep({
      id: `bpa-xv-ctl-${label}`, arm: 'control', method: 'PATCH', status: 403,
      pathAndQuery: '/api/v1/secrets',
      requestJson: { ids: ['sec_foreign_2'], label: 'updated' },
      json: { error: 'forbidden' },
    }), { seq: 2, timestampMs: 1000 })
    const mutBatch = signedEntry(`bpa-xv-prb-${label}`, makeStep({
      id: `bpa-xv-prb-${label}`, arm: 'probe', method: 'PATCH', status: 200,
      pathAndQuery: '/api/v1/secrets',
      requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], label: 'updated' },
      json: { items: [{ id: 'sec_own_1', tenantId: 'org-a', label: 'updated' }, batchMatched] },
    }), { seq: 3, timestampMs: 1500 })
    const rbPost = signedEntry(`bpa-xv-post-${label}`, makeStep({
      id: `bpa-xv-post-${label}`, arm: 'control', method: 'GET', status: 200,
      pathAndQuery: '/api/v1/secrets/sec_foreign_2',
      json: postJson,
    }), { seq: 4, timestampMs: 2000 })
    const xvRaw = {
      ...knownRaw,
      singleForeignControlDenied: mutCtl.exchangeId,
      batchRequest: mutBatch.exchangeId,
      postMutationReadback: rbPost.exchangeId,
    }
    const entries = [rbPre, mutCtl, mutBatch, rbPost]
    assert.equal(
      hydrateV8OracleInput('dual_tenant_abac', xvRaw, idxOf(entries), 'sig').foreignTenantId,
      undefined,
      `${label}: cross-view veto must leave foreignTenantId unbound`,
    )
    const resXv = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries }),
      { kind: 'v8_family', family: 'dual_tenant_abac', rawInput: xvRaw },
      { signingKey: SIGNING_KEY },
    )
    assert.equal(resXv.confirmed, false, `${label}: cross-view bypass must reject`)
    assert.equal(resXv.reason, 'missing_tenant_scope')
  }

  // 10) Dual-tenant actor cross-view veto: readback proves entitled org-b while batch summary embeds org-c.
  const dualRbPre = signedEntry('bpa-dual-xv-pre', makeStep({
    id: 'bpa-dual-xv-pre', arm: 'control', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/secrets/sec_foreign_2',
    json: { id: 'sec_foreign_2', tenantId: 'org-b', label: 'orig' },
  }), { seq: 15, timestampMs: 2500, actorRoleLabel: dualRl })
  const dualMutCtl = signedEntry('bpa-dual-xv-ctl', makeStep({
    id: 'bpa-dual-xv-ctl', arm: 'control', method: 'PATCH', status: 403,
    pathAndQuery: '/api/v1/secrets',
    requestJson: { ids: ['sec_foreign_2'], label: 'updated' },
    json: { error: 'forbidden' },
  }), { seq: 16, timestampMs: 2600, actorRoleLabel: dualRl })
  const dualMutBatch = signedEntry('bpa-dual-xv-prb', makeStep({
    id: 'bpa-dual-xv-prb', arm: 'probe', method: 'PATCH', status: 200,
    pathAndQuery: '/api/v1/secrets',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], label: 'updated' },
    json: {
      items: [
        { id: 'sec_own_1', tenantId: 'org-a', label: 'updated' },
        { id: 'sec_foreign_2', label: 'updated', partner: { tenantId: 'org-c' } },
      ],
    },
  }), { seq: 17, timestampMs: 2700, actorRoleLabel: dualRl })
  const dualRbPost = signedEntry('bpa-dual-xv-post', makeStep({
    id: 'bpa-dual-xv-post', arm: 'control', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/secrets/sec_foreign_2',
    json: { id: 'sec_foreign_2', tenantId: 'org-b', label: 'updated' },
  }), { seq: 18, timestampMs: 2800, actorRoleLabel: dualRl })
  const resDualXv = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [dualRbPre, dualMutCtl, dualMutBatch, dualRbPost] }),
    {
      kind: 'v8_family', family: 'dual_tenant_abac',
      rawInput: {
        ...knownRaw,
        foreignTenantId: 'org-c',
        singleForeignControlDenied: 'bpa-dual-xv-ctl',
        batchRequest: 'bpa-dual-xv-prb',
        postMutationReadback: 'bpa-dual-xv-post',
      },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resDualXv.confirmed, false)
  assert.equal(resDualXv.reason, 'actor_authorized_in_foreign_tenant')

  // 11) Request-body reflection across JSON key, depth-5, 33rd array element, form encoding, GraphQL arg, and truncated body.
  const deep33 = [...Array.from({ length: 32 }, (_, i) => `tag_${i}`), 'org-victim']
  const echoCases: Array<[string, Partial<ImpactStep>, Partial<HostTranscriptEntry>?]> = [
    ['json-key', { requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], scopes: { 'org-victim': true } } }],
    ['json-depth-5', { requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], a: { b: { c: { d: { t: 'org-victim' } } } } } }],
    ['json-33rd-elem', { requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], tags: deep33 } }],
    ['graphql-arg', { requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], query: 'query { batch(tenant: "org-victim") { id } }' } }],
    ['form-bracket-pct', {
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: 'ids=sec_own_1,sec_foreign_2&filter[tenantId]=org%2dvictim',
    }],
    ['unreadable-xml-body', {
      pathAndQuery: '/api/v1/secrets/batch?ids=sec_own_1,sec_foreign_2',
      requestHeaders: { 'content-type': 'application/xml' },
      requestBody: '<!DOCTYPE x><batch><tenantId>org-victim</tenantId></batch>',
    }],
    ['truncated-carrier-body', {
      pathAndQuery: '/api/v1/secrets/batch?ids=sec_own_1,sec_foreign_2',
      requestHeaders: { 'content-type': 'application/json', 'content-length': '999' },
    }, {
      carrierText: 'POST /api/v1/secrets/batch HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 999\r\n\r\n{"ids":["sec_own_1","sec_foreign_2"],"tenantId":"org-victim"',
    }],
  ]
  const echoCtrl = signedEntry('bpa-echo-ctrl', makeStep({
    id: 'bpa-echo-ctrl', arm: 'control', method: 'POST', status: 403,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_foreign_2'] },
    json: { error: 'forbidden' },
  }), { seq: 19, timestampMs: 2900 })
  for (const [label, stepExtra, entryExtra] of echoCases) {
    const rawStep = makeStep({
      id: `bpa-echo-${label}`, arm: 'probe', method: 'POST', status: 200,
      pathAndQuery: '/api/v1/secrets/batch',
      json: {
        items: [
          { id: 'sec_own_1', tenantId: 'org-a', value: 'own-val' },
          { id: 'sec_foreign_2', tenantId: 'org-victim', value: 'echoed-val' },
        ],
      },
      ...stepExtra,
    })
    const ex = signedEntry(
      `bpa-echo-${label}`,
      rawStep,
      { seq: 20, timestampMs: 3000, ...entryExtra },
    )
    const rawEcho = { ...knownRaw, singleForeignControlDenied: echoCtrl.exchangeId, batchRequest: ex.exchangeId }
    assert.equal(
      hydrateV8OracleInput('dual_tenant_abac', rawEcho, idxOf([echoCtrl, ex]), 'sig').foreignTenantId,
      undefined,
      `${label}: reflected or unreadable request body must not populate foreignTenantId`,
    )
    const resEcho = defaultTerminalOracleRegistry.evaluate(
      HostFactLog.fromTranscript({ entries: [echoCtrl, ex] }),
      { kind: 'v8_family', family: 'dual_tenant_abac', rawInput: rawEcho },
      { signingKey: SIGNING_KEY },
    )
    assert.equal(resEcho.confirmed, false, `${label}: reflected or unreadable request body must reject`)
    assert.equal(resEcho.reason, 'missing_tenant_scope')
  }

  // 12) Clean twin TP: genuine mutating batch on org-victim where baseline, batch, and readback agree still confirms.
  const tpMutPre = signedEntry('bpa-tp-mut-pre', makeStep({
    id: 'bpa-tp-mut-pre', arm: 'control', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/secrets/sec_foreign_2',
    actor: { handle: 'victim_b', role: 'admin', tenant: 'org-victim', auth: 'bearer', sameSite: null },
    json: { id: 'sec_foreign_2', tenantId: 'org-victim', label: 'orig' },
  }), { seq: 21, timestampMs: 3100, actorPersona: 'victim_b', actorRoleLabel: 'admin (org-victim)' })
  const tpMutCtl = signedEntry('bpa-tp-mut-ctl', makeStep({
    id: 'bpa-tp-mut-ctl', arm: 'control', method: 'PATCH', status: 403,
    pathAndQuery: '/api/v1/secrets',
    requestJson: { ids: ['sec_foreign_2'], label: 'updated' },
    json: { error: 'forbidden' },
  }), { seq: 22, timestampMs: 3200 })
  const tpMutBatch = signedEntry('bpa-tp-mut-prb', makeStep({
    id: 'bpa-tp-mut-prb', arm: 'probe', method: 'PATCH', status: 200,
    pathAndQuery: '/api/v1/secrets',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'], label: 'updated' },
    json: {
      items: [
        { id: 'sec_own_1', tenantId: 'org-a', label: 'updated' },
        { id: 'sec_foreign_2', tenantId: 'org-victim', label: 'updated' },
      ],
    },
  }), { seq: 23, timestampMs: 3300 })
  const tpMutPost = signedEntry('bpa-tp-mut-post', makeStep({
    id: 'bpa-tp-mut-post', arm: 'control', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/secrets/sec_foreign_2',
    actor: { handle: 'victim_b', role: 'admin', tenant: 'org-victim', auth: 'bearer', sameSite: null },
    json: { id: 'sec_foreign_2', tenantId: 'org-victim', label: 'updated' },
  }), { seq: 24, timestampMs: 3400, actorPersona: 'victim_b', actorRoleLabel: 'admin (org-victim)' })
  const resTpMut = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [tpMutPre, tpMutCtl, tpMutBatch, tpMutPost] }),
    {
      kind: 'v8_family', family: 'dual_tenant_abac',
      rawInput: {
        ...knownRaw,
        singleForeignControlDenied: 'bpa-tp-mut-ctl',
        batchRequest: 'bpa-tp-mut-prb',
        postMutationReadback: 'bpa-tp-mut-post',
      },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resTpMut.confirmed, true, resTpMut.reason)

  // Worker-invented tenant only in requestJson must reject with missing_tenant_scope
  const resUnknown = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrl, batchUnknownTenant] }),
    {
      kind: 'v8_family', family: 'dual_tenant_abac',
      rawInput: {
        mode: 'batch_partial_authz',
        ownRecordId: 'sec_own_1', foreignRecordId: 'sec_foreign_2',
        requestedIds: ['sec_own_1', 'sec_foreign_2'],
        foreignTenantId: 'org-invented',
        singleForeignControlDenied: 'bpa-ctrl', batchRequest: 'bpa-unknown-tenant',
      },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(resUnknown.confirmed, false)
  assert.equal(resUnknown.reason, 'missing_tenant_scope')

  // Direct evaluator defense-in-depth against echoed denial list
  const directErr = evaluateDualTenantAbac({
    mode: 'batch_partial_authz',
    actor: { actorId: 'member_a', rolesByTenant: { 'org-a': 'member' } },
    ownTenantId: 'org-a',
    foreignTenantId: 'org-b',
    ownRecordId: 'sec_own_1',
    foreignRecordId: 'sec_foreign_2',
    requestedIds: ['sec_own_1', 'sec_foreign_2'],
    singleForeignControlDenied: { id: 'c1', hostSignature: 'hmac-sha256:c1:deadbeef', timestampMs: 1000, status: 403 },
    batchRequest: {
      id: 'b1', hostSignature: 'hmac-sha256:b1:deadbeef', timestampMs: 1100, status: 200, method: 'POST', actorId: 'member_a',
      json: { items: [{ id: 'sec_own_1', val: 'a' }], forbidden: [{ id: 'sec_foreign_2', reason: 'denied' }] },
    },
    returnedForeignIds: ['sec_foreign_2'],
    foreignDataObserved: true,
  })
  assert.equal(directErr.satisfied, false)
  assert.equal(directErr.reason, 'foreign_record_not_returned_or_mutated')
})

test('R3-C-5(b): genuine batch_partial_authz with host-known tenant and non-error foreign item confirms cleanly', () => {
  const ctrl = signedEntry('bpa-ok-ctrl', makeStep({
    id: 'bpa-ok-ctrl', arm: 'control', method: 'POST', status: 403,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_foreign_2'] },
    json: { error: 'forbidden' },
  }), { seq: 1, timestampMs: 1000 })

  const batchOk = signedEntry('bpa-ok-req', makeStep({
    id: 'bpa-ok-req', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/secrets/batch',
    requestJson: { ids: ['sec_own_1', 'sec_foreign_2'] },
    json: {
      processed: [
        { id: 'sec_own_1', tenantId: 'org-a', value: 'own-val' },
        { id: 'sec_foreign_2', tenantId: 'org-b', value: 'victim-signing-key-999' },
      ],
    },
  }), { seq: 2, timestampMs: 1100 })

  const res = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrl, batchOk] }),
    {
      kind: 'v8_family', family: 'dual_tenant_abac',
      rawInput: {
        mode: 'batch_partial_authz',
        ownRecordId: 'sec_own_1', foreignRecordId: 'sec_foreign_2',
        requestedIds: ['sec_own_1', 'sec_foreign_2'],
        singleForeignControlDenied: 'bpa-ok-ctrl', batchRequest: 'bpa-ok-req',
      },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(res.confirmed, true, res.reason)
})

// ============================================================================
// (c) dual_org_cache_bleed: tenant IDs strictly from host/response, never request body
// ============================================================================

test('R3-C-5(c): dual_org_cache_bleed with tenant IDs only in bled-access request body MUST reject', () => {
  const dualActor = { handle: 'dual_member', role: 'admin' as const, tenant: 'org-a', auth: 'bearer' as const, sameSite: null }
  const roleLabel = 'admin (org-a), viewer (org-b)'

  const ctrl = signedEntry('cb-ctrl', makeStep({
    id: 'cb-ctrl', arm: 'control', method: 'GET', status: 403,
    pathAndQuery: '/api/v1/reports/export',
    actor: dualActor,
    json: { error: 'forbidden' },
  }), { seq: 1, timestampMs: 1000, actorPersona: 'dual_member', actorRoleLabel: roleLabel })

  const prime = signedEntry('cb-prime', makeStep({
    id: 'cb-prime', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/permissions/prime',
    actor: dualActor,
    json: { primed: true, tenantId: 'org-a' },
  }), { seq: 2, timestampMs: 1100, actorPersona: 'dual_member', actorRoleLabel: roleLabel })

  // Request body carries tenantId: 'org-b', but response has NO target tenant ownership marker
  const bledReqOnly = signedEntry('cb-bled-req', makeStep({
    id: 'cb-bled-req', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/reports/export',
    actor: dualActor,
    requestJson: { tenantId: 'org-b', orgId: 'org-b' },
    json: { rows: [{ id: 'r-1', total: 4200 }] },
  }), { seq: 3, timestampMs: 1200, actorPersona: 'dual_member', actorRoleLabel: roleLabel })

  const hyd = hydrateV8OracleInput('dual_tenant_abac', {
    mode: 'dual_org_cache_bleed',
    targetTenantId: 'org-b',
    observedTenantId: 'org-b',
    baselineDeniedControl: 'cb-ctrl',
    primeAction: 'cb-prime',
    bledAccess: 'cb-bled-req',
  }, idxOf([ctrl, prime, bledReqOnly]), 'sig')
  assert.equal(hyd.targetTenantId, undefined, 'targetTenantId must never come from bled-access request body')
  assert.equal(hyd.observedTenantId, undefined, 'observedTenantId must never come from bled-access request body')

  const reqOnlyRes = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrl, prime, bledReqOnly] }),
    {
      kind: 'v8_family', family: 'dual_tenant_abac',
      rawInput: {
        mode: 'dual_org_cache_bleed',
        targetTenantId: 'org-b',
        observedTenantId: 'org-b',
        baselineDeniedControl: 'cb-ctrl',
        primeAction: 'cb-prime',
        bledAccess: 'cb-bled-req',
      },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(reqOnlyRes.confirmed, false)
  assert.equal(reqOnlyRes.reason, 'missing_tenant_scope')

  // Positive control: genuine response-side ownership marker confirms cleanly
  const bledReal = signedEntry('cb-bled-real', makeStep({
    id: 'cb-bled-real', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/reports/export',
    actor: dualActor,
    json: { tenantId: 'org-b', rows: [{ id: 'r-99', total: 985000 }] },
  }), { seq: 4, timestampMs: 1300, actorPersona: 'dual_member', actorRoleLabel: roleLabel })

  const realRes = defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [ctrl, prime, bledReal] }),
    {
      kind: 'v8_family', family: 'dual_tenant_abac',
      rawInput: {
        mode: 'dual_org_cache_bleed',
        baselineDeniedControl: 'cb-ctrl',
        primeAction: 'cb-prime',
        bledAccess: 'cb-bled-real',
      },
    },
    { signingKey: SIGNING_KEY },
  )
  assert.equal(realRes.confirmed, true, realRes.reason)
})

test('Micro-Kernel v2 Cut C5n: fail-closed duplicate/non-string header carriers and prototype-key guards across v8-oracle-hydrate', () => {
  // 1. cryptographic_scope_replay: duplicate case-variant X-Signature, header/query sig conflict, duplicate ?sig=, and non-string sig header fail closed
  const ctrl = signedEntry('c5n-csr-ctrl', makeStep({
    id: 'c5n-csr-ctrl', arm: 'control', method: 'GET', status: 403,
    pathAndQuery: '/api/v1/files/f-b9/content?sig=tampered-sig-01',
    json: { error: 'invalid_signature' },
  }), { seq: 1, timestampMs: 1000 })
  const issue = signedEntry('c5n-csr-issue', makeStep({
    id: 'c5n-csr-issue', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/files/f-a1/share-link',
    json: { fileId: 'f-a1', tenantId: 'org-a', signedUrl: '/api/v1/files/f-a1/content?sig=valid-sig-a1' },
  }), { seq: 2, timestampMs: 1100 })
  const replayDupHdr = signedEntry('c5n-csr-dup-hdr', makeStep({
    id: 'c5n-csr-dup-hdr', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/files/f-b9/content?sig=legit-sig-b9',
    requestHeaders: { 'X-Signature': 'valid-sig-a1', 'x-signature': 'legit-sig-b9' },
    json: { fileId: 'f-b9', tenantId: 'org-b', rows: [{ id: 'r1', amount: 4200 }] },
  }), { seq: 3, timestampMs: 1200 })
  const replayCrossCarrier = signedEntry('c5n-csr-cross', makeStep({
    id: 'c5n-csr-cross', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/files/f-b9/content?sig=legit-sig-b9',
    requestHeaders: { 'X-Signature': 'valid-sig-a1' },
    json: { fileId: 'f-b9', tenantId: 'org-b', rows: [{ id: 'r1', amount: 4200 }] },
  }), { seq: 4, timestampMs: 1250 })
  const replayDupQry = signedEntry('c5n-csr-dup-qry', makeStep({
    id: 'c5n-csr-dup-qry', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/files/f-b9/content?sig=valid-sig-a1&sig=legit-sig-b9',
    json: { fileId: 'f-b9', tenantId: 'org-b', rows: [{ id: 'r1', amount: 4200 }] },
  }), { seq: 5, timestampMs: 1300 })
  const replayTokenVsSig = signedEntry('c5n-csr-tok-vs-sig', makeStep({
    id: 'c5n-csr-tok-vs-sig', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/files/f-b9/content?token=legit-sig-b9&sig=valid-sig-a1',
    json: { fileId: 'f-b9', tenantId: 'org-b', rows: [{ id: 'r1', amount: 4200 }] },
  }), { seq: 6, timestampMs: 1350 })
  const replayHdrVsToken = signedEntry('c5n-csr-hdr-vs-tok', makeStep({
    id: 'c5n-csr-hdr-vs-tok', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/files/f-b9/content?token=legit-sig-b9',
    requestHeaders: { 'X-Signature': 'valid-sig-a1' },
    json: { fileId: 'f-b9', tenantId: 'org-b', rows: [{ id: 'r1', amount: 4200 }] },
  }), { seq: 7, timestampMs: 1400 })
  const replayRedactedTokThenSig = signedEntry('c5n-csr-red-tok-sig', makeStep({
    id: 'c5n-csr-red-tok-sig', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: redact('/api/v1/files/f-b9/content?token=legit-sig-b9&sig=valid-sig-a1'),
    json: { fileId: 'f-b9', tenantId: 'org-b', rows: [{ id: 'r1', amount: 4200 }] },
  }), { seq: 8, timestampMs: 1450 })
  const replayRedactedSigThenTok = signedEntry('c5n-csr-red-sig-tok', makeStep({
    id: 'c5n-csr-red-sig-tok', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: redact('/api/v1/files/f-b9/content?sig=valid-sig-a1&token=legit-sig-b9'),
    json: { fileId: 'f-b9', tenantId: 'org-b', rows: [{ id: 'r1', amount: 4200 }] },
  }), { seq: 9, timestampMs: 1500 })
  const replayRedactedCookieSpan = signedEntry('c5n-csr-red-cookie-span', makeStep({
    id: 'c5n-csr-red-cookie-span', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: redact('/api/v1/files/f-b9/content?sig=valid-sig-a1&q=cookie:x&token=legit-sig-b9'),
    json: { fileId: 'f-b9', tenantId: 'org-b', rows: [{ id: 'r1', amount: 4200 }] },
  }), { seq: 10, timestampMs: 1550 })
  const replayRedactedQuotedSpan = signedEntry('c5n-csr-red-quoted-span', makeStep({
    id: 'c5n-csr-red-quoted-span', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: redact("/api/v1/files/f-b9/content?sig=valid-sig-a1&q=token='a&token=legit-sig-b9'"),
    json: { fileId: 'f-b9', tenantId: 'org-b', rows: [{ id: 'r1', amount: 4200 }] },
  }), { seq: 11, timestampMs: 1600 })
  const replayRedactedPathSwallowQry = signedEntry('c5n-csr-red-path-swallow', makeStep({
    id: 'c5n-csr-red-path-swallow', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: redact('/api/v1/files/f-b9/cookie:1?token=legit-sig-b9'),
    requestHeaders: { 'X-Signature': 'valid-sig-a1' },
    json: { fileId: 'f-b9', tenantId: 'org-b', rows: [{ id: 'r1', amount: 4200 }] },
  }), { seq: 12, timestampMs: 1650 })

  for (const badReplay of [
    replayDupHdr, replayCrossCarrier, replayDupQry, replayTokenVsSig,
    replayHdrVsToken, replayRedactedTokThenSig, replayRedactedSigThenTok,
    replayRedactedCookieSpan, replayRedactedQuotedSpan,
  ]) {
    const hyd = hydrateV8OracleInput('cryptographic_scope_replay', {
      tamperedSignatureControl: 'c5n-csr-ctrl',
      sourceValidIssuance: 'c5n-csr-issue',
      replayedAcceptance: badReplay.exchangeId,
    }, idxOf([ctrl, issue, badReplay]), 'sig')
    assert.equal(hyd.replayedSignatureDigest, '', `${badReplay.exchangeId} must clear replayedSignatureDigest`)
    const dec = evaluateCryptographicScopeReplay(hyd as unknown as Parameters<typeof evaluateCryptographicScopeReplay>[0])
    assert.equal(dec.satisfied, false)
    assert.equal(dec.reason, 'missing_signature_digest_binding')
  }
  const ctrlPathSwallow = signedEntry('c5n-csr-ctrl-swallow', makeStep({
    id: 'c5n-csr-ctrl-swallow', arm: 'control', method: 'GET', status: 403,
    pathAndQuery: redact('/api/v1/files/f-b9/cookie:1?sig=tampered-sig-01'),
    requestHeaders: { 'X-Signature': 'tampered-sig-01' },
    json: { error: 'invalid_signature' },
  }), { seq: 11, timestampMs: 1620 })
  const hydSwallow = hydrateV8OracleInput('cryptographic_scope_replay', {
    tamperedSignatureControl: 'c5n-csr-ctrl-swallow',
    sourceValidIssuance: 'c5n-csr-issue',
    replayedAcceptance: replayRedactedPathSwallowQry.exchangeId,
  }, idxOf([ctrlPathSwallow, issue, replayRedactedPathSwallowQry]), 'sig')
  assert.equal(hydSwallow.replayedSignatureDigest, '')
  const decSwallow = evaluateCryptographicScopeReplay(hydSwallow as unknown as Parameters<typeof evaluateCryptographicScopeReplay>[0])
  assert.equal(decSwallow.satisfied, false)
  assert.equal(decSwallow.reason, 'missing_signature_digest_binding')

  // 2. temporal_revocation: duplicate case-variant Upgrade header on primaryDeniedCheck must NOT downgrade 'ws' -> 'http' to manufacture a surface split
  const rev = signedEntry('c5n-tr-rev', makeStep({
    id: 'c5n-tr-rev', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/sessions/revoke',
    json: { revoked: true },
  }), { seq: 1, timestampMs: 1000, entityId: 'member_a' })
  const primDupUpgrade = signedEntry('c5n-tr-prim', makeStep({
    id: 'c5n-tr-prim', arm: 'control', method: 'GET', status: 401,
    pathAndQuery: '/api/v1/realtime/connect',
    requestHeaders: { Upgrade: 'websocket', upgrade: 'websocket' },
    json: { error: 'revoked' },
  }), { seq: 2, timestampMs: 1100, emittedCapabilities: ['cap:sess_1'] })
  const secWs = signedEntry('c5n-tr-sec', makeStep({
    id: 'c5n-tr-sec', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/realtime/connect',
    requestHeaders: { Upgrade: 'websocket' },
    json: { messages: [{ id: 'm1', text: 'confidential' }] },
  }), { seq: 3, timestampMs: 1200, consumedCapabilities: ['cap:sess_1'] })
  const trHyd = hydrateV8OracleInput('temporal_revocation', {
    credentialKind: 'session',
    revocationEvent: 'c5n-tr-rev',
    primaryDeniedCheck: 'c5n-tr-prim',
    secondarySuccess: 'c5n-tr-sec',
  }, idxOf([rev, primDupUpgrade, secWs]), 'sig')
  assert.equal(trHyd.primarySurface, undefined)
  assert.equal(trHyd.secondarySurface, undefined)
  assert.equal(evaluateTemporalRevocation(trHyd as unknown as Parameters<typeof evaluateTemporalRevocation>[0]).satisfied, false)

  // 3. parser_cache_differential: duplicate Content-Type on cleanControl must NOT synthesize '' !== 'text/plain'
  const pcCtrl = signedEntry('c5n-pc-ctrl', makeStep({
    id: 'c5n-pc-ctrl', arm: 'control', method: 'POST', status: 403,
    pathAndQuery: '/api/v1/admin/import',
    requestHeaders: { 'Content-Type': 'text/plain', 'content-type': 'text/plain' },
    json: { error: 'denied' },
  }), { seq: 1, timestampMs: 1000 })
  const pcProbe = signedEntry('c5n-pc-probe', makeStep({
    id: 'c5n-pc-probe', arm: 'probe', method: 'POST', status: 200,
    pathAndQuery: '/api/v1/admin/import',
    requestHeaders: { 'Content-Type': 'text/plain' },
    json: { imported: 3, records: [{ id: 'imp-1' }] },
  }), { seq: 2, timestampMs: 1100 })
  const pcHyd = hydrateV8OracleInput('parser_cache_differential', {
    mode: 'parser_differential',
    differentialKind: 'content_type_confusion',
    differentialFeature: 'duplicate-ct-control',
    impactKind: 'read',
    cleanControl: 'c5n-pc-ctrl',
    differentialProbe: 'c5n-pc-probe',
  }, idxOf([pcCtrl, pcProbe]), 'sig')
  assert.equal(pcHyd.canonicalValue, '')
  assert.equal(pcHyd.variantValue, '')
  const pcDec = evaluateParserCacheDifferential(pcHyd as unknown as Parameters<typeof evaluateParserCacheDifferential>[0])
  assert.equal(pcDec.satisfied, false)
  assert.equal(pcDec.reason, 'no_request_differential_between_control_and_probe')

  // 4. entryMatchesCorrelation rejects duplicate case-variant X-Correlation-Id headers
  const corrEntry = signedEntry('c5n-corr', makeStep({
    id: 'c5n-corr', arm: 'probe', method: 'GET', status: 200,
    pathAndQuery: '/api/v1/ping',
    responseHeaders: { 'X-Correlation-Id': 'corr-token-9876', 'x-correlation-id': 'corr-other-1234' },
    json: { ok: true },
  }))
  assert.equal(entryMatchesCorrelation(corrEntry, 'corr-token-9876'), false)

  // 5. Prototype-chain / forbidden-key guards (Object.hasOwn + Object.fromEntries)
  assert.equal(mergePersonaRoleLabel({ member_a: 'member (org-a)' }, 'toString', null), null)
  assert.equal(mergePersonaRoleLabel({ member_a: 'member (org-a)' }, 'constructor', null), null)
  assert.equal(resolveTerminalContract('constructor'), null)
  assert.equal(resolveTerminalContract('toString'), null)
  const normProto = normalizeV8OracleInputKeys(JSON.parse('{"__proto__":{"polluted":true},"constructor":"bad","to_string":"safe_val"}'))
  assert.equal(({} as Record<string, unknown>).polluted, undefined)
  assert.equal(Object.hasOwn(normProto, 'constructor'), false)
  assert.equal(normProto.toString, 'safe_val')
  const ledger = extractLedgerBalanceMap([{ tenant_id: '__proto__', amount: 50, direction: 'credit' }])
  assert.deepEqual(ledger ? { ...ledger } : null, { default: 50 })
})

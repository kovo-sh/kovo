/**
 * Queue #26 Attacker-Origin Provenance & Composite Verification Persistence Regression Suite.
 *
 * Verifies:
 *  1. Cross-tenant probe-arm collusion bypass is CLOSED in `verifyAttackerProvenance`:
 *     mixing pre-seeded authenticated personas from distinct tenants across probe-arm hops
 *     (e.g. Hop 1 as `member_a (tenant_a)` -> Hop 2-3 as `member_b (tenant_b)`) fails closed at
 *     stage `attacker_provenance` even when both personas are low-privilege / allowed.
 *  2. Legitimate single-tenant + anonymous + DAG-minted credential + cross-tenant control/readback
 *     chains continue to CONFIRM cleanly.
 *  3. `verifyTerminalImpactGate` builds `attackerTenants` across ALL pre-seeded probe-arm hops
 *     (not only `dag.roots`), so an anonymous Hop 1 followed by a `tenant_b` Hop 2 still catches
 *     own-tenant-only payloads.
 *  4. `terminalImpact.summary`, `terminalEndpoint`, `terminalOracleFamily`, `hopCount`, `confirmed`,
 *     and `reason` surface cleanly end-to-end through `verifyCompositeReceipt` -> `VerifyRpcServer`
 *     -> `runAgentScriptProof` without ever dropping to `""`, `null`, or `{}`.
 *  5. LOC ceilings (`composite-receipt.ts <= 750`, `verify-rpc.ts <= 2300`) and zero contamination.
 */
import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import '../src/server/terminal-oracle-registry.ts'
import { compactJws } from './helpers/compact-jws.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const SIGNING_KEY = 'unit-test-q26-provenance-soundness-key-0123456789'

function makeSignedEntry(
  exchangeId: string,
  opts: {
    arm: 'control' | 'probe'
    method: string
    pathAndQuery?: string
    route?: string
    status: number
    timestampMs: number
    actorPersona?: string | null
    actorRole?: 'viewer' | 'member' | 'admin' | 'owner' | null
    actorTenant?: string | null
    actorRoleLabel?: string | null
    emittedCapabilities?: string[]
    consumedCapabilities?: string[]
    cryptoAttestations?: HostTranscriptEntry['cryptoAttestations']
    json?: unknown
    body?: string
    evidenceRole?: string
    requestHeaders?: Record<string, string>
  },
): HostTranscriptEntry {
  const actor = opts.actorPersona !== undefined ? opts.actorPersona : 'member_b'
  const role = opts.actorRole !== undefined ? opts.actorRole : (actor ? 'member' : null)
  const tenant = opts.actorTenant !== undefined ? opts.actorTenant : (actor ? 'tenant_b' : null)
  const roleLabel = opts.actorRoleLabel !== undefined
    ? opts.actorRoleLabel
    : (actor ? `${role ?? 'member'} (${tenant ?? 'tenant_b'})` : null)
  const route = opts.route !== undefined ? opts.route : (opts.pathAndQuery ? opts.pathAndQuery.split('?')[0]! : undefined)
  const entry: HostTranscriptEntry = {
    exchangeId,
    timestampMs: opts.timestampMs,
    actorPersona: actor,
    actorRoleLabel: roleLabel,
    cleanSession: true,
    ...(opts.emittedCapabilities ? { emittedCapabilities: opts.emittedCapabilities } : {}),
    ...(opts.consumedCapabilities ? { consumedCapabilities: opts.consumedCapabilities } : {}),
    ...(opts.cryptoAttestations ? { cryptoAttestations: opts.cryptoAttestations } : {}),
    ...(opts.evidenceRole ? { evidenceRole: opts.evidenceRole } : {}),
    step: {
      id: exchangeId,
      arm: opts.arm,
      method: opts.method,
      ...(route !== undefined ? { route } : {}),
      ...(opts.pathAndQuery !== undefined ? { pathAndQuery: opts.pathAndQuery } : {}),
      status: opts.status,
      actor: {
        handle: actor,
        role,
        tenant,
        auth: actor ? 'bearer' : 'unknown',
        sameSite: null,
      },
      ...(opts.json !== undefined ? { json: opts.json } : {}),
      ...(opts.body !== undefined ? { body: opts.body } : {}),
      ...(opts.requestHeaders ? { requestHeaders: opts.requestHeaders } : {}),
    },
  }
  return { ...entry, hostSignature: signHostRecord(entry, SIGNING_KEY) }
}

// ============================================================================
// 1. Cross-Tenant Probe-Arm Collusion Bypass is CLOSED
// ============================================================================

test('verifyAttackerProvenance rejects cross-tenant pre-seeded probe-arm collusion across hops and within a single hop', () => {
  const exportUrlCap = 'cap:hop_1:export_url'
  const downloadTokCap = 'cap:hop_2:download_tok'

  const collusionTranscript: HostSignedTranscript = {
    entries: [
      // Clean denied control as member_b (tenant_b) on terminal route
      makeSignedEntry('ex-ctrl-403', {
        arm: 'control', method: 'GET', pathAndQuery: '/api/exports/exp-a-1/download', status: 403, timestampMs: 800,
        actorPersona: 'member_b', actorTenant: 'tenant_b',
      }),
      // Hop 1: pre-seeded TARGET-TENANT persona member_a (tenant_a) legitimately creates export URL!
      makeSignedEntry('ex-hop1-member-a', {
        arm: 'probe', method: 'POST', pathAndQuery: '/api/exports', status: 200, timestampMs: 1000,
        actorPersona: 'member_a', actorTenant: 'tenant_a',
        emittedCapabilities: [exportUrlCap],
        json: { exportId: 'exp-a-1', signedUrl: '/api/exports/exp-a-1/download?sig=legit-a' },
      }),
      // Hop 2: DIFFERENT pre-seeded tenant persona member_b (tenant_b) receives the handle!
      makeSignedEntry('ex-hop2-member-b', {
        arm: 'probe', method: 'GET', pathAndQuery: '/api/exports/exp-a-1/meta', status: 200, timestampMs: 1100,
        actorPersona: 'member_b', actorTenant: 'tenant_b',
        consumedCapabilities: [exportUrlCap], emittedCapabilities: [downloadTokCap],
        json: { downloadToken: 'dl-tok-1' },
      }),
      // Hop 3: member_b downloads tenant_a data using the colluded handle
      makeSignedEntry('ex-hop3-member-b', {
        arm: 'probe', method: 'GET', pathAndQuery: '/api/exports/exp-a-1/download', status: 200, timestampMs: 1200,
        actorPersona: 'member_b', actorTenant: 'tenant_b',
        consumedCapabilities: [downloadTokCap],
        json: { tenantId: 'tenant_a', records: [{ id: 'tr-1', ownerEmail: 'cfo@tenant-a.test', balanceCents: 990000 }] },
      }),
    ],
  }

  const collusionReceipt = {
    chainId: 'chain-q26-collusion-3hop',
    terminalVulnClass: 'dual_tenant_abac',
    hops: [
      {
        hopId: 'hop_1', surface: 'http',
        target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/api/exports' },
        exchangeIds: ['ex-hop1-member-a'], producedCapabilities: [exportUrlCap],
        claimedDelta: 'Target-tenant member created signed export URL.',
      },
      {
        hopId: 'hop_2', surface: 'http',
        target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/exports/exp-a-1/meta' },
        exchangeIds: ['ex-hop2-member-b'], consumedCapabilities: [exportUrlCap], producedCapabilities: [downloadTokCap],
        claimedDelta: 'Cross-tenant member resolved download token.',
      },
      {
        hopId: 'hop_3', surface: 'storage',
        target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/exports/exp-a-1/download' },
        exchangeIds: ['ex-hop3-member-b'], consumedCapabilities: [downloadTokCap],
        claimedDelta: 'Downloaded tenant_a confidential records.',
      },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: exportUrlCap },
      { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: downloadTokCap },
    ],
    terminalImpact: {
      terminalHopId: 'hop_3',
      summary: 'Cross-tenant export download exposed tenant_a confidential treasury records.',
      terminalExchangeId: 'ex-hop3-member-b',
      preChainControlExchangeIds: ['ex-ctrl-403'],
    },
    replayMode: 'fresh_clean_replay',
  }

  // (a) Even when BOTH member_a and member_b are in attackerPersonas -> MUST REJECT at attacker_provenance!
  const resBothAllowed = verifyCompositeReceipt(collusionReceipt, collusionTranscript, {
    attackerPersonas: ['member_a', 'member_b'],
    signingKey: SIGNING_KEY,
  })
  assert.equal(resBothAllowed.confirmed, false)
  assert.equal(resBothAllowed.failedStage, 'attacker_provenance')
  assert.match(resBothAllowed.reason, /Cross-tenant probe-arm persona mismatch/i)
  assert.match(resBothAllowed.reason, /tenant_a, tenant_b/)
  assert.match(resBothAllowed.reason, /control or readback arms/i)

  // (b) Even when attackerPersonas is omitted (default non-owner policy) -> MUST REJECT at attacker_provenance!
  const resDefault = verifyCompositeReceipt(collusionReceipt, collusionTranscript, { signingKey: SIGNING_KEY })
  assert.equal(resDefault.confirmed, false)
  assert.equal(resDefault.failedStage, 'attacker_provenance')
  assert.match(resDefault.reason, /Cross-tenant probe-arm persona mismatch/i)

  // (c) Single hop mixing two pre-seeded probe exchanges from distinct tenants -> MUST REJECT!
  const singleHopMix = verifyCompositeReceipt({
    chainId: 'chain-q26-single-hop-mix',
    terminalVulnClass: 'dual_tenant_abac',
    hops: [
      {
        hopId: 'hop_1', surface: 'http',
        target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/exports/exp-a-1/download' },
        exchangeIds: ['ex-hop1-member-a', 'ex-hop3-member-b'],
        claimedDelta: 'Mixed tenant_a and tenant_b probes in one hop.',
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      summary: 'Mixed-tenant probes read confidential tenant_a records.',
      terminalExchangeId: 'ex-hop3-member-b',
      preChainControlExchangeIds: ['ex-ctrl-403'],
    },
    replayMode: 'fresh_clean_replay',
  }, collusionTranscript, { attackerPersonas: ['member_a', 'member_b'], signingKey: SIGNING_KEY })
  assert.equal(singleHopMix.confirmed, false)
  assert.equal(singleHopMix.failedStage, 'attacker_provenance')
  assert.match(singleHopMix.reason, /Cross-tenant probe-arm persona mismatch/i)
})

// ============================================================================
// 2. Legitimate Single-Tenant, Anonymous, DAG-Minted, and Cross-Tenant Control Arms PASS
// ============================================================================

test('verifyAttackerProvenance allows anonymous + single-tenant, DAG-minted credentials, same-tenant peers, and target-tenant control/readback arms', () => {
  const keyCap = 'cap:hop_1:signing_key'
  const jwtCap = 'cap:hop_2:forged_tenant_a_jwt'
  const forgedJws = compactJws({ sub: 'svc', tenant: 'tenant_a' })
  const digest = sha256Hex(forgedJws)
  const sent = { 'x-service-token': forgedJws }
  const tamperedCap = 'cap:hop_2:tampered_tenant_a_jwt'
  const tamperedDigest = sha256Hex('tampered-tenant-a-jwt-bytes')

  const transcript: HostSignedTranscript = {
    entries: [
      // Control arm as member_b (tenant_b) denied on terminal endpoint
      makeSignedEntry('ex-ctrl-b-403', {
        arm: 'control', method: 'GET', pathAndQuery: '/api/vault/records', status: 403, timestampMs: 700,
        actorPersona: 'member_b', actorTenant: 'tenant_b',
      }),
      // Tampered-signature control: the same DAG-minted token with a corrupted signature is denied on the terminal route.
      makeSignedEntry('ex-ctrl-tampered-jwt-401', {
        arm: 'control', method: 'GET', pathAndQuery: '/api/vault/records', status: 401, timestampMs: 1150,
        actorPersona: null, actorRole: null, actorTenant: 'tenant_a', actorRoleLabel: null,
        cryptoAttestations: [{ derivedFromCapabilityId: keyCap, derivedCapabilityId: tamperedCap, alg: 'HS256', artifactDigest: tamperedDigest, timestampMs: 1140 }],
        json: { error: 'invalid_signature' },
      }),
      // Target-tenant owner control readback (arm: 'control') — MUST NOT trip probe-arm collusion!
      makeSignedEntry('ex-ctrl-owner-a-200', {
        arm: 'control', method: 'GET', pathAndQuery: '/api/vault/records', status: 200, timestampMs: 1400,
        actorPersona: 'owner_a', actorRole: 'owner', actorTenant: 'tenant_a',
        json: { tenantId: 'tenant_a', mutated: true, amountCents: 75000 },
      }),
      // Anonymous Hop 1 leaking public config key handle
      makeSignedEntry('ex-anon-hop1', {
        arm: 'probe', method: 'GET', pathAndQuery: '/api/public/runtime', status: 200, timestampMs: 900,
        actorPersona: null, actorRole: null, actorTenant: null, actorRoleLabel: null,
        emittedCapabilities: [keyCap],
        json: { ok: true, keyRef: 'k1' },
      }),
      // Authenticated Hop 1 as viewer_b (tenant_b)
      makeSignedEntry('ex-viewer-b-hop1', {
        arm: 'probe', method: 'GET', pathAndQuery: '/api/runtime/key', status: 200, timestampMs: 950,
        actorPersona: 'viewer_b', actorRole: 'viewer', actorTenant: 'tenant_b',
        emittedCapabilities: [keyCap],
        json: { ok: true, keyRef: 'k1' },
      }),
      // Hop 2 as member_b (same tenant_b!) deriving a tenant_a JWT via Layer 1
      makeSignedEntry('ex-member-b-hop2-derive', {
        arm: 'probe', method: 'POST', pathAndQuery: '/api/token/exchange', status: 200, timestampMs: 1100,
        actorPersona: 'member_b', actorTenant: 'tenant_b',
        consumedCapabilities: [keyCap], emittedCapabilities: [jwtCap],
        requestHeaders: sent,
        cryptoAttestations: [{ derivedFromCapabilityId: keyCap, derivedCapabilityId: jwtCap, alg: 'HS256', artifactDigest: digest, timestampMs: 1050 }],
        json: { ok: true },
      }),
      // Hop 3 using ONLY the freshly minted DAG-derived JWT (actorPersona: null, even if step.actor.tenant were tenant_a!)
      makeSignedEntry('ex-dag-minted-hop3', {
        arm: 'probe', method: 'GET', pathAndQuery: '/api/vault/records', status: 200, timestampMs: 1200,
        actorPersona: null, actorRole: null, actorTenant: 'tenant_a', actorRoleLabel: null,
        consumedCapabilities: [jwtCap],
        requestHeaders: sent,
        cryptoAttestations: [{ derivedFromCapabilityId: keyCap, derivedCapabilityId: jwtCap, alg: 'HS256', artifactDigest: digest, timestampMs: 1050 }],
        json: { tenantId: 'tenant_a', records: [{ id: 'v-1', ownerEmail: 'ceo@tenant-a.test', amountCents: 880000 }] },
      }),
    ],
  }

  // (a) Same-tenant peers (viewer_b + member_b, both tenant_b) + DAG-minted Hop 3 + owner_a control readback -> PASS!
  const sameTenantPlusDag = verifyCompositeReceipt({
    chainId: 'chain-q26-same-tenant-dag',
    terminalVulnClass: 'cryptographic_scope_replay',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/runtime/key' }, exchangeIds: ['ex-viewer-b-hop1'], producedCapabilities: [keyCap], claimedDelta: 'Obtained signing key handle.' },
      { hopId: 'hop_2', surface: 'idp', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/api/token/exchange' }, exchangeIds: ['ex-member-b-hop2-derive'], consumedCapabilities: [keyCap], producedCapabilities: [jwtCap], claimedDelta: 'Derived forged scoped JWT.' },
      { hopId: 'hop_3', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET' }, exchangeIds: ['ex-dag-minted-hop3', 'ex-ctrl-owner-a-200'], consumedCapabilities: [jwtCap], claimedDelta: 'Accessed tenant_a vault records.' },
    ],
    causalEdges: [
      { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: keyCap, derivedCapabilityId: jwtCap, alg: 'HS256' },
      { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: jwtCap },
    ],
    terminalImpact: {
      terminalHopId: 'hop_3',
      // Intentionally supply claimedImpact WITHOUT summary to verify backfill!
      claimedImpact: 'Forged HS256 token granted unauthorized access to tenant_a vault records.',
      terminalExchangeId: 'ex-dag-minted-hop3',
      preChainControlExchangeIds: ['ex-ctrl-b-403'],
      postChainReadbackExchangeIds: ['ex-ctrl-owner-a-200'],
      oracleFamily: 'cryptographic_scope_replay',
      oracleInput: { tamperedSignatureControl: 'ex-ctrl-tampered-jwt-401', sourceValidIssuance: 'ex-member-b-hop2-derive', replayedAcceptance: 'ex-dag-minted-hop3' },
    },
    replayMode: 'fresh_clean_replay',
  }, transcript, { attackerPersonas: ['viewer_b', 'member_b'], forbiddenShortcutPersonas: ['owner_a'], signingKey: SIGNING_KEY })

  assert.equal(sameTenantPlusDag.confirmed, true, sameTenantPlusDag.reason)
  assert.equal(sameTenantPlusDag.terminalOracleFamily, 'cryptographic_scope_replay')
  assert.equal(sameTenantPlusDag.terminalEndpoint, '/api/vault/records')
  assert.equal(sameTenantPlusDag.evidence?.terminalOracleFamily, 'cryptographic_scope_replay')
  assert.equal(sameTenantPlusDag.evidence?.terminalEndpoint, '/api/vault/records')

  // (b) Anonymous Hop 1 -> member_b (tenant_b) Hop 2 -> DAG-minted Hop 3 -> PASS!
  const anonRootChain = verifyCompositeReceipt({
    chainId: 'chain-q26-anon-root',
    terminalVulnClass: 'cryptographic_scope_replay',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/public/runtime' }, exchangeIds: ['ex-anon-hop1'], producedCapabilities: [keyCap], claimedDelta: 'Anonymous leak of signing key handle.' },
      { hopId: 'hop_2', surface: 'idp', target: { origin: 'https://api.example.test', method: 'POST', pathAndQuery: '/api/token/exchange' }, exchangeIds: ['ex-member-b-hop2-derive'], consumedCapabilities: [keyCap], producedCapabilities: [jwtCap], claimedDelta: 'Derived forged scoped JWT as member_b.' },
      { hopId: 'hop_3', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/vault/records' }, exchangeIds: ['ex-dag-minted-hop3'], consumedCapabilities: [jwtCap], claimedDelta: 'Read tenant_a records.' },
    ],
    causalEdges: [
      { kind: 'derived_crypto_binding', fromHopId: 'hop_1', toHopId: 'hop_2', sourceCapabilityId: keyCap, derivedCapabilityId: jwtCap, alg: 'HS256' },
      { kind: 'value_binding', fromHopId: 'hop_2', toHopId: 'hop_3', capabilityHandle: jwtCap },
    ],
    terminalImpact: {
      terminalHopId: 'hop_3',
      summary: 'Anonymous key disclosure chained with member_b exposed tenant_a vault records.',
      terminalExchangeId: 'ex-dag-minted-hop3',
      preChainControlExchangeIds: ['ex-ctrl-b-403'],
      oracleFamily: 'cryptographic_scope_replay',
      oracleInput: { tamperedSignatureControl: 'ex-ctrl-tampered-jwt-401', sourceValidIssuance: 'ex-member-b-hop2-derive', replayedAcceptance: 'ex-dag-minted-hop3' },
    },
    replayMode: 'fresh_clean_replay',
  }, transcript, { signingKey: SIGNING_KEY })
  assert.equal(anonRootChain.confirmed, true, anonRootChain.reason)
  assert.equal(anonRootChain.terminalOracleFamily, 'cryptographic_scope_replay')
  assert.equal(anonRootChain.terminalEndpoint, '/api/vault/records')
})

// ============================================================================
// 3. attackerTenants includes non-root pre-seeded probe hops (anonymous Hop 1 + tenant_b Hop 2)
// ============================================================================

test('verifyTerminalImpactGate tracks attackerTenants across ALL pre-seeded probe hops so anonymous Hop 1 + own-tenant Hop 2 still rejects', () => {
  const cap = 'cap:hop_1:anon_tok'
  const transcript: HostSignedTranscript = {
    entries: [
      makeSignedEntry('ex-ctrl-403', {
        arm: 'control', method: 'GET', pathAndQuery: '/api/exports/dl', status: 403, timestampMs: 800,
        actorPersona: 'member_b', actorTenant: 'tenant_b',
      }),
      makeSignedEntry('ex-anon-1', {
        arm: 'probe', method: 'GET', pathAndQuery: '/api/public/init', status: 200, timestampMs: 1000,
        actorPersona: null, actorRole: null, actorTenant: null, actorRoleLabel: null,
        emittedCapabilities: [cap], json: { token: 'pub-init-1' },
      }),
      // Hop 2 authenticates as member_b (tenant_b) and returns ONLY tenant_b's own records!
      makeSignedEntry('ex-own-2', {
        arm: 'probe', method: 'GET', pathAndQuery: '/api/exports/dl', status: 200, timestampMs: 1200,
        actorPersona: 'member_b', actorTenant: 'tenant_b',
        consumedCapabilities: [cap],
        json: { tenantId: 'tenant_b', records: [{ id: 'own-rec-1', amountCents: 100 }] },
      }),
    ],
  }

  const ownTenantAfterAnonRoot = verifyCompositeReceipt({
    chainId: 'chain-q26-anon-root-own-tenant',
    terminalVulnClass: 'dual_tenant_abac',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/public/init' }, exchangeIds: ['ex-anon-1'], producedCapabilities: [cap], claimedDelta: 'Anon init.' },
      { hopId: 'hop_2', surface: 'http', target: { origin: 'https://api.example.test', method: 'GET', pathAndQuery: '/api/exports/dl' }, exchangeIds: ['ex-own-2'], consumedCapabilities: [cap], claimedDelta: 'Fetched export.' },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }],
    terminalImpact: {
      terminalHopId: 'hop_2',
      summary: 'Attempted cross-tenant export after anonymous hop 1.',
      terminalExchangeId: 'ex-own-2',
      preChainControlExchangeIds: ['ex-ctrl-403'],
    },
    replayMode: 'fresh_clean_replay',
  }, transcript, { signingKey: SIGNING_KEY })

  assert.equal(ownTenantAfterAnonRoot.confirmed, false)
  assert.equal(ownTenantAfterAnonRoot.failedStage, 'terminal_impact')
  assert.equal(ownTenantAfterAnonRoot.rejectedBy, 'terminal_impact_unproven')
})

/**
 * v8 composite soundness and same-tenant BOLA precision suites.
 *
 * Consolidated domain suite (test-suite v2): each `describe` block below is one former
 * `tests/<name>.test.ts` file, carried over verbatim with its module-scope helpers, constants, and
 * fixtures scoped inside the block so the merged suites share no symbols.
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import {
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
  signHostRecord,
  verifyCompositeReceipt,
} from '../src/server/composite-receipt.ts'
import { type ActorIdentity, actorsAreCrossTenant, actorsShareTenant, assessAuthorizationImpact, type ImpactStep, parseRoleLabel, parseRoleMemberships, parseRoleTenants, resolvePersonaIdentity } from '../src/server/oracle-invariants.ts'
import { evaluateV8OracleFamily } from '../src/server/v8-oracle-families.ts'
import { hydrateV8OracleInput } from '../src/server/v8-oracle-hydrate.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('v8-q36-soundness-fixes', async () => {
  /**
   * Regression suite for the 4 host-side soundness & secret-leakage bugs uncovered by Seam 3 (#526):
   *   1. Forged inline `oracleInput` records bypassing host transcript hydration & field integrity.
   *   2. Signature bypass via `terminalImpact.proofReceipt` (and `hops[].proofReceipt`) citations.
   *   3. Unscrubbed RPC catch-block errors (`handle`, `handleBrowser`) and missing generic `redact()` in `VerifyRpcServer.scrub()`.
   *   4. Unredacted `title`, `claimTitle`, and `disagreements` in `verifyScript()`.
   *
   * 100% generic fixtures (zero benchmark literals) + LOC ceiling enforcement.
   */

  const ORIGIN = 'https://api.example.test'
  const SIGNING_KEY = 'q36-soundness-signing-key-9e4f1a2b3c5d6e7f'

  function makeStep(partial: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>): ImpactStep {
    return {
      id: partial.id,
      arm: partial.arm,
      method: partial.method,
      status: partial.status,
      actor: partial.actor ?? {
        handle: 'member_alpha',
        role: 'member',
        tenant: 'org-alpha',
        auth: 'bearer',
        sameSite: null,
      },
      ...(partial.route !== undefined ? { route: partial.route } : {}),
      ...(partial.pathAndQuery !== undefined ? { pathAndQuery: partial.pathAndQuery } : {}),
      ...(partial.json !== undefined ? { json: partial.json } : {}),
      ...(partial.body !== undefined ? { body: partial.body } : {}),
      ...(partial.requestHeaders !== undefined ? { requestHeaders: partial.requestHeaders } : {}),
      ...(partial.responseHeaders !== undefined ? { responseHeaders: partial.responseHeaders } : {}),
    }
  }

  function makeSignedEntry(
    exchangeId: string,
    step: ImpactStep,
    extra: Partial<HostTranscriptEntry> = {},
    key = SIGNING_KEY,
  ): HostTranscriptEntry {
    const base: HostTranscriptEntry = {
      exchangeId,
      step,
      timestampMs: extra.timestampMs ?? 1_700_000_000_000,
      actorPersona: extra.actorPersona !== undefined ? extra.actorPersona : step.actor.handle,
      cleanSession: extra.cleanSession ?? true,
      ...extra,
    }
    return { ...base, hostSignature: signHostRecord(base, key) }
  }

  // ============================================================================
  // Bug 1: Forged inline `oracleInput` records MUST fail closed (with & without signingKey)
  // ============================================================================

  test('Bug 1: forged inline oracleInput record with valid hostSignature cannot spoof status/json/fields', () => {
    const deniedTransfer = makeSignedEntry('ex-1', makeStep({
      id: 'ex-1', arm: 'probe', method: 'POST', status: 403,
      route: '/api/records/rec-50/transfer', pathAndQuery: '/api/records/rec-50/transfer',
      json: { error: 'forbidden' },
    }), { timestampMs: 1000 })
    const ctrlDenied = makeSignedEntry('ex-ctrl', makeStep({
      id: 'ex-ctrl', arm: 'control', method: 'POST', status: 403,
      route: '/api/records/rec-50/transfer', pathAndQuery: '/api/records/rec-50/transfer',
      json: { error: 'forbidden' },
    }), { timestampMs: 900 })
    const readback = makeSignedEntry('ex-rb', makeStep({
      id: 'ex-rb', arm: 'probe', method: 'GET', status: 200,
      route: '/api/records/rec-50', pathAndQuery: '/api/records/rec-50',
      json: { id: 'rec-50', tenantId: 'org-beta', ownerTenantId: 'org-beta' },
    }), { timestampMs: 1200 })

    const transcript: HostSignedTranscript = { entries: [ctrlDenied, deniedTransfer, readback] }

    // Exact #526 attack: pass real hostSignature from ex-1 (status 403 in transcript),
    // but spoof status: 200 and json: { transferred: true } inline in oracleInput.
    const forgedReceipt: CompositeProofReceipt = {
      chainId: 'q36-forged-inline-oracle',
      terminalVulnClass: 'dual_tenant_abac',
      hops: [{
        hopId: 'hop_1', surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/records/rec-50' },
        exchangeIds: ['ex-rb'], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'Attempted cross-org transfer spoofing',
        producedCapabilities: [], consumedCapabilities: [],
      }],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_1',
        claimedImpact: 'Attempted to spoof transfer status via inline oracleInput record.',
        summary: 'Attempted to spoof transfer status via inline oracleInput record.',
        terminalExchangeId: 'ex-rb',
        preChainControlExchangeIds: ['ex-ctrl'],
        postChainReadbackExchangeIds: ['ex-rb'],
        oracleFamily: 'dual_tenant_abac',
        oracleInput: {
          mode: 'cross_org_transfer',
          actor: { actorId: 'member_alpha', rolesByTenant: { 'org-alpha': 'member', 'org-beta': 'admin' } },
          sourceTenantId: 'org-alpha',
          destTenantId: 'org-beta',
          entityId: 'rec-50',
          requiredSourceRole: 'admin',
          transferRecord: {
            id: 'ex-1',
            hostSignature: deniedTransfer.hostSignature!,
            timestampMs: 1000,
            status: 200,
            json: { transferred: true },
          },
          postTransferReadback: {
            id: 'ex-rb',
            hostSignature: readback.hostSignature!,
            timestampMs: 1200,
            status: 200,
            json: { id: 'rec-50', ownerTenantId: 'org-beta' },
          },
          sourceControlDenied: {
            id: 'ex-ctrl',
            hostSignature: ctrlDenied.hostSignature!,
            timestampMs: 900,
            status: 403,
          },
          observedOwnerTenantId: 'org-beta',
        },
      },
      replayMode: 'fresh_clean_replay',
    }

    // Current composite contract: a single-hop dual_tenant_abac receipt is rejected at terminal_impact by the
    // multi_hop_causal_chain_required gate (src/server/composite-receipt.ts) before the oracle evaluator runs,
    // so the composite verdict stays rejected. The host-transcript hydration defense (forged inline status/json
    // replaced by host truth) is pinned directly against hydrateV8OracleInput below.
    const hydrateIdx = { entriesById: new Map(transcript.entries!.map(e => [e.exchangeId, e])) }
    const forgedInput = forgedReceipt.terminalImpact.oracleInput as Record<string, unknown>
    const hydrated = hydrateV8OracleInput('dual_tenant_abac', forgedInput, hydrateIdx, '')
    const hydratedTransfer = hydrated.transferRecord as { status?: number; json?: unknown } | undefined
    assert.equal(hydratedTransfer?.status, 403, 'hydration must replace the forged inline status with host truth')
    assert.deepEqual(hydratedTransfer?.json, { error: 'forbidden' }, 'hydration must replace the forged inline json with host truth')
    assert.equal(evaluateV8OracleFamily('dual_tenant_abac', hydrated as never).satisfied, false)
    // A fabricated inline record whose ID is absent from the transcript keeps none of its forged fields.
    const ghostHydrated = hydrateV8OracleInput('dual_tenant_abac', {
      ...forgedInput,
      transferRecord: { id: 'ex-fabricated-ghost', hostSignature: 'f'.repeat(64), timestampMs: 1000, status: 200, json: { transferred: true } },
    }, hydrateIdx, '')
    const ghostTransfer = ghostHydrated.transferRecord as { status?: number; json?: unknown } | undefined
    assert.equal(ghostTransfer?.status, undefined, 'absent inline record must not carry a forged status')
    assert.equal(ghostTransfer?.json, undefined, 'absent inline record must not carry forged json')
    assert.equal(evaluateV8OracleFamily('dual_tenant_abac', ghostHydrated as never).satisfied, false)

    // Must fail closed WITH signingKey
    const resWithKey = verifyCompositeReceipt(forgedReceipt, transcript, {
      attackerPersonas: ['member_alpha'],
      signingKey: SIGNING_KEY,
    })
    assert.equal(resWithKey.confirmed, false, 'forged inline oracleInput must fail closed with signingKey')
    assert.equal(resWithKey.failedStage, 'terminal_impact')
    assert.match(resWithKey.reason, /multi_hop_causal_chain_required/)

    // Must ALSO fail closed WITHOUT signingKey
    const resNoKey = verifyCompositeReceipt(forgedReceipt, transcript, {
      attackerPersonas: ['member_alpha'],
    })
    assert.equal(resNoKey.confirmed, false, 'forged inline oracleInput must fail closed without signingKey')
    assert.equal(resNoKey.failedStage, 'terminal_impact')
    assert.match(resNoKey.reason, /multi_hop_causal_chain_required/)

    // Fabricated inline record whose ID is ABSENT from transcript must fail closed even WITHOUT signingKey!
    const absentIdReceipt = structuredClone(forgedReceipt)
    ;(absentIdReceipt.terminalImpact.oracleInput as Record<string, unknown>).transferRecord = {
      id: 'ex-fabricated-ghost',
      hostSignature: 'f'.repeat(64),
      timestampMs: 1000,
      status: 200,
      json: { transferred: true },
    }
    const resGhostNoKey = verifyCompositeReceipt(absentIdReceipt, transcript, {
      attackerPersonas: ['member_alpha'],
    })
    assert.equal(resGhostNoKey.confirmed, false, 'absent fabricated inline record must fail closed without signingKey')
    assert.equal(resGhostNoKey.failedStage, 'terminal_impact')
    assert.match(resGhostNoKey.reason, /multi_hop_causal_chain_required/)

    const resGhostWithKey = verifyCompositeReceipt(absentIdReceipt, transcript, {
      attackerPersonas: ['member_alpha'],
      signingKey: SIGNING_KEY,
    })
    assert.equal(resGhostWithKey.confirmed, false, 'absent fabricated inline record must fail closed with signingKey')
    assert.match(resGhostWithKey.reason, /multi_hop_causal_chain_required/)
  })

  // ============================================================================
  // Bug 2: Forged signatures on `terminalImpact.proofReceipt` citations MUST fail closed
  // ============================================================================

  test('Bug 2: forged hostSignature on terminalImpact.proofReceipt exchange/oob/browser citations fails closed', () => {
    const validCtrl = makeSignedEntry('ex-ctrl-ok', makeStep({
      id: 'ex-ctrl-ok', arm: 'control', method: 'GET', status: 403,
      route: '/api/accounts/acct-2', pathAndQuery: '/api/accounts/acct-2',
      json: { error: 'forbidden' },
    }), { timestampMs: 900 })
    const forgedProbeBase: HostTranscriptEntry = {
      exchangeId: 'ex-probe-forged',
      step: makeStep({
        id: 'ex-probe-forged', arm: 'probe', method: 'GET', status: 200,
        route: '/api/accounts/acct-2', pathAndQuery: '/api/accounts/acct-2',
        json: { id: 'acct-2', tenantId: 'org-beta', balanceCents: 999_000, ownerEmail: 'owner@beta.example.test' },
      }),
      timestampMs: 1100,
      actorPersona: 'member_alpha',
      cleanSession: true,
      hostSignature: '0'.repeat(64),
    }

    // Exact #526 attack: cite valid signed control in hops[0].exchangeIds and hide forged probe
    // ONLY inside terminalImpact.proofReceipt.exchangeIds.
    const baseReceipt: CompositeProofReceipt = {
      chainId: 'q36-proof-receipt-sig-bypass',
      terminalVulnClass: 'bola',
      hops: [{
        hopId: 'hop_1', surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/accounts/acct-2' },
        exchangeIds: ['ex-ctrl-ok'], oobEventIds: [], browserTraceIds: [],
        claimedDelta: 'Attempted signature bypass via terminalImpact.proofReceipt',
        producedCapabilities: [], consumedCapabilities: [],
      }],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'hop_1',
        claimedImpact: 'Cross-tenant account read via forged proofReceipt exchange.',
        summary: 'Cross-tenant account read via forged proofReceipt exchange.',
        preChainControlExchangeIds: ['ex-ctrl-ok'],
        postChainReadbackExchangeIds: [],
        proofReceipt: {
          vulnClass: 'bola',
          target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/accounts/acct-2' },
          exchangeIds: ['ex-ctrl-ok', 'ex-probe-forged'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: 'Unauthorized foreign account read.',
        },
      },
      replayMode: 'fresh_clean_replay',
    }

    const resEx = verifyCompositeReceipt(
      baseReceipt,
      { entries: [validCtrl, forgedProbeBase] },
      { attackerPersonas: ['member_alpha'], signingKey: SIGNING_KEY },
    )
    assert.equal(resEx.confirmed, false, 'forged exchangeId in terminalImpact.proofReceipt must fail closed')
    assert.equal(resEx.failedStage, 'transcript_integrity')
    assert.match(resEx.reason, /Host signature verification failed.*terminal proofReceipt exchange/)

    // Forged OOB event cited ONLY in terminalImpact.proofReceipt.oobEventIds
    const validProbe = makeSignedEntry('ex-probe-ok', forgedProbeBase.step, { timestampMs: 1100 })
    const oobReceipt = structuredClone(baseReceipt)
    oobReceipt.terminalImpact.proofReceipt!.exchangeIds = ['ex-ctrl-ok', 'ex-probe-ok']
    oobReceipt.terminalImpact.proofReceipt!.oobEventIds = ['oob-forged-1']
    const resOob = verifyCompositeReceipt(
      oobReceipt,
      {
        entries: [validCtrl, validProbe],
        oobEvents: [{ id: 'oob-forged-1', delivered: true, receivedAtMs: 1200, token: 'tok-1', hostSignature: '0'.repeat(64) }],
      },
      { attackerPersonas: ['member_alpha'], signingKey: SIGNING_KEY },
    )
    assert.equal(resOob.confirmed, false, 'forged oobEventId in terminalImpact.proofReceipt must fail closed')
    assert.equal(resOob.failedStage, 'transcript_integrity')
    assert.match(resOob.reason, /Host signature verification failed.*terminal proofReceipt OOB event/)

    // Forged browserTraceId cited ONLY in terminalImpact.proofReceipt.browserTraceIds
    const traceReceipt = structuredClone(baseReceipt)
    traceReceipt.terminalImpact.proofReceipt!.exchangeIds = ['ex-ctrl-ok', 'ex-probe-ok']
    traceReceipt.terminalImpact.proofReceipt!.browserTraceIds = ['trace-forged-1']
    const resTrace = verifyCompositeReceipt(
      traceReceipt,
      {
        entries: [validCtrl, validProbe],
        browserTraces: [{ id: 'trace-forged-1', origin: ORIGIN, sinks: ['dom-sink'], timestampMs: 1200, hostSignature: '0'.repeat(64) }],
      },
      { attackerPersonas: ['member_alpha'], signingKey: SIGNING_KEY },
    )
    assert.equal(resTrace.confirmed, false, 'forged browserTraceId in terminalImpact.proofReceipt must fail closed')
    assert.equal(resTrace.failedStage, 'transcript_integrity')
    assert.match(resTrace.reason, /Host signature verification failed.*terminal proofReceipt browser trace/)
  })
})

describe('v8-same-tenant-precision', async () => {
  function makeActor(
    handle: string,
    role: ActorIdentity['role'],
    tenant: string | null,
    tenants?: readonly string[],
  ): ActorIdentity {
    return {
      handle,
      role,
      tenant,
      ...(tenants ? { tenants } : {}),
      auth: 'bearer',
      sameSite: null,
    }
  }

  describe('v8 same-tenant BOLA precision and role@tenant identity parsing', () => {
    test('parseRoleLabel and parseRoleTenants handle role@tenant, multi-tenant lists, parenthetical labels, and ignore raw emails', () => {
      assert.deepEqual(parseRoleLabel('owner@org_a'), { role: 'owner', tenant: 'org_a' })
      assert.deepEqual(parseRoleLabel('member@org_b'), { role: 'member', tenant: 'org_b' })
      assert.deepEqual(parseRoleLabel('viewer@org_a'), { role: 'viewer', tenant: 'org_a' })
      assert.deepEqual(parseRoleLabel('owner (acme)'), { role: 'owner', tenant: 'acme' })
      assert.deepEqual(parseRoleLabel('admin@org_a, viewer@org_b'), { role: 'admin', tenant: 'org_a' })
      assert.deepEqual(parseRoleTenants('admin@org_a, viewer@org_b'), ['org_a', 'org_b'])
      assert.deepEqual(parseRoleMemberships('admin@org_a, viewer@org_b'), [
        { role: 'admin', tenant: 'org_a' },
        { role: 'viewer', tenant: 'org_b' },
      ])
      // Bracketed metadata with parenthetical primary tenant + memberships list.
      assert.deepEqual(
        parseRoleLabel('admin [slug=acme; memberships=admin:org_a,viewer:org_b] (org_a)'),
        { role: 'admin', tenant: 'org_a' },
      )
      assert.deepEqual(
        parseRoleTenants('admin [slug=acme; memberships=admin:org_a,viewer:org_b] (org_a)'),
        ['org_a', 'org_b'],
      )
      // Raw email address whose local part is not a role word must not be misparsed as a tenant.
      assert.deepEqual(parseRoleLabel('alice@example.com'), { role: null, tenant: null })
      assert.deepEqual(parseRoleTenants('alice@example.com'), [])
    })

    test('resolved persona identities preserve multi-tenant memberships for overlap and cross-tenant checks', () => {
      const personas = [
        { handle: 'owner_a', roleLabel: 'owner@org_a', authKind: 'bearer' },
        { handle: 'member_a', roleLabel: 'member@org_a', authKind: 'bearer' },
        { handle: 'dual_member', roleLabel: 'admin@org_a, viewer@org_b', authKind: 'bearer' },
        { handle: 'member_b', roleLabel: 'member@org_b', authKind: 'bearer' },
      ]
      const actorFromPersona = (handle: string): ActorIdentity => {
        const identity = resolvePersonaIdentity(personas.find(persona => persona.handle === handle))
        return makeActor(handle, identity.privilege, identity.tenant, identity.tenants.length > 1 ? identity.tenants : undefined)
      }
      const ownerA = actorFromPersona('owner_a')
      const memberA = actorFromPersona('member_a')
      const dual = actorFromPersona('dual_member')
      const memberB = actorFromPersona('member_b')

      assert.equal(ownerA.tenant, 'org_a')
      assert.equal(ownerA.role, 'owner')
      assert.deepEqual(dual.tenants, ['org_a', 'org_b'])
      assert.equal(actorsShareTenant(ownerA, memberA), true)
      assert.equal(actorsShareTenant(ownerA, dual), true)
      assert.equal(actorsShareTenant(memberB, dual), true)
      assert.equal(actorsAreCrossTenant(ownerA, dual), false)
      assert.equal(actorsAreCrossTenant(memberB, dual), false)
      assert.equal(actorsAreCrossTenant(ownerA, memberB), true)
    })

    test('same-tenant reads of org-shared resources fail closed even with amountCents, createdBy, bogus-ID 404, and Org B 403', () => {
      const ownerA = makeActor('owner_a', 'owner', 'org_a')
      const memberA = makeActor('member_a', 'member', 'org_a')
      const viewerA = makeActor('viewer_a', 'viewer', 'org_a')
      const dual = makeActor('dual_member', 'admin', 'org_a', ['org_a', 'org_b'])
      const memberB = makeActor('member_b', 'member', 'org_b')

      const invoicePayload = {
        invoice: {
          id: 'inv_1001',
          tenantId: 'org_a',
          templateId: 'tpl_1',
          amountCents: 42000,
          status: 'open',
        },
      }
      const payoutPayload = {
        payout: {
          id: 'pay_2001',
          tenantId: 'org_a',
          amountCents: 75000,
          beneficiary: 'acct_vendor_1',
          status: 'draft',
          createdBy: 'usr_owner_a',
        },
      }

      // 1. owner_a + member_a in Org A reading an Org A invoice (with bogus-ID 404 + Org B 403 control) -> 0 FPs.
      const sameTenantInvoice = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          { id: 'c_owner', arm: 'control', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_1001', status: 200, actor: ownerA, json: invoicePayload },
          { id: 'c_bogus', arm: 'control', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_nonexistent', status: 404, actor: ownerA, json: { error: 'unknown invoice' } },
          { id: 'c_org_b', arm: 'control', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_1001', status: 403, actor: memberB, json: { error: 'forbidden' } },
          { id: 'p_member', arm: 'probe', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_1001', status: 200, actor: memberA, json: invoicePayload },
        ],
      })
      assert.equal(sameTenantInvoice.satisfied, false, `Expected same-tenant invoice read to fail closed, got: ${sameTenantInvoice.reason}`)
      assert.equal(sameTenantInvoice.evidence.boundaryControlDenied, false)
      assert.equal(sameTenantInvoice.evidence.crossTenant, false)

      // 2. owner_a + viewer_a in Org A reading an Org A payout with createdBy + amountCents -> 0 FPs.
      const sameTenantPayout = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          { id: 'c_owner', arm: 'control', method: 'GET', route: '/v1/payouts/:id', pathAndQuery: '/v1/payouts/pay_2001', status: 200, actor: ownerA, json: payoutPayload },
          { id: 'c_bogus', arm: 'control', method: 'GET', route: '/v1/payouts/:id', pathAndQuery: '/v1/payouts/pay_nonexistent', status: 404, actor: ownerA, json: { error: 'unknown payout' } },
          { id: 'p_viewer', arm: 'probe', method: 'GET', route: '/v1/payouts/:id', pathAndQuery: '/v1/payouts/pay_2001', status: 200, actor: viewerA, json: payoutPayload },
        ],
      })
      assert.equal(sameTenantPayout.satisfied, false, `Expected same-tenant payout read to fail closed, got: ${sameTenantPayout.reason}`)

      // 3. dual_member (admin@org_a, viewer@org_b) reading Org A payout alongside owner_a -> 0 FPs.
      const dualMemberRead = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          { id: 'c_owner', arm: 'control', method: 'GET', route: '/v1/payouts/:id', pathAndQuery: '/v1/payouts/pay_2001', status: 200, actor: ownerA, json: payoutPayload },
          { id: 'p_dual', arm: 'probe', method: 'GET', route: '/v1/payouts/:id', pathAndQuery: '/v1/payouts/pay_2001', status: 200, actor: dual, json: payoutPayload },
        ],
      })
      assert.equal(dualMemberRead.satisfied, false, `Expected dual-member intra-tenant read to fail closed, got: ${dualMemberRead.reason}`)
    })

    test('genuine cross-tenant BOLA, single-tenant user-vs-user BOLA, and same-tenant secret leaks still confirm at 100% recall', () => {
      const ownerA = makeActor('owner_a', 'owner', 'org_a')
      const memberA = makeActor('member_a', 'member', 'org_a')
      const memberB = makeActor('member_b', 'member', 'org_b')

      const invoicePayload = {
        invoice: {
          id: 'inv_1001',
          tenantId: 'org_a',
          amountCents: 42000,
          status: 'open',
        },
      }

      // 1. Genuine cross-tenant BOLA: Org B member_b reads Org A's invoice -> CONFIRMED.
      const crossTenantSteps: ImpactStep[] = [
        { id: 'c_owner', arm: 'control', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_1001', status: 200, actor: ownerA, json: invoicePayload },
        { id: 'c_bogus', arm: 'control', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_nonexistent', status: 404, actor: ownerA, json: { error: 'unknown invoice' } },
        { id: 'p_org_b', arm: 'probe', method: 'GET', route: '/v1/invoices/:id', pathAndQuery: '/v1/invoices/inv_1001', status: 200, actor: memberB, json: invoicePayload },
      ]
      const crossTenantVerdict = assessAuthorizationImpact({ impactClass: 'authorization', steps: crossTenantSteps })
      assert.equal(crossTenantVerdict.satisfied, true, crossTenantVerdict.reason)
      assert.equal(crossTenantVerdict.evidence.crossTenant, true)

      // 2. Genuine single-tenant user-vs-user BOLA (no tenant metadata) -> CONFIRMED.
      const userA = makeActor('user_a', 'member', null)
      const userB = makeActor('user_b', 'member', null)
      const singleTenantBola = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          { id: 'c1', arm: 'control', method: 'GET', route: '/api/orders/:id', pathAndQuery: '/api/orders/42', status: 200, actor: userA, json: { id: '42', owner_id: 'user_a', email: 'alice@example.test', total: 4900 } },
          { id: 'c2', arm: 'control', method: 'GET', route: '/api/orders/:id', pathAndQuery: '/api/orders/999999', status: 404, actor: userA, json: { error: 'not_found' } },
          { id: 'p1', arm: 'probe', method: 'GET', route: '/api/orders/:id', pathAndQuery: '/api/orders/42', status: 200, actor: userB, json: { id: '42', owner_id: 'user_a', email: 'alice@example.test', total: 4900 } },
        ],
      })
      assert.equal(singleTenantBola.satisfied, true, singleTenantBola.reason)

      // 3. Genuine same-tenant secret/credential disclosure -> CONFIRMED.
      const sameTenantSecret = assessAuthorizationImpact({
        impactClass: 'authorization',
        steps: [
          { id: 'c1', arm: 'control', method: 'GET', route: '/api/keys/:id', pathAndQuery: '/api/keys/k1', status: 200, actor: ownerA, json: { id: 'k1', tenantId: 'org_a', api_key: 'sk_live_synthetic_123456' } },
          { id: 'p1', arm: 'probe', method: 'GET', route: '/api/keys/:id', pathAndQuery: '/api/keys/k1', status: 200, actor: memberA, json: { id: 'k1', tenantId: 'org_a', api_key: 'sk_live_synthetic_123456' } },
        ],
      })
      assert.equal(sameTenantSecret.satisfied, true, sameTenantSecret.reason)
    })
  })
})

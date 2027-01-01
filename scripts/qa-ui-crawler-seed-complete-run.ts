import { randomUUID } from 'node:crypto'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import type { Store } from '../src/server/store.ts'
import { placeRun } from '../tests/helpers/place-run.ts'
import { placeWorker } from '../tests/helpers/place-worker.ts'

/** Seeds the complete run (step 4d of the stress fixture) and returns its run id. */
export function seedCompleteRun(
  storage: Store,
  projectId: string,
  seedOrigin: string,
  persona1: { id: string },
  persona2: { id: string },
): string {
  // 4d. Complete run with confirmed + static_verified findings + report
  const { id: completeRunId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Full verification pass with runtime-confirmed findings and source-backed static advisories.',
    sourceMode: 'public',
    capabilityTier: 3,
    approvalPolicy: 'auto_review',
    approvedPersonaIds: [persona1.id, persona2.id],
    budgetUsd: 30,
    budgetRequests: 2000,
    maxRpsPerOrigin: 8,
    workerConcurrency: 3,
    workerMaxTurns: 30,
  })
  let doneRun = storage.run(completeRunId)
  for (const o of [
    seedOrigin,
    'https://api.acme-saas.example',
    'https://admin.acme-saas.example',
  ]) {
    storage.suggestCandidateHost(doneRun, o, 'Project scope', false)
  }
  doneRun = storage.run(completeRunId)
  placeRun(storage, completeRunId, {
    phase: 'investigation',
    status: 'running',
    roundNo: 3,
    scopeRevision: 1,
    goalRevision: 1,
    approved: doneRun.candidates.map(c => c.id),
    spentUsd: 4.12,
    spentRequests: 390,
    turnsUsed: 28,
  })
  doneRun = storage.run(completeRunId)

  const apiCandidate =
    doneRun.candidates.find(c => c.origin === 'https://api.acme-saas.example') ??
    doneRun.candidates[0]!
  const adminCandidate =
    doneRun.candidates.find(c => c.origin === 'https://admin.acme-saas.example') ??
    doneRun.candidates[0]!
  const doneWorker = storage.makeWorker(
    doneRun,
    'investigation',
    apiCandidate,
    'Access Control & Source Audit',
    'Verify multi-tenant authorization boundaries and inspect linked repositories.',
  )
  placeWorker(storage, doneWorker.id, { status: 'complete', turnsUsed: 14, requestsUsed: 142 })

  const ex1 = storage.recordExchange({
    runId: doneRun.id,
    assignmentId: doneWorker.id,
    scopeRevision: doneRun.scopeRevision,
    origin: 'https://api.acme-saas.example',
    finalOrigin: 'https://api.acme-saas.example',
    redirectOrigins: [],
    method: 'GET',
    pathAndQuery: '/api/v2/orgs/org-beta/invoices/inv-9001',
    personaHandle: 'user-a',
    status: 200,
    mediaType: 'application/json',
    reqHeaders: { accept: 'application/json' },
    respHeaders: { 'content-type': 'application/json' },
    body: JSON.stringify({ invoiceId: 'inv-9001', orgId: 'org-beta', totalUsd: 1420 }),
    extent: 'whole',
    durationMs: 38,
  })

  // Confirmed finding #1 (runtime_confirmed, backed by replay spec with verdict='confirmed')
  const confirmedFindingId1 = randomUUID()
  const confirmedSpec1: DeclarativeReplaySpec = {
    version: 1,
    kind: 'http_chain',
    spaCatchallControl: false,
    origin: 'https://api.acme-saas.example',
    title: 'Cross-tenant invoice read via missing org scope check',
    category: 'broken-access-control',
    cwe: 'CWE-639',
    severity: 'high',
    severityRationale: 'Direct cross-tenant read of billing records without org authorization.',
    impact: 'Any authenticated member can read invoices belonging to other organizations.',
    remediation: 'Scope invoice queries by the authenticated session organization ID.',
    recheckInstructions:
      'Replay GET /api/v2/orgs/org-beta/invoices/inv-9001 as user-a and verify HTTP 403/404.',
    assertionsJq:
      '{confirmed: (.steps.probe.status == 200), controlPassed: (.steps.control.status == 200), observed: "200", expected: "403"}',
    steps: [
      {
        id: 'control',
        role: 'control',
        description: 'Read own invoice as user-a',
        expectedStatus: 200,
        request: {
          origin: 'https://api.acme-saas.example',
          method: 'GET',
          pathAndQuery: '/api/v2/orgs/org-alpha/invoices/inv-1001',
          persona: 'user-a',
          followRedirects: false,
        },
      },
      {
        id: 'probe',
        role: 'probe',
        description: 'Read sibling tenant invoice as user-a',
        expectedStatus: 200,
        request: {
          origin: 'https://api.acme-saas.example',
          method: 'GET',
          pathAndQuery: '/api/v2/orgs/org-beta/invoices/inv-9001',
          persona: 'user-a',
          followRedirects: false,
        },
      },
    ],
  }
  const specRow1 = storage.createReplaySpec(
    doneRun,
    doneWorker,
    confirmedFindingId1,
    confirmedSpec1,
    [apiCandidate.origin],
    {
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        controlPassed: true,
        assertionSummary: {
          observed: 'HTTP 200 returned sibling tenant invoice payload for org-beta.',
          expected: 'HTTP 403/404 for cross-tenant resource identifier.',
          reason: 'Differential access boundary check reproduced deterministically.',
        },
        stepStatuses: [
          {
            id: 'control',
            role: 'control',
            status: 200,
            mediaType: 'application/json',
            bodyLen: 72,
          },
          { id: 'probe', role: 'probe', status: 200, mediaType: 'application/json', bodyLen: 74 },
        ],
        retriesRemaining: 0,
      },
    },
  )
  storage.upsertChainFinding(
    doneRun,
    apiCandidate.id,
    {
      id: confirmedFindingId1,
      origin: apiCandidate.origin,
      title: 'Cross-tenant invoice read via missing organization scope check',
      status: 'confirmed',
      severity: 'high',
      category: 'broken-access-control',
      cwe: 'CWE-639',
      confidence: 'high',
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
      replaySpecId: specRow1.id,
      reason:
        'Standard member user-a retrieved invoice records belonging to org-beta via direct invoice ID.',
      impact: 'Any authenticated member can enumerate and read invoices from other organizations.',
      remediation:
        'Enforce organization ownership checks on /api/v2/orgs/:orgId/invoices/:id using session claims.',
      evidenceIds: [],
      exchangeIds: [ex1.id],
      scopeRevision: doneRun.scopeRevision,
    },
    specRow1.id,
    [apiCandidate.origin],
    { provenance: 'agent_only', verificationClass: 'runtime_confirmed' },
  )

  // Confirmed finding #2 (medium severity)
  const confirmedFindingId2 = randomUUID()
  const confirmedSpec2: DeclarativeReplaySpec = {
    version: 1,
    kind: 'http_chain',
    spaCatchallControl: false,
    origin: 'https://admin.acme-saas.example',
    title: 'Audit export endpoint allows unprivileged role access',
    category: 'broken-access-control',
    cwe: 'CWE-862',
    severity: 'medium',
    severityRationale: 'Standard member role can read administrative audit telemetry.',
    impact: 'Non-admin organization members can view administrative audit telemetry.',
    remediation: 'Require the org_admin role middleware on /api/v2/admin/audit-summary.',
    recheckInstructions: 'Replay GET /api/v2/admin/audit-summary as user-a and verify HTTP 403.',
    assertionsJq:
      '{confirmed: (.steps.probe.status == 200), controlPassed: (.steps.control.status == 200), observed: "200", expected: "403"}',
    steps: [
      {
        id: 'control',
        role: 'control',
        description: 'Fetch audit summary as admin-b',
        expectedStatus: 200,
        request: {
          origin: 'https://admin.acme-saas.example',
          method: 'GET',
          pathAndQuery: '/api/v2/admin/audit-summary',
          persona: 'admin-b',
          followRedirects: false,
        },
      },
      {
        id: 'probe',
        role: 'probe',
        description: 'Fetch audit summary as user-a',
        expectedStatus: 200,
        request: {
          origin: 'https://admin.acme-saas.example',
          method: 'GET',
          pathAndQuery: '/api/v2/admin/audit-summary',
          persona: 'user-a',
          followRedirects: false,
        },
      },
    ],
  }
  const specRow2 = storage.createReplaySpec(
    doneRun,
    doneWorker,
    confirmedFindingId2,
    confirmedSpec2,
    [adminCandidate.origin],
    {
      verifiedInline: true,
      lastVerificationDiff: {
        verdict: 'confirmed',
        controlPassed: true,
        assertionSummary: {
          observed: 'HTTP 200 audit summary returned to non-admin persona user-a.',
          expected: 'HTTP 403 Forbidden for non-admin personas.',
          reason: 'Missing role guard confirmed across paired personas.',
        },
        stepStatuses: [
          {
            id: 'control',
            role: 'control',
            status: 200,
            mediaType: 'application/json',
            bodyLen: 120,
          },
          { id: 'probe', role: 'probe', status: 200, mediaType: 'application/json', bodyLen: 120 },
        ],
        retriesRemaining: 0,
      },
    },
  )
  storage.upsertChainFinding(
    doneRun,
    adminCandidate.id,
    {
      id: confirmedFindingId2,
      origin: adminCandidate.origin,
      title: 'Admin audit summary accessible to standard member role',
      status: 'confirmed',
      severity: 'medium',
      category: 'broken-access-control',
      cwe: 'CWE-862',
      confidence: 'high',
      verificationTier: 'runtime_confirmed',
      findingKind: 'multi_step_chain',
      replaySpecId: specRow2.id,
      reason:
        'The /api/v2/admin/audit-summary route validates authentication but omits role authorization.',
      impact: 'Non-admin organization members can view administrative audit telemetry.',
      remediation: 'Attach requireRole("org_admin") middleware to the audit summary route.',
      evidenceIds: [],
      exchangeIds: [],
      scopeRevision: doneRun.scopeRevision,
    },
    specRow2.id,
    [adminCandidate.origin],
    { provenance: 'agent_only', verificationClass: 'runtime_confirmed' },
  )

  // Static verified advisory #1
  const staticFindingId1 = randomUUID()
  const staticSpec1: DeclarativeReplaySpec = {
    version: 1,
    kind: 'static_ast_proof',
    origin: apiCandidate.origin,
    title: 'Unsafe dynamic redirect target in OAuth callback helper',
    category: 'ssrf-redirects',
    cwe: 'CWE-601',
    severity: 'medium',
    severityRationale:
      'Source AST inspection identified an unvalidated returnTo query parameter forwarded to res.redirect.',
    impact:
      'Attackers could redirect authenticated users after OAuth sign-in to an external origin.',
    remediation:
      'Validate redirect targets against an explicit allowlist of relative application paths.',
    recheckInstructions:
      'Verify handleOAuthCallback enforces relative-path validation in src/oauth-callback.ts.',
    assertionsJq:
      '{confirmed: true, controlPassed: true, observed: "static_ast", expected: "allowlist"}',
    repo: 'acme-corp/auth-service',
    file: 'src/oauth-callback.ts',
    startLine: 44,
    endLine: 58,
    engine: 'opengrep',
    ruleOrPattern: 'res.redirect(req.query.returnTo)',
    runtimeProofGap:
      'OAuth provider callback state requires live IdP round-trip not enabled in this run.',
  }
  const staticSpecRow1 = storage.createReplaySpec(
    doneRun,
    doneWorker,
    staticFindingId1,
    staticSpec1,
    [apiCandidate.origin],
    {
      verifiedInline: false,
    },
  )
  storage.upsertChainFinding(
    doneRun,
    apiCandidate.id,
    {
      id: staticFindingId1,
      origin: apiCandidate.origin,
      title: 'Unvalidated redirect target in OAuth callback helper (static advisory)',
      status: 'static_verified',
      severity: 'medium',
      category: 'ssrf-redirects',
      cwe: 'CWE-601',
      confidence: 'medium',
      verificationTier: 'static_verified',
      findingKind: 'multi_step_chain',
      replaySpecId: staticSpecRow1.id,
      reason:
        'Static source audit verified direct flow from returnTo query parameter into redirect helper.',
      remediation: 'Enforce same-origin relative path validation before redirecting.',
      runtimeProofGap:
        'OAuth provider callback state requires live IdP round-trip not enabled in this run.',
      codeLocations: [
        {
          repo: 'acme-corp/auth-service',
          file: 'src/oauth-callback.ts',
          startLine: 44,
          endLine: 58,
          label: 'handleOAuthCallback',
        },
      ],
      evidenceIds: [],
      exchangeIds: [],
      scopeRevision: doneRun.scopeRevision,
    },
    staticSpecRow1.id,
    [apiCandidate.origin],
    { provenance: 'agent_only', verificationClass: 'static_advisory' },
  )

  // Static verified advisory #2
  const staticFindingId2 = randomUUID()
  const staticSpec2: DeclarativeReplaySpec = {
    version: 1,
    kind: 'static_ast_proof',
    origin: apiCandidate.origin,
    title: 'Missing webhook signature timestamp window check',
    category: 'auth-identity',
    cwe: 'CWE-294',
    severity: 'low',
    severityRationale:
      'Static analysis found HMAC signature check without replay timestamp tolerance.',
    impact: 'Captured signed webhook deliveries remain replayable indefinitely.',
    remediation: 'Reject signed webhook deliveries older than 5 minutes.',
    recheckInstructions:
      'Verify verifyWebhookSignature enforces timestamp tolerance in src/webhooks/verify.ts.',
    assertionsJq:
      '{confirmed: true, controlPassed: true, observed: "static_ast", expected: "timestamp_window"}',
    repo: 'acme-corp/api-gateway',
    file: 'src/webhooks/verify.ts',
    startLine: 19,
    endLine: 34,
    engine: 'opengrep',
    ruleOrPattern: 'verifyWebhookSignature(payload, sig)',
    runtimeProofGap: 'Inbound webhook secret is not provisioned in test fixture.',
  }
  const staticSpecRow2 = storage.createReplaySpec(
    doneRun,
    doneWorker,
    staticFindingId2,
    staticSpec2,
    [apiCandidate.origin],
    {
      verifiedInline: false,
    },
  )
  storage.upsertChainFinding(
    doneRun,
    apiCandidate.id,
    {
      id: staticFindingId2,
      origin: apiCandidate.origin,
      title: 'Webhook signature verifier omits timestamp freshness window (static advisory)',
      status: 'static_verified',
      severity: 'low',
      category: 'auth-identity',
      cwe: 'CWE-294',
      confidence: 'medium',
      verificationTier: 'static_verified',
      findingKind: 'multi_step_chain',
      replaySpecId: staticSpecRow2.id,
      reason: 'Static review confirmed signature verification ignores timestamp age.',
      remediation: 'Compare x-acme-timestamp against current time within ±300 seconds.',
      runtimeProofGap: 'Inbound webhook secret is not provisioned in test fixture.',
      codeLocations: [
        {
          repo: 'acme-corp/api-gateway',
          file: 'src/webhooks/verify.ts',
          startLine: 19,
          endLine: 34,
          label: 'verifyWebhookSignature',
        },
      ],
      evidenceIds: [],
      exchangeIds: [],
      scopeRevision: doneRun.scopeRevision,
    },
    staticSpecRow2.id,
    [apiCandidate.origin],
    { provenance: 'agent_only', verificationClass: 'static_advisory' },
  )

  doneRun = storage.run(completeRunId)
  storage.writeReport(doneRun, false)
  placeRun(storage, completeRunId, { phase: 'complete', status: 'complete' })
  return completeRunId
}

import { randomUUID } from 'node:crypto'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { projectReposDir } from '../src/server/remediation/github-repo-sync.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { seedCompleteRun } from './qa-ui-crawler-seed-complete-run.ts'
import { placeRun } from '../tests/helpers/place-run.ts'
import { placeWorker } from '../tests/helpers/place-worker.ts'

// ============================================================================
// Stress-Seeded Realistic SQLite Fixture (using Store)
// ============================================================================

export interface SeededFixtureIds {
  projectId: string
  subdomainsTotal: number
  subdomainsApproved: number
  subdomainsUnapproved: number
  reposCount: number
  personasCount: number
  runs: {
    scopeReview: string
    threatModel: string
    investigation: string
    complete: string
    freshRunning: string
  }
}

export function seedStressFixture(dataDir: string): SeededFixtureIds {
  const storage = new Store(dataDir)
  try {
    const seedOrigin = 'https://app.acme-saas.example'
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Acme Enterprise SaaS',
      environment: 'public',
      seeds: [seedOrigin],
      includeSubdomains: true,
    })

    // 1. Seed 30 subdomains total: 24 approved (including seed) + 6 unapproved (4 third-party CNAMEs + 2 unapproved first-party)
    const approvedSubdomains = [
      'api',
      'auth',
      'admin',
      'billing',
      'portal',
      'dashboard',
      'graphql',
      'gateway',
      'accounts',
      'console',
      'webhooks',
      'uploads',
      'reports',
      'analytics',
      'search',
      'notifications',
      'payments',
      'checkout',
      'partners',
      'developers',
      'docs',
      'status',
      'staging-api',
    ] // 23 + 1 seed = 24 approved

    const approvedAssetIds: string[] = []
    const projectInitial = storage.projectDetail(projectId)
    for (const a of projectInitial.assets) approvedAssetIds.push(a.id)

    for (const sub of approvedSubdomains) {
      const origin = `https://${sub}.acme-saas.example`
      const { id: assetId } = storage.addProjectAsset({
        requestId: randomUUID(),
        projectId,
        origin,
        source: 'DNS zone export',
        thirdParty: false,
        includeSubdomains: false,
      })
      storage.updateProjectAssetScope({
        requestId: randomUUID(),
        projectId,
        assetId,
        approveInDefaultScope: true,
      })
      approvedAssetIds.push(assetId)
    }

    const unapprovedAssets: Array<{
      origin: string
      source: string
      thirdParty: boolean
      cnameTarget?: string
    }> = [
      {
        origin: 'https://help.acme-saas.example',
        source: 'DNS CNAME record',
        thirdParty: true,
        cnameTarget: 'acme.zendesk.com',
      },
      {
        origin: 'https://mail.acme-saas.example',
        source: 'DNS CNAME record',
        thirdParty: true,
        cnameTarget: 'u12345.wl.sendgrid.net',
      },
      {
        origin: 'https://marketing.acme-saas.example',
        source: 'DNS CNAME record',
        thirdParty: true,
        cnameTarget: 'acme.sites.hubspot.net',
      },
      {
        origin: 'https://blog.acme-saas.example',
        source: 'DNS CNAME record',
        thirdParty: true,
        cnameTarget: 'acme-blog.ghost.io',
      },
      {
        origin: 'https://preview-42.acme-saas.example',
        source: 'Certificate transparency',
        thirdParty: false,
      },
      {
        origin: 'https://sandbox-legacy.acme-saas.example',
        source: 'Certificate transparency',
        thirdParty: false,
      },
    ]
    for (const item of unapprovedAssets) {
      storage.addProjectAsset({
        requestId: randomUUID(),
        projectId,
        origin: item.origin,
        source: item.source,
        thirdParty: item.thirdParty,
        includeSubdomains: false,
        ...(item.cnameTarget
          ? {
              dnsSource: {
                zone: 'acme-saas.example',
                recordTypes: ['CNAME'] as ('A' | 'AAAA' | 'CNAME')[],
                externalAliases: [item.cnameTarget],
              },
            }
          : {}),
      })
    }

    // 2. Seed 3 mounted repos on disk + 2 project specs
    const reposRoot = projectReposDir(dataDir, projectId)
    const repoNames = [
      ['acme-corp', 'web-app'],
      ['acme-corp', 'api-gateway'],
      ['acme-corp', 'auth-service'],
    ] as const
    for (const [owner, repo] of repoNames) {
      const repoDir = join(reposRoot, owner, repo)
      mkdirSync(join(repoDir, 'src'), { recursive: true })
      writeFileSync(
        join(repoDir, 'package.json'),
        JSON.stringify({ name: `@${owner}/${repo}`, version: '1.4.0', private: true }, null, 2),
        'utf8',
      )
      writeFileSync(
        join(repoDir, 'src', 'index.ts'),
        `export const service = '${repo}'\nexport const owner = '${owner}'\n`,
        'utf8',
      )
    }

    storage.upsertProjectSpecRaw(projectId, {
      name: 'acme-corp/api-gateway:openapi.yaml',
      kind: 'openapi',
      origin: 'https://api.acme-saas.example',
      content:
        'openapi: 3.1.0\ninfo:\n  title: Acme Gateway API\n  version: 2.4.0\npaths:\n  /api/v2/orders/refund:\n    post:\n      summary: Issue order refund\n',
    })
    storage.upsertProjectSpecRaw(projectId, {
      name: 'Security architecture notes',
      kind: 'notes',
      origin: seedOrigin,
      content:
        '# Architecture\nTenant isolation is enforced on org_id claims across api and billing services.\n',
    })

    // 3. Seed 2 test accounts (personas)
    const persona1 = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'user-a',
      roleLabel: 'User A · Standard Member',
      originAllowlist: [seedOrigin, 'https://api.acme-saas.example'],
      authKind: 'bearer',
      secret: 'qa-synthetic-bearer-token-user-a-0001',
      canaryMarkers: ['user-a@acme-saas.example'],
    })
    const persona2 = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: 'admin-b',
      roleLabel: 'Admin B · Org Owner',
      originAllowlist: [
        seedOrigin,
        'https://api.acme-saas.example',
        'https://admin.acme-saas.example',
      ],
      authKind: 'header',
      headerName: 'X-Admin-Token',
      secret: 'qa-synthetic-header-token-admin-b-0002',
      canaryMarkers: ['admin-b@acme-saas.example'],
    })

    // 4a. Waiting Scope Review run with 27 candidate hosts
    const { id: scopeReviewRunId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Scope review across 27 discovered first-party and third-party Acme hosts before active testing.',
      sourceMode: 'public',
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [persona1.id, persona2.id],
      budgetUsd: 25,
      budgetRequests: 1500,
      maxRpsPerOrigin: 8,
      workerConcurrency: 3,
      workerMaxTurns: 25,
    })
    const scopeRun = storage.run(scopeReviewRunId)
    const scopeCandidates: Array<{
      origin: string
      source: string
      thirdParty: boolean
      cnameTarget?: string
    }> = [
      { origin: seedOrigin, source: 'Project seed', thirdParty: false },
      ...approvedSubdomains.slice(0, 20).map(sub => ({
        origin: `https://${sub}.acme-saas.example`,
        source: 'subdomain_discovery',
        thirdParty: false,
      })),
      ...unapprovedAssets,
    ] // 1 + 20 + 6 = 27 candidate hosts
    for (const c of scopeCandidates) {
      storage.suggestCandidateHost(
        scopeRun,
        c.origin,
        c.source,
        c.thirdParty,
        c.cnameTarget
          ? { zone: 'acme-saas.example', recordTypes: ['CNAME'], externalAliases: [c.cnameTarget] }
          : undefined,
      )
    }
    placeRun(storage, scopeReviewRunId, {
      phase: 'review',
      status: 'waiting',
    })

    // 4b. Running Round-0 Threat Model run
    const { id: threatModelRunId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Map attack surface and prioritize high-risk endpoints in Round-0 threat modeling.',
      sourceMode: 'public',
      capabilityTier: 2,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [persona1.id, persona2.id],
      budgetUsd: 20,
      budgetRequests: 1200,
      maxRpsPerOrigin: 6,
      workerConcurrency: 3,
      workerMaxTurns: 25,
    })
    let tmRun = storage.run(threatModelRunId)
    const tmOrigins = [
      seedOrigin,
      'https://api.acme-saas.example',
      'https://auth.acme-saas.example',
      'https://admin.acme-saas.example',
      'https://billing.acme-saas.example',
      'https://webhooks.acme-saas.example',
    ]
    for (const o of tmOrigins) {
      storage.suggestCandidateHost(tmRun, o, 'Project scope', false)
    }
    tmRun = storage.run(threatModelRunId)
    placeRun(storage, threatModelRunId, {
      phase: 'threat_model',
      status: 'running',
      roundNo: 0,
      scopeRevision: 1,
      goalRevision: 1,
      approved: tmRun.candidates.map(c => c.id),
      spentUsd: 0.42,
      spentRequests: 48,
      turnsUsed: 4,
    })
    tmRun = storage.run(threatModelRunId)
    storage.saveThreatModel(
      tmRun,
      [
        {
          origin: 'https://api.acme-saas.example',
          riskTier: 'critical',
          surfaceTags: ['multi-tenant-api', 'orders', 'refunds'],
          rationale:
            'Primary multi-tenant REST API handling financial mutations and org-scoped objects.',
        },
        {
          origin: 'https://auth.acme-saas.example',
          riskTier: 'critical',
          surfaceTags: ['oauth', 'sso', 'session-mint'],
          rationale: 'Central identity broker issuing tenant-scoped JWTs and SSO callbacks.',
        },
        {
          origin: 'https://admin.acme-saas.example',
          riskTier: 'high',
          surfaceTags: ['privileged-console', 'rbac'],
          rationale: 'Administrative portal for role assignment and audit log exports.',
        },
        {
          origin: 'https://billing.acme-saas.example',
          riskTier: 'high',
          surfaceTags: ['payments', 'credits'],
          rationale: 'Subscription and invoice adjustment workflows sensitive to race conditions.',
        },
        {
          origin: 'https://webhooks.acme-saas.example',
          riskTier: 'medium',
          surfaceTags: ['outbound-fetch', 'hmac'],
          rationale: 'Customer-configured webhook destinations warranting egress boundary checks.',
        },
        {
          origin: seedOrigin,
          riskTier: 'medium',
          surfaceTags: ['spa', 'client-bundle'],
          rationale: 'Primary web frontend exposing client routing and API client contracts.',
        },
      ],
      'Round-0 threat model ranked 6 approved hosts; prioritizing api, auth, and billing surfaces.',
    )
    const tmWorker = storage.makeWorker(
      tmRun,
      'threat_model',
      tmRun.candidates[0],
      'Round-0 Surface Prioritization',
      'Synthesize endpoint inventory and rank high-value verification targets.',
    )
    placeWorker(storage, tmWorker.id, { status: 'running', turnsUsed: 3, requestsUsed: 18 })
    storage.event(
      threatModelRunId,
      'threat_model.started',
      'Round-0 threat modeling in progress across 6 hosts.',
      {
        hostCount: 6,
      },
    )

    // 4c. Running Investigation run with 10 pending approvals (including duplicate route cards) + active leases
    const { id: investigationRunId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Investigate access-control boundaries and state-changing mutation routes under strict approval.',
      sourceMode: 'public',
      capabilityTier: 3,
      approvalPolicy: 'strict',
      approvedPersonaIds: [persona1.id, persona2.id],
      budgetUsd: 35,
      budgetRequests: 2000,
      maxRpsPerOrigin: 8,
      workerConcurrency: 3,
      workerMaxTurns: 30,
    })
    let invRun = storage.run(investigationRunId)
    for (const o of [
      seedOrigin,
      'https://api.acme-saas.example',
      'https://billing.acme-saas.example',
      'https://admin.acme-saas.example',
    ]) {
      storage.suggestCandidateHost(invRun, o, 'Project scope', false)
    }
    invRun = storage.run(investigationRunId)
    placeRun(storage, investigationRunId, {
      phase: 'investigation',
      status: 'running',
      roundNo: 2,
      scopeRevision: 1,
      goalRevision: 1,
      approved: invRun.candidates.map(c => c.id),
      spentUsd: 2.85,
      spentRequests: 214,
      turnsUsed: 19,
    })
    invRun = storage.run(investigationRunId)

    const invWorkers = [
      storage.makeWorker(
        invRun,
        'discovery',
        invRun.candidates[0],
        'Surface Discovery',
        'Enumerate routes and API contracts.',
      ),
      storage.makeWorker(
        invRun,
        'investigation',
        invRun.candidates[1],
        'Orders & Refunds Probe',
        'Verify cross-tenant refund authorization.',
      ),
      storage.makeWorker(
        invRun,
        'investigation',
        invRun.candidates[2],
        'Billing Credits Probe',
        'Verify credit balance idempotency and authorization.',
      ),
      storage.makeWorker(
        invRun,
        'investigation',
        invRun.candidates[3],
        'Admin RBAC Probe',
        'Verify role-update and SSO configuration boundaries.',
      ),
    ]
    placeWorker(storage, invWorkers[0]!.id, { status: 'complete', turnsUsed: 8, requestsUsed: 64 })
    placeWorker(storage, invWorkers[1]!.id, { status: 'running', turnsUsed: 6, requestsUsed: 52 })
    placeWorker(storage, invWorkers[2]!.id, { status: 'running', turnsUsed: 3, requestsUsed: 41 })
    placeWorker(storage, invWorkers[3]!.id, { status: 'running', turnsUsed: 2, requestsUsed: 33 })

    // 10 pending approval requests including duplicate route cards
    const pendingApprovalSpecs: Array<{
      workerIdx: number
      origin: string
      method: string
      pathAndQuery: string
      personaHandle: string
      rationale: string
      riskLevel: 'low' | 'medium' | 'high'
    }> = [
      {
        workerIdx: 1,
        origin: 'https://api.acme-saas.example',
        method: 'POST',
        pathAndQuery: '/api/v2/orders/refund',
        personaHandle: 'user-a',
        rationale:
          'Verify whether non-owner user-a can initiate a control refund mutation on order #1041.',
        riskLevel: 'high',
      },
      {
        workerIdx: 1,
        origin: 'https://api.acme-saas.example',
        method: 'POST',
        pathAndQuery: '/api/v2/orders/refund',
        personaHandle: 'user-a',
        rationale:
          'Repeat differential check on /api/v2/orders/refund with alternate order ID #1042.',
        riskLevel: 'high',
      },
      {
        workerIdx: 1,
        origin: 'https://api.acme-saas.example',
        method: 'POST',
        pathAndQuery: '/api/v2/orders/refund',
        personaHandle: 'admin-b',
        rationale: 'Baseline control check on /api/v2/orders/refund as authorized owner admin-b.',
        riskLevel: 'medium',
      },
      {
        workerIdx: 3,
        origin: 'https://admin.acme-saas.example',
        method: 'PATCH',
        pathAndQuery: '/api/v2/users/42/role',
        personaHandle: 'user-a',
        rationale:
          'Check privilege boundary when standard member attempts role modification on user 42.',
        riskLevel: 'high',
      },
      {
        workerIdx: 3,
        origin: 'https://admin.acme-saas.example',
        method: 'PATCH',
        pathAndQuery: '/api/v2/users/42/role',
        personaHandle: 'user-a',
        rationale: 'Check mass-assignment protection on secondary role field for user 42.',
        riskLevel: 'high',
      },
      {
        workerIdx: 2,
        origin: 'https://billing.acme-saas.example',
        method: 'POST',
        pathAndQuery: '/api/v2/billing/credits/apply',
        personaHandle: 'user-a',
        rationale: 'Verify idempotency key enforcement on credit voucher redemption endpoint.',
        riskLevel: 'medium',
      },
      {
        workerIdx: 1,
        origin: 'https://api.acme-saas.example',
        method: 'PUT',
        pathAndQuery: '/api/v2/webhooks/config',
        personaHandle: 'user-a',
        rationale: 'Check destination URL validation on webhook update route.',
        riskLevel: 'medium',
      },
      {
        workerIdx: 3,
        origin: 'https://admin.acme-saas.example',
        method: 'DELETE',
        pathAndQuery: '/api/v2/tokens/revoke',
        personaHandle: 'user-a',
        rationale: 'Verify whether member token can revoke another org member API key.',
        riskLevel: 'high',
      },
      {
        workerIdx: 2,
        origin: 'https://billing.acme-saas.example',
        method: 'POST',
        pathAndQuery: '/api/v2/exports/invoices',
        personaHandle: 'user-a',
        rationale: 'Verify tenant filter enforcement when triggering invoice export job.',
        riskLevel: 'low',
      },
      {
        workerIdx: 3,
        origin: 'https://admin.acme-saas.example',
        method: 'PATCH',
        pathAndQuery: '/api/v2/org/sso-settings',
        personaHandle: 'user-a',
        rationale: 'Verify admin-only guard on organization SSO domain update endpoint.',
        riskLevel: 'high',
      },
    ]

    for (const spec of pendingApprovalSpecs) {
      storage.createApprovalRequest(invRun, invWorkers[spec.workerIdx]!, {
        origin: spec.origin,
        method: spec.method,
        pathAndQuery: spec.pathAndQuery,
        personaHandle: spec.personaHandle,
        rationale: spec.rationale,
        requestPreview: `${spec.method} ${spec.origin}${spec.pathAndQuery}\nContent-Type: application/json\n\n{"dryRun":true}`,
        riskLevel: spec.riskLevel,
        policyNote:
          'Strict approval policy requires explicit operator review before state-changing requests.',
      })
    }

    // Grant 2 active approval leases so Approval leases popover renders rich lease rows
    storage.grantApprovalLease(invRun, {
      origin: 'https://api.acme-saas.example',
      method: 'POST',
      pathAndQuery: '/api/v2/comments/preview',
      leaseScope: 'route',
      personaHandle: 'user-a',
      createdBy: 'operator',
    })
    storage.grantApprovalLease(invRun, {
      origin: 'https://billing.acme-saas.example',
      method: 'POST',
      pathAndQuery: '/api/v2/drafts/**',
      source: 'operator_explicit',
      leaseScope: 'prefix',
      personaHandle: 'user-a',
      createdBy: 'operator',
    })

    // 4d. Complete run with confirmed + static_verified findings + report
    const completeRunId = seedCompleteRun(storage, projectId, seedOrigin, persona1, persona2)

    // 4e. Fresh 0-finding running run
    const { id: freshRunningRunId } = storage.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Continuous passive baseline verification across primary web origin.',
      sourceMode: 'public',
      capabilityTier: 1,
      approvalPolicy: 'auto_review',
      approvedPersonaIds: [],
      budgetUsd: 10,
      budgetRequests: 500,
      maxRpsPerOrigin: 5,
      workerConcurrency: 2,
      workerMaxTurns: 15,
    })
    let freshRun = storage.run(freshRunningRunId)
    storage.suggestCandidateHost(freshRun, seedOrigin, 'Project seed', false)
    freshRun = storage.run(freshRunningRunId)
    placeRun(storage, freshRunningRunId, {
      phase: 'discovery',
      status: 'running',
      roundNo: 0,
      scopeRevision: 1,
      goalRevision: 1,
      approved: freshRun.candidates.map(c => c.id),
      spentUsd: 0.05,
      spentRequests: 9,
      turnsUsed: 1,
    })
    freshRun = storage.run(freshRunningRunId)
    const freshWorker = storage.makeWorker(
      freshRun,
      'discovery',
      freshRun.candidates[0],
      'Initial Surface Discovery',
      'Collect baseline routes and response headers.',
    )
    placeWorker(storage, freshWorker.id, { status: 'running', turnsUsed: 1, requestsUsed: 9 })

    storage.flushNow()

    return {
      projectId,
      subdomainsTotal: 1 + approvedSubdomains.length + unapprovedAssets.length,
      subdomainsApproved: 1 + approvedSubdomains.length,
      subdomainsUnapproved: unapprovedAssets.length,
      reposCount: repoNames.length,
      personasCount: 2,
      runs: {
        scopeReview: scopeReviewRunId,
        threatModel: threatModelRunId,
        investigation: investigationRunId,
        complete: completeRunId,
        freshRunning: freshRunningRunId,
      },
    }
  } finally {
    storage.close()
  }
}

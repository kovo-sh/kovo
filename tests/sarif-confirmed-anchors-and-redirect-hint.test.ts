/**
 * Reporting + exploration fidelity anchors.
 *
 * 1. A confirmed SARIF result carries the proof receipt's attested HTTP `method` / `param` and the finding's source
 *    `codeLocations` under `properties.kovo` (previously only physical locations, never the structured anchors).
 * 2. An explore round's `3xx` `Location` that resolves to an origin the round minted via `kovo.mint("redirectCanary")`
 *    surfaces the raw host fact `[redirect_canary_origin_matched]`; a same-origin redirect and a canary-looking origin
 *    the round never minted do not.
 *
 * Defensive QA verification only: the explore wire boundary is a stubbed single-hop `send` (no network).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { renderExploreRun } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { buildSarifLog } from '../src/server/sarif-export.ts'
import type { SarifBuildInput, SarifFindingInput } from '../src/server/sarif-export.ts'
import {
  mintedRedirectCanaryOrigins,
  redirectCanaryOriginOf,
} from '../src/server/verify/coding-prove/prove-explore-redirect-canary.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'https://app.example.test'

function finding(overrides: Partial<SarifFindingInput> = {}): SarifFindingInput {
  return {
    id: 'finding-anchors-1',
    origin: ORIGIN,
    title: 'Reflected parameter reaches SQL sink',
    severity: 'high',
    status: 'confirmed',
    reason: 'Variant changed the query plan.',
    remediation: 'Bind the parameter.',
    category: 'injection-input',
    cwe: 'CWE-89',
    endpoint: '/api/contacts',
    exchangeIds: ['ex-1'],
    receiptId: 'receipt-1',
    ...overrides,
  } as SarifFindingInput
}

function buildInput(findings: SarifFindingInput[]): SarifBuildInput {
  return {
    runId: 'run-anchors-1',
    reportVersion: 1,
    goal: 'anchors',
    capabilityTier: 2,
    scopeRevision: 1,
    goalRevision: 1,
    approvedOrigins: [ORIGIN],
    findings,
    approvedExchangeIds: new Set(['ex-1']),
    generatedAtIso: '2026-12-11T00:00:00.000Z',
  }
}

describe('SARIF confirmed result anchors', () => {
  test('confirmed result carries method, param and codeLocations', () => {
    const log = buildSarifLog(
      buildInput([
        finding({
          method: 'post',
          param: 'search',
          codeLocations: [
            {
              repo: 'acme/crm',
              file: 'contacts/views.py',
              startLine: 42,
              endLine: 44,
              label: 'sink',
            },
          ],
        }),
      ]),
    )
    const result = log.runs[0]!.results[0]!
    assert.equal(result.kind, 'fail')
    const kovo = result.properties.kovo
    assert.equal(kovo.tierSection, 'confirmed')
    assert.equal(kovo.method, 'POST')
    assert.equal(kovo.param, 'search')
    assert.deepEqual(kovo.codeLocations, [
      { uri: 'acme/crm/contacts/views.py', startLine: 42, endLine: 44, label: 'sink' },
    ])
    assert.equal(
      result.locations[0]!.physicalLocation?.artifactLocation.uri,
      'acme/crm/contacts/views.py',
    )
  })

  test('absent anchors stay absent (no empty or invented fields)', () => {
    const kovo = buildSarifLog(buildInput([finding({ method: null, param: null })])).runs[0]!
      .results[0]!.properties.kovo
    for (const key of ['method', 'param', 'codeLocations']) assert.equal(key in kovo, false, key)
  })
})

describe('explore redirect-canary origin fact', () => {
  const canary = 'https://kovo-redirect-0011223344556677.invalid'
  const canaries = new Set([canary])
  const base = { origin: 'http://127.0.0.1:9', pathAndQuery: '/go?next=x' }

  test('pure matcher: exact minted-origin equality on 3xx Location only', () => {
    const at = (status: number, location: string) =>
      redirectCanaryOriginOf({ ...base, status, responseHeaders: { Location: location } }, canaries)
    assert.equal(at(302, `${canary}/landing?x=1`), canary)
    assert.equal(at(302, '/dashboard'), undefined)
    assert.equal(at(302, 'https://kovo-redirect-ffffffffffffffff.invalid/'), undefined)
    assert.equal(at(200, `${canary}/`), undefined)
    assert.equal(at(302, 'http://[bad'), undefined)
    assert.deepEqual(
      [
        ...mintedRedirectCanaryOrigins([
          { kind: 'redirectCanary', plaintext: canary },
          { kind: 'corsCanaryOrigin', plaintext: 'https://kovo-cors-aa.invalid' },
        ]),
      ],
      [canary],
    )
  })

  test('real host explore round annotates a minted-canary redirect, not a same-origin one', async () => {
    const target = 'http://127.0.0.1:9'
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'redirect-canary-hint',
      targetOrigin: target,
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
      ]),
      send: async (_persona, req) => {
        const next = new URL(req.url, target).searchParams.get('next') ?? '/home'
        return { status: 302, headers: { location: next }, body: '' }
      },
    })
    const out = await host.runExploreScript({
      script: [
        "const c = kovo.mint('redirectCanary')",
        "await kovo.user('alice').fetch('/go?next=' + encodeURIComponent(c + '/landing'))",
        "await kovo.user('alice').fetch('/go?next=' + encodeURIComponent('/home'))",
        "await kovo.user('alice').fetch('/go?next=' + encodeURIComponent('https://kovo-redirect-ffff.invalid/'))",
      ].join('\n'),
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(out.exchanges.length, 3)
    const [minted, same, unminted] = out.exchanges
    assert.match(
      minted!.redirectCanaryOrigin ?? '',
      /^https:\/\/kovo-redirect-[0-9a-f]{16}\.invalid$/,
    )
    assert.equal(same!.redirectCanaryOrigin, undefined)
    assert.equal(unminted!.redirectCanaryOrigin, undefined)
    const table = renderExploreRun('r1', out)
    const hints = table.split('\n').filter(l => l.includes('[redirect_canary_origin_matched]'))
    assert.equal(hints.length, 1, table)
    assert.ok(hints[0]!.includes(minted!.redirectCanaryOrigin!), table)
  })
})

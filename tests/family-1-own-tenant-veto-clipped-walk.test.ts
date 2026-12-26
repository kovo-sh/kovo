/**
 * @kernel
 * pmr-9d3674fd7605: an own-tenant-only veto over a clipped marker walk holds unless a foreign marker was seen, in every
 * readback and terminal caller. Each boundary pairs the clipped own-tenant twin with a noisy foreign readback.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { analyzeCrossTenantTerminalEvidence } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import { holdsOwnTenantOnlyVeto, scanTenantMarkers } from '../src/server/kernel/oracles/family-1.ts'
import {
  isUnverifiedTargetProbeStub,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'

const ROUTE = '/api/v1/workspace/settings/publish'
const LONG = Array.from({ length: 4200 }, () => 0)
const OWN_LATE = {
  name: 'Quarterly roadmap',
  watchers: LONG,
  tenantId: 'org_a',
  visibility: 'public',
}
const FOREIGN_FIRST = {
  name: 'Quarterly roadmap',
  tenantId: 'org_b',
  visibility: 'public',
  watchers: LONG,
}

const entry = (
  id: string,
  seq: number,
  arm: 'control' | 'probe',
  method: string,
  json: unknown,
): ReceiptTranscriptEntry =>
  ({
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:4410',
    timestampMs: 1000 * seq,
    step: {
      id,
      arm,
      method,
      route: ROUTE,
      pathAndQuery: ROUTE,
      status: 200,
      actor: { handle: 'member_a', role: 'member', tenant: 'org_a', auth: 'bearer' },
      json,
      body: JSON.stringify(json),
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
    },
  }) as unknown as ReceiptTranscriptEntry

test('the shared veto holds on a clipped walk with no foreign marker and lifts on one seen', () => {
  const holds = (json: unknown): boolean =>
    holdsOwnTenantOnlyVeto(scanTenantMarkers(json), t => t === 'org_a')
  assert.equal(scanTenantMarkers(OWN_LATE).markers.size, 0)
  assert.equal(holds(OWN_LATE), true)
  assert.equal(holds(FOREIGN_FIRST), false)
  assert.equal(holds({ tenantId: 'org_a' }), true)
  assert.equal(holds({ visibility: 'public' }), false, 'a whole walk without markers proves none')
})

// The target carries no path id and no arguments, so no binding rule reads (and rejects) the clipped readback first.
test('proof receipt: a clipped own-tenant readback never clears the target stub', () => {
  const stub = (readback: unknown): boolean =>
    isUnverifiedTargetProbeStub(
      {
        vulnClass: 'cross_tenant_write',
        target: { origin: 'http://127.0.0.1:4410', method: 'POST', pathAndQuery: ROUTE },
      } as unknown as Parameters<typeof isUnverifiedTargetProbeStub>[0],
      [entry('prb', 1, 'probe', 'POST', { ok: true }), entry('rb', 2, 'control', 'GET', readback)],
    )
  assert.equal(stub(OWN_LATE), true)
  assert.equal(stub(FOREIGN_FIRST), false)
})

test('terminal disclosure: a clipped terminal with no foreign marker reads as own-tenant only', () => {
  const analyze = (json: unknown) =>
    analyzeCrossTenantTerminalEvidence(
      entry('prb', 1, 'probe', 'GET', json) as unknown as HostTranscriptEntry,
      new Set(['org_a']),
      false,
      true,
      [],
      false,
      false,
    )
  assert.equal(analyze(OWN_LATE).ownTenantOnly, true)
  assert.equal(analyze(OWN_LATE).crossTenantSatisfied, false)
  assert.equal(analyze(FOREIGN_FIRST).ownTenantOnly, false)
  assert.equal(analyze(FOREIGN_FIRST).crossTenantSatisfied, true)
})

test('a text scan past its line or body ceiling is clipped only when a known tenant line went unread', () => {
  const known = new Set(['org_a'])
  const holds = (body: string): boolean =>
    holdsOwnTenantOnlyVeto(scanTenantMarkers(undefined, body, false, known), t => t === 'org_a')
  const pad = Array.from({ length: 300 }, (_, i) => `row${i}=0`).join('\n')
  assert.equal(holds(`name=Q\ntenant_id=org_a`), true)
  assert.equal(holds(`name=Q\n${pad}\ntenant_id=org_a`), true)
  assert.equal(holds(`name=${'q'.repeat(66000)}\ntenant_id=org_a`), true)
  const rows = Array.from({ length: 200 }, (_, i) => `r${i},`).join('\n')
  assert.equal(holds(`name,tenant_id\n${rows}\nQ,org_a`), true)
  assert.equal(holds(`name=Q\n${pad}\nvisibility=public`), false, 'a long text naming no tenant')
  const late = scanTenantMarkers(undefined, `name=Q\n${pad}\ntenant_id=org_a`, false, known)
  assert.equal(late.markers.size, 0, 'an unread marker is never credited')
})

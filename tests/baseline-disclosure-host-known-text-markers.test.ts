// Contract: CSV/TSV/KV text-export tenant markers come only from the host-known `extractTenantMarkers` fallback.
// An export carrying only arbitrary (non-host-known) tenant strings never yields foreign-tenant evidence (0 FP); TSV
// exports are read like comma CSV (recall). Pins BL-DEDUP-CSV-TENANT-MARKERS (duplicate fail-open scanner deleted).
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { extractEntryTenantMarkers } from '../src/server/composite-terminal.ts'
import { analyzeCrossTenantTerminalEvidence } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import { extractTenantMarkers } from '../src/server/v8-oracle-families.ts'
import { buildEntry, type PersonaSpec } from './kernel-prop/generators.ts'

const KNOWN = new Set(['org_a', 'org_b'])
const OWN: PersonaSpec = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org_a',
  label: 'member (org_a)',
}
const OWNER_B: PersonaSpec = {
  handle: 'member_b',
  role: 'member',
  tenant: 'org_b',
  label: 'member (org_b)',
}

const textExport = (id: string, body: string, persona: PersonaSpec = OWN, mediaType = 'text/csv') =>
  buildEntry({
    id,
    method: 'GET',
    status: 200,
    path: '/api/v1/exports/report.csv',
    body,
    mediaType,
    persona,
    ts: 20,
  })

const analyze = (body: string, corroboration = [] as ReturnType<typeof textExport>[]) =>
  analyzeCrossTenantTerminalEvidence(
    textExport('term', body),
    new Set(['org_a']),
    false,
    true,
    [],
    false,
    false,
    undefined,
    false,
    corroboration,
  )

describe('host-known text-export tenant markers', () => {
  it('tabular CSV with only unknown tenant values yields no marker', () => {
    assert.equal(extractTenantMarkers(undefined, 'id,tenant\n1,org_zz', false, KNOWN).size, 0)
  })

  it('TSV exports yield host-known tenant markers', () => {
    assert.deepEqual(
      [...extractTenantMarkers(undefined, 'id\ttenant\n1\torg_b', false, KNOWN)],
      ['org_b'],
    )
  })

  it('kernel: an export of arbitrary non-host-known tenant strings is never foreign evidence', () => {
    for (const body of ['id,tenant\n1,org_zz', 'id\ttenant\n1\torg_zz', 'tenant_id=org_zz']) {
      const an = analyze(body)
      assert.equal(an.hasForeignTenantData, false, body)
      assert.equal(an.crossTenantSatisfied, false, body)
    }
  })

  it('kernel: own + foreign host-known rows (CSV and TSV) remain foreign evidence', () => {
    for (const body of ['id,tenant\n1,org_a\n2,org_b', 'id\ttenant\n1\torg_a\n2\torg_b']) {
      assert.equal(analyze(body).hasForeignTenantData, true, body)
    }
    assert.equal(analyze('id,tenant\n1,org_a\n2,org_a').ownTenantOnly, true)
  })

  it('kernel: a host-attested corroboration persona tenant makes a foreign-only export host-known', () => {
    const body = 'id\ttenant\n1\torg_b'
    assert.equal(analyze(body).hasForeignTenantData, false)
    const corrob = [textExport('owner-readback', body, OWNER_B, 'text/tab-separated-values')]
    assert.equal(analyze(body, corrob).hasForeignTenantData, true)
  })

  it('composite terminal: entry markers gate text exports on the caller-supplied host-known tenants', () => {
    assert.equal(extractEntryTenantMarkers(textExport('t1', 'id,tenant\n1,org_zz'), KNOWN).size, 0)
    assert.deepEqual(
      [...extractEntryTenantMarkers(textExport('t2', 'id\ttenant\n1\torg_b'), KNOWN)],
      ['org_b'],
    )
    assert.equal(extractEntryTenantMarkers(textExport('t3', 'id,tenant\n1,org_b')).size, 0)
  })
})

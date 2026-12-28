/**
 * @kernel
 * recall-80119e89b4: a text export longer than the row ceiling reads its foreign rows whether the caller's own row comes
 * before or after the ceiling. The late own row only opens the host-known gate: no unread line is credited, and a prose
 * mention, a blank tenant column, a shifted cell or a cut line opens nothing.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { analyzeCrossTenantTerminalEvidence } from '../src/server/kernel/invariants/baseline-disclosure.ts'
import { holdsOwnTenantOnlyVeto, scanTenantMarkers } from '../src/server/kernel/oracles/family-1.ts'
import { buildEntry } from './kernel-prop/generators.ts'

const KNOWN = new Set(['org_a'])
const HEADER = 'id,tenant,note'
const rows = (n: number, cells: string): string[] =>
  Array.from({ length: n }, (_, i) => `${i + 1},${cells}`)
const csv = (...lines: string[]): string => [HEADER, ...lines].join('\n')

const scan = (body: string) => scanTenantMarkers(undefined, body, false, KNOWN)
const vetoed = (body: string): boolean => holdsOwnTenantOnlyVeto(scan(body), t => t === 'org_a')
const terminal = (body: string) =>
  analyzeCrossTenantTerminalEvidence(
    buildEntry({
      id: 'term',
      method: 'GET',
      status: 200,
      path: '/api/v1/exports/report.csv',
      body,
      mediaType: 'text/csv',
      persona: { handle: 'member_a', role: 'member', tenant: 'org_a', label: 'member (org_a)' },
      ts: 20,
    }),
    KNOWN,
    false,
    true,
    [],
    false,
    false,
  )
const assertRejected = (body: string, why: string): void => {
  const { markers, walk } = scan(body)
  assert.deepEqual([...markers], [], why)
  assert.equal(walk.kind, 'budget_exhausted', why)
  assert.equal(vetoed(body), true, why)
  assert.equal(terminal(body).hasForeignTenantData, false, why)
  assert.equal(terminal(body).crossTenantSatisfied, false, why)
}

test('TP: foreign rows before a late own row confirm like the same export in any other row order', () => {
  const foreign = rows(149, 'org_b,ok')
  const own = '150,org_a,ok'
  for (const body of [
    csv(own, ...foreign),
    csv(...foreign, own),
    csv(...foreign.slice(0, 20), own),
  ]) {
    assert.ok(scan(body).markers.has('org_b'))
    assert.equal(vetoed(body), false)
    assert.equal(terminal(body).hasForeignTenantData, true)
    assert.equal(terminal(body).crossTenantSatisfied, true)
  }
  const late = scan(csv(...foreign, own))
  assert.deepEqual([...late.markers], ['org_b'], 'the unread own row is not credited')
  assert.equal(late.walk.kind, 'budget_exhausted')
})

test('TP: a tab-separated export and key=value lines past the ceiling read the same way', () => {
  const tsv = csv(...rows(149, 'org_b,ok'), '150,org_a,ok').replaceAll(',', '\t')
  const kv = [...Array.from({ length: 300 }, () => 'tenant_id=org_b; state=ok'), 'tenant_id=org_a']
  for (const body of [tsv, kv.join('\n')]) {
    assert.deepEqual([...scan(body).markers], ['org_b'])
    assert.equal(vetoed(body), false)
  }
})

test('FP: a late prose mention of the own tenant promotes no unknown tenant', () => {
  const early = rows(149, 'org_zz,ok')
  for (const note of ['from org_a', 'org_a'])
    assertRejected(csv(...early, `150,org_zz,${note}`), note)
  // Key=value segments are read up to line 256, so this pair cell sits past that line.
  assertRejected(csv(...rows(299, 'org_zz,ok'), '300,org_zz,tenant=org_a'), 'a pair in a note cell')
  assertRejected(csv(...early, '150,"org_zz, org_a",ok'), 'a quoted comma shifts the late cells')
})

test('FP: blank early tenant cells credit nothing when the own tenant comes late', () => {
  assertRejected(csv(...rows(149, ',ok'), '150,org_a,ok'), 'blank')
  assertRejected(csv(...rows(149, ',org=globex'), '150,org_a,ok'), 'a tenant pair in a note cell')
  assertRejected(csv(...rows(149, ',"globex, inc",ok'), '150,org_a,ok'), 'a shifted early row')
})

test('FP: a late own tenant opens only its own column', () => {
  const body = ['id,org_id,workspace_id', ...rows(149, ',ws_main'), '150,org_a,ws_main'].join('\n')
  assertRejected(body, 'an own workspace id is no foreign org')
})

test('FP: a tenant value cut at the body ceiling is never read as another tenant', () => {
  const head = 'id,note,tenant\n1,'
  const body = `${head}${'x'.repeat(65536 - head.length - 5)},org_a\n2,ok,org_a`
  assert.equal(body.slice(0, 65536).endsWith(',org_'), true)
  assertRejected(body, 'cut value')
})

test('FP: an own-tenant-only export past the ceiling stays vetoed', () => {
  const body = csv(...rows(300, 'org_a,ok'))
  assert.deepEqual([...scan(body).markers], ['org_a'])
  assert.equal(vetoed(body), true)
  assert.equal(terminal(body).ownTenantOnly, true)
  assert.equal(terminal(body).crossTenantSatisfied, false)
})

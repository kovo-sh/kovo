// @kernel @fixes kernel-r305-qa-recall-80119e-1d31888e7759-p0-7aececf511 kernel-r305-qa-recall-80119e-1d31888e7759-p0-839da88bdb
/**
 * R3-05 closed loop: in a text export past the row ceiling, a line of a quoted note, a second table or a quoted comma is no
 * tenant cell. It neither opens the host-known gate nor is credited as a foreign tenant. Since c60-ecc228d984 no own tenant
 * past the ceiling opens that gate at all, a whole late row included. Family `r305_cu_late_known_quoted_prose` builds those
 * exports from a confirming round.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CU_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cu-late-known-quoted-prose-abbab05a07b3.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { scanTenantMarkers } from '../src/server/kernel/oracles/family-1.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const caseOf = (id: string): CorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, id)
  return found
}
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cu_late_known_quoted_prose',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
const HEADER = 'id,tenant,note'
const rows = (n: number, cells: string): string[] =>
  Array.from({ length: n }, (_, i) => `${i + 1},${cells}`)

/** The landed FP pin's round, answering `lines` instead. */
const base = caseOf('qa-recall-80119e89b4-family1-late-known-fp')
const serving = (...lines: string[]): CorpusCase => ({
  ...base,
  exchanges: base.exchanges.map(x =>
    x.id === 'hop2_prb' ? { ...x, body: `${lines.join('\n')}\n` } : x,
  ),
})
const crossing = serving(HEADER, '150,acme,ok', ...rows(149, 'globex,ok'))
const quoted = rows(149, 'globex,"moved, twice\n\nby ""ops"", today"')

test('TP twin: a foreign export with an early own row confirms, quoted multi-line notes included', () => {
  for (const c of [crossing, serving(HEADER, '150,acme,"a, b"', ...quoted)])
    assert.deepEqual(replayCase(c), { confirmed: true, reason: 'confirmed' })
})

test('stated limit: the same export with its own row past the ceiling rejects', () => {
  for (const c of [
    serving(HEADER, ...rows(149, 'globex,ok'), '150,acme,ok'),
    serving(HEADER, ...quoted, '150,acme,"a, b"'),
  ])
    assert.equal(replayCase(c).confirmed, false)
})

test('FP: every variant is registered and turns the crossing into an export that rejects', () => {
  assert.deepEqual(
    points.map(p => `${p.name}/${p.variant}`).sort(),
    Object.entries(R305_CU_VARIANTS)
      .flatMap(([name, vs]) => vs.map(v => `${name}/${v}`))
      .sort(),
  )
  for (const p of points) {
    const twin = twinOf(p, crossing)
    assert.ok(twin, `${p.name}/${p.variant} applies`)
    assert.equal(replayCase(twin).confirmed, false, `${p.name}/${p.variant}`)
    assert.equal(twinOf(p, twin), null, `${p.name}/${p.variant} never mutates twice`)
  }
})

test('FP: no mutant of any confirming corpus round confirms', () => {
  let applied = 0
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, `${p.variant} ${c.id}`)
    }
  assert.ok(applied > 0)
})

test('FP: every pin rejects', () => {
  for (const pin of [
    'quoted-prose-gate-abbab05a07b3',
    'quoted-prose-credit-abbab05a07b3',
    'quoted-separator-pair-4f9307745d',
    'padded-footer-4f9307745d',
  ])
    assert.equal(replayCase(caseOf(`r305-late-known-${pin}-fp`)).confirmed, false, pin)
})

test('FP: prose lines of key=value and single-quoted exports open nothing', () => {
  const known = new Set(['acme'])
  const pairs = Array.from({ length: 300 }, () => 'tenant_id=org_zz; state=ok')
  const table = [HEADER, ...rows(149, 'org_zz,ok')]
  const markers = (lines: readonly string[]): string[] => [
    ...scanTenantMarkers(undefined, lines.join('\n'), false, known).markers,
  ]
  assert.deepEqual(markers([...pairs, 'note="moved from', 'tenant_id=acme', 'today"']), [])
  assert.deepEqual(markers([...pairs, 'note: |', '  tenant_id: acme']), [])
  assert.deepEqual(markers([...table, "150,org_zz,'moved", "from,acme,today'"]), [])
  assert.deepEqual(markers([...table, ',,', 'ref,owner,total', '1,acme,9']), [])
  for (const tail of [
    'state=ok; note="ref=7; tenant_id=acme; was=old"',
    "state=ok; note='ref=7; tenant_id=acme; was=old'",
    'state=ok; note="say \\"hi; tenant_id=acme; by=\\"ops"',
    'url=/x?a=1&tenant_id=acme&b=2',
    'note=moved from \\\ntenant_id=acme',
  ])
    assert.deepEqual(markers([...pairs, tail]), [], tail)
  for (const tail of ['Exported for,acme,', 'ref,customer,total\n1,acme,9'])
    assert.deepEqual(markers([...table, tail]), [], tail)
  for (const own of ['tenant_id=acme', 'tenant_id="acme"; note="x; y=1"']) {
    assert.deepEqual(markers([...pairs, own]), [], own)
    assert.deepEqual(markers([own, ...pairs]).sort(), ['acme', 'org_zz'], own)
  }
})

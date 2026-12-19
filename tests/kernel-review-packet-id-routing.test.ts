/**
 * Closest-pin bases follow the real parity pin's id routing (`caseVerdict` regex families AND id-keyed pin tables):
 *   - prefix-free `TENANCY_PINS` / `INTRA_RBAC_PINS` corpus cases are never self-replayable scaffold bases;
 *   - every self-replayable FP pin carries a JSON-route signature (never an id-routed oracle signature);
 *   - the real scaffolder CLI rejects such a base and a prefix-free id-routed `--id`.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { corpusPinSummary, isIdRoutedCaseId } from '../scripts/lib/kernel-review-packet.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PARITY = join(REPO_ROOT, 'tests/parity')
const SCRIPT = join(REPO_ROOT, 'scripts/scaffold-parity-pin.mts')
/** Prefix-free keys of the parity pin's id-keyed tables (tenancy literal, tenancy spread, intra-tenant RBAC spread). */
const TABLE_ROUTED = [
  'r305-secondary-fk-lossy-double-snowflake-fp',
  'r305-secondary-fk-shared-suffix-id-fp',
  'r305-c60-pre-seal-adapter-seq-order-grant-fp',
  'r305-grant-scope-public-share-fp',
  'c10-fp-rbac-same-principal-credential',
]
/** Verdict-route prefixes of the id-routed parity oracles' pinned signatures. */
const ID_ROUTE_SIGNATURES = ['tenancy_canary/', 'intra_tenant_rbac_bfla/', 'field_scope_rls/']

const corpus = (id: string) => readFileSync(join(PARITY, 'corpus', `${id}.json`), 'utf8')

describe('closest-pin bases follow the parity pin id routing', () => {
  test('prefix-free id-keyed table cases are id-routed and never self-replayable', () => {
    for (const id of TABLE_ROUTED) {
      assert.equal(isIdRoutedCaseId(id), true, id)
      assert.equal(corpusPinSummary(corpus(id))?.selfReplayable, false, id)
    }
    assert.equal(isIdRoutedCaseId('v11-k2a-field-scope-new-fp'), true)
    assert.equal(isIdRoutedCaseId('r305-unrouted-new-case-fp'), false)
  })

  test('an inline tenancyPin case routes to the tenancy oracle and is never self-replayable', () => {
    const doc = JSON.parse(corpus('r305-qa-s3-soundness-p1s-fp')) as Record<string, unknown>
    assert.equal(isIdRoutedCaseId(String(doc.id)), false)
    assert.equal(corpusPinSummary(JSON.stringify(doc))?.selfReplayable, false)
    const { tenancyPin: _pin, ...receiptOnly } = doc
    assert.equal(corpusPinSummary(JSON.stringify(receiptOnly))?.selfReplayable, true)
  })

  test('every self-replayable FP pin carries a JSON-route signature', () => {
    const leaks: string[] = []
    for (const f of readdirSync(join(PARITY, 'corpus')).filter(n => n.endsWith('.json'))) {
      const s = corpusPinSummary(readFileSync(join(PARITY, 'corpus', f), 'utf8'))
      const pinPath = join(PARITY, 'pin-signatures', f)
      if (!s?.selfReplayable || s.side !== 'fp' || !existsSync(pinPath)) continue
      const sig = (JSON.parse(readFileSync(pinPath, 'utf8')) as { signature: string }).signature
      if (ID_ROUTE_SIGNATURES.some(p => sig.startsWith(p))) leaks.push(`${s.id}: ${sig}`)
    }
    assert.deepEqual(leaks, [])
  })
})

describe('scaffold-parity-pin CLI rejects table-routed ids (real process)', () => {
  const run = (t: TestContext, args: readonly string[]) =>
    spawnAsync(t, process.execPath, [SCRIPT, ...args], { cwd: REPO_ROOT, timeout: 20_000 })
  const out = (t: TestContext) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-scaffold-routing-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  const covers = 'src/server/kernel/oracles/tenancy-canary.ts'

  test('a prefix-free tenancy-table base is refused', async t => {
    const res = await run(t, [
      ...['--from', TABLE_ROUTED[0]!, '--id', 'r305-scaffold-routing-clone-fp'],
      ...['--covers', covers, '--out-dir', out(t), '--dry-run'],
    ])
    assert.equal(res.status, 1, res.stdout)
    assert.match(res.stderr, /--from must replay from its own JSON/)
  })

  test('a prefix-free tenancy-table --id is refused', async t => {
    const res = await run(t, [
      ...['--from', 'a2-universal-primitive-cache-control-spoof-neon-fp', '--id', TABLE_ROUTED[1]!],
      ...['--covers', covers, '--out-dir', out(t), '--dry-run'],
    ])
    assert.equal(res.status, 1, res.stdout)
    assert.match(res.stderr, /id-routed case families need a parity test table entry/)
  })
})

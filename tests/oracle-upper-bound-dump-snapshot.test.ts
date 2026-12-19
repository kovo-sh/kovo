/**
 * `--dump-snapshot` contract for `scripts/oracle-upper-bound.ts` (`$0`, hermetic, 127.0.0.1 only):
 *
 *   1. Selection binds to the settled verdict: a capsule family the attempt ROUTE's settlement seals (kernel names vs
 *      route names) AND the same `verdict.confirmed`, else `null` (no cross-oracle fallback).
 *   2. The dump is the stored capsule verbatim (codec tags intact), atomically written `0o600`; `null` when absent.
 *   3. End to end through `--mode loopback`: the real Execution seals a capsule that replays through the pure kernel.
 *   4. A multi-case selection is a usage error (exit 2), checked on the real spawned CLI.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import type { UpperBoundAttemptAttribution } from '../scripts/lib/upper-bound-external-case.ts'
import {
  capsuleSealableByRoute,
  extractRunKernelSnapshot,
  writeSnapshotDump,
  type UpperBoundSnapshotStore,
} from '../scripts/lib/upper-bound-snapshot-dump.ts'
import { main } from '../scripts/oracle-upper-bound.ts'
import type { KernelInputSnapshotRow } from '../src/server/store.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  type KernelInputSnapshotV1,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')

const capsule = (oracle: string, tag: string, confirmed: boolean) => ({
  schemaVersion: 1,
  oracle,
  tag,
  facts: [],
  claims: { probe: 'p' },
  canaries: [],
  verdict: { confirmed },
})

const row = (
  attemptIndex: number,
  oracle: string,
  snapshotJson: string,
): KernelInputSnapshotRow => ({
  id: `kis-${attemptIndex}`,
  runId: 'run-1',
  attemptIndex,
  oracle,
  opId: null,
  outcome: 'rejected',
  reasonCode: null,
  snapshotJson,
  createdAt: '2026-01-01T00:00:00.000Z',
})

const storeOf = (rows: readonly KernelInputSnapshotRow[]): UpperBoundSnapshotStore => ({
  listKernelInputSnapshots: runId => rows.filter(r => r.runId === runId),
  readKisExchange: () => null,
})

const unscored: UpperBoundAttemptAttribution = { kind: 'unscored', reason: 'contract_not_run' }

const scratch = (t: { after(fn: () => void): void }, prefix: string): string => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const attributed = (oracle: string, confirmed: boolean): UpperBoundAttemptAttribution => ({
  kind: 'attributed',
  oracle,
  confirmed,
  detail: {},
  familyOrRule: confirmed ? 'rule' : null,
})

test('live-rejected case never dumps an unrelated confirmed capsule (rep12 false replay fpP0)', () => {
  // squidapp-case-006 / audioapp-clean-twin-003 shape: the settled oracle sealed no capsule of its own, while
  // auto-matrix / floor probes sealed confirmed capsules for other oracles (and the old latest-capsule fallback won).
  const store = storeOf([
    row(0, 'tenancy_canary', JSON.stringify(capsule('tenancy_canary', 'matrix-confirmed', true))),
    row(1, 'oob_custody', JSON.stringify(capsule('oob_custody', 'unrelated-confirmed', true))),
  ])
  assert.equal(extractRunKernelSnapshot(store, 'run-1', attributed('compute_expr', false)), null)
  // Same oracle, but only an earlier CONFIRMED capsule: its verdict disagrees with the settled rejection -> null.
  assert.equal(extractRunKernelSnapshot(store, 'run-1', attributed('tenancy_canary', false)), null)
  // The settled oracle's own rejecting capsule is exported even when a later confirmed capsule exists.
  const withReject = storeOf([
    row(0, 'tenancy_canary', JSON.stringify(capsule('tenancy_canary', 'settled-reject', false))),
    row(1, 'tenancy_canary', JSON.stringify(capsule('tenancy_canary', 'later-confirmed', true))),
    row(2, 'oob_custody', JSON.stringify(capsule('oob_custody', 'unrelated-confirmed', true))),
  ])
  const got = extractRunKernelSnapshot(withReject, 'run-1', attributed('tenancy_canary', false))
  assert.equal((got as { tag: string }).tag, 'settled-reject')
  assert.equal((got as { verdict: { confirmed: boolean } }).verdict.confirmed, false)
})

test('live-confirmed case dumps its own latest matching confirmed capsule; invalid rows never win', () => {
  const store = storeOf([
    row(0, 'flow_canary', JSON.stringify(capsule('flow_canary', 'floor-0', true))),
    row(1, 'tenancy_canary', JSON.stringify(capsule('tenancy_canary', 'settled', true))),
    row(2, 'tenancy_canary', JSON.stringify(capsule('tenancy_canary', 'later-reject', false))),
    row(3, 'flow_canary', JSON.stringify(capsule('flow_canary', 'floor-3', true))),
    row(4, 'tenancy_canary', '{not json'),
  ])
  const got = extractRunKernelSnapshot(store, 'run-1', attributed('tenancy_canary', true))
  assert.equal((got as { tag: string }).tag, 'settled')
  assert.equal((got as { verdict: { confirmed: boolean } }).verdict.confirmed, true)
})

test('route attempts keep the kernel-named capsules their settlement seals (write, RBAC, XSS)', () => {
  const sealed: ReadonlyArray<readonly [string, string]> = [
    // cross_tenant_write settles through the tenancy kernel and its causal delta veto.
    ['tenancy_canary', 'cross_tenant_write'],
    ['causal_authz', 'cross_tenant_write'],
    ['tenancy_canary', 'cross_tenant_read'],
    ['tenancy_canary', 'tenancy_handle_squat'],
    // intra_tenant_rbac: the RBAC kernel persists `access_control`; causal + refused-then-done scenarios also seal.
    ['access_control', 'intra_tenant_rbac'],
    ['causal_authz', 'intra_tenant_rbac'],
    ['same_tenant_refused_then_done', 'intra_tenant_rbac'],
    // xss_* settle only through attested browser execution.
    ['browser_exec', 'xss_stored'],
    ['browser_exec', 'xss_reflected'],
    ['browser_exec', 'xss_dom'],
    ['header_contract', 'header_contract'],
    ['header_contract', 'open_redirect'],
    ['oob_custody', 'oob_custody'],
    ['oob_custody', 'ssrf'],
    ['causal_authz', 'protocol_state'],
    ['causal_authz', 'sensitive_disclosure'],
  ]
  for (const [capsuleOracle, attempt] of sealed)
    assert.equal(
      capsuleSealableByRoute(capsuleOracle, attempt),
      true,
      `${capsuleOracle} @ ${attempt}`,
    )
  // End to end through selection (rep13 regression: write / RBAC cassettes were all dropped).
  const store = storeOf([
    row(0, 'tenancy_canary', JSON.stringify(capsule('tenancy_canary', 'write-tc', true))),
    row(1, 'access_control', JSON.stringify(capsule('access_control', 'rbac-ac', false))),
    row(2, 'header_contract', JSON.stringify(capsule('header_contract', 'unrelated', true))),
  ])
  const tagOf = (attempt: string, confirmed: boolean) =>
    (
      extractRunKernelSnapshot(store, 'run-1', attributed(attempt, confirmed)) as {
        tag: string
      } | null
    )?.tag
  assert.equal(tagOf('cross_tenant_write', true), 'write-tc')
  assert.equal(tagOf('intra_tenant_rbac', false), 'rbac-ac')
  assert.equal(tagOf('intra_tenant_rbac', true), undefined)
})

test('unrelated cross-oracle capsules are still excluded', () => {
  const excluded: ReadonlyArray<readonly [string, string]> = [
    ['header_contract', 'cross_tenant_write'],
    ['browser_exec', 'cross_tenant_write'],
    ['oob_custody', 'cross_tenant_write'],
    ['tenancy_canary', 'xss_stored'],
    ['access_control', 'cross_tenant_read'],
    ['tenancy_canary', 'intra_tenant_rbac'],
    ['causal_authz', 'xss_stored'],
    ['causal_authz', 'oob_custody'],
    ['browser_exec', 'header_contract'],
    // A shared `terminal` settlement never lets one terminal route adopt another's capsule.
    ['oob_custody', 'auth_bypass'],
    // Floor / legacy families no prove settlement taps, and unknown capsule names.
    ['flow_canary', 'cross_tenant_read'],
    ['matrix_sweep', 'cross_tenant_read'],
    ['economic_conservation', 'protocol_state'],
    ['not_a_family', 'cross_tenant_read'],
    ['tenancy_canary', 'compute_expr'],
  ]
  for (const [capsuleOracle, attempt] of excluded)
    assert.equal(
      capsuleSealableByRoute(capsuleOracle, attempt),
      false,
      `${capsuleOracle} @ ${attempt}`,
    )
  const store = storeOf([
    row(0, 'header_contract', JSON.stringify(capsule('header_contract', 'hc', true))),
    row(1, 'browser_exec', JSON.stringify(capsule('browser_exec', 'be', true))),
  ])
  assert.equal(
    extractRunKernelSnapshot(store, 'run-1', attributed('cross_tenant_write', true)),
    null,
  )
})

test('planted-row slots: a legacy SWEEP2 capsule exports verbatim; an undecodable slot is never selected', () => {
  const ROW = { table: 'items', pk: 'pk-7' }
  const withCanary = (tag: string, canary: Record<string, unknown>) => ({
    ...capsule('tenancy_canary', tag, true),
    canaries: [
      { value: 'v', purpose: 'victim_seed', ownerPersona: 'a', ownerTenant: 't', ...canary },
    ],
  })
  const legacy = withCanary('legacy', { plantedRow: ROW })
  const store = storeOf([row(0, 'tenancy_canary', JSON.stringify(legacy))])
  // Read compat: the untagged row stays `legacy_pk_only` (never upgraded to a custody tag); the dump is the capsule the
  // single reader hydrated, re-encoded self-contained (`kis-tagged/v1`).
  assert.deepEqual(extractRunKernelSnapshot(store, 'run-1', attributed('tenancy_canary', true)), {
    ...legacy,
    codec: 'kis-tagged/v1',
  })
  const custody = withCanary('custody', { plantedRow: ROW, plantedRowSlot: 'custody' })
  const malformed = withCanary('malformed', { plantedRow: { table: 'items' } })
  const mixed = storeOf([
    row(0, 'tenancy_canary', JSON.stringify(custody)),
    row(1, 'tenancy_canary', JSON.stringify(malformed)),
  ])
  const got = extractRunKernelSnapshot(mixed, 'run-1', attributed('tenancy_canary', true))
  assert.equal((got as { tag: string }).tag, 'custody')
})

test('c111 W0-B: a kis-cas/v3 row dumps self-contained (bodies hydrated + digest-verified, none cited)', () => {
  const rows: KernelInputSnapshotRow[] = []
  const bodies = new Map<string, string>()
  const store: UpperBoundSnapshotStore = {
    listKernelInputSnapshots: () => rows,
    readKisExchange: (_runId, sha256) => bodies.get(sha256) ?? null,
  }
  const html = `<html>${'<p>catalog row</p>'.repeat(2000)}</html>`
  const big = {
    ...capsule('tenancy_canary', 'v3', true),
    facts: [{ exchangeId: 'p', seq: 0, origin: 'https://a.example', body: html }],
  }
  saveKernelInputSnapshot(
    {
      insertKernelInputSnapshot: insert => {
        for (const e of insert.exchanges) bodies.set(e.sha256, e.body)
        const r = {
          ...row(rows.length, insert.oracle, insert.snapshotJson),
          outcome: insert.outcome,
        }
        rows.push(r)
        return r
      },
    },
    big as unknown as KernelInputSnapshotV1,
    { runId: 'run-1' },
  )
  assert.equal(bodies.size, 1)
  assert.equal(rows[0]!.snapshotJson.includes(html), false)
  const dumped = extractRunKernelSnapshot(store, 'run-1', attributed('tenancy_canary', true))
  const parsed = parseKernelInputSnapshot(JSON.stringify(dumped))
  assert.ok(parsed, 'the dump replays with no kis_exchanges backing')
  assert.equal((parsed.facts[0] as unknown as { body: string }).body, html)
  // A tampered body is never exported (the row fails its digest, so nothing is selected).
  bodies.set([...bodies.keys()][0]!, `${html} `)
  assert.equal(extractRunKernelSnapshot(store, 'run-1', attributed('tenancy_canary', true)), null)
})

test('unscored runs and runs without capsules dump null, written atomically as JSON', t => {
  const store = storeOf([
    row(0, 'tenancy_canary', JSON.stringify(capsule('tenancy_canary', 'confirmed', true))),
  ])
  assert.equal(extractRunKernelSnapshot(store, 'run-1', unscored), null)
  assert.equal(
    extractRunKernelSnapshot(store, 'run-other', attributed('tenancy_canary', true)),
    null,
  )
  const out = join(scratch(t, 'ub-dump-unit-'), 'nested', 'snap.json')
  writeSnapshotDump(out, null)
  assert.equal(readFileSync(out, 'utf8'), 'null\n')
  assert.equal(statSync(out).mode & 0o777, 0o600)
})

test('--dump-snapshot on a loopback case exports a capsule the pure kernel replays', async t => {
  const out = join(scratch(t, 'ub-dump-e2e-'), 'snap.json')
  const code = await main(
    ['--mode', 'loopback', '--case', 'loopback-bola-read-a-vuln', '--dump-snapshot', out],
    () => undefined,
  )
  assert.equal(code, 0)
  const dumped: unknown = JSON.parse(readFileSync(out, 'utf8'))
  assert.ok(dumped !== null && typeof dumped === 'object', 'a sealed capsule is exported, not null')
  const snapshot = parseKernelInputSnapshot(JSON.stringify(dumped))
  assert.ok(snapshot, 'the dump is a valid KernelInputSnapshotV1')
  const replayed = evaluateSnapshot(snapshot)
  assert.ok(replayed, `oracle ${snapshot.oracle} replays offline`)
  assert.equal(replayed.confirmed, snapshot.verdict.confirmed)
  assert.equal(
    snapshot.verdict.confirmed,
    true,
    'the live-confirmed vuln case exports its confirming capsule',
  )
})

test('--dump-snapshot with a multi-case selection is a usage error (real CLI, exit 2)', async t => {
  const out = join(scratch(t, 'ub-dump-multi-'), 'snap.json')
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [RUNNER, '--mode', 'loopback', '--dump-snapshot', out],
    { stdio: ['ignore', 'ignore', 'pipe'], env },
  )
  let stderr = ''
  child.stderr?.on('data', c => (stderr += String(c)))
  const code = await new Promise<number | null>((done, fail) => {
    child.on('error', fail)
    child.on('close', done)
  })
  assert.equal(code, 2)
  assert.match(stderr, /--dump-snapshot requires a single case/)
})

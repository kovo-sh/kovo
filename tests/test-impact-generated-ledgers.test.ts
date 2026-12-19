// Generated ledger / manifest / baseline JSONs route to their governing contract, ratchet, and parity suites in the
// merge-gate graph lane (`kernelScope: 'pre-enqueue-closure'`, as `scripts/lib/gate-graph-select.mts` calls it)
// instead of the full fast inventory. Genuine global-risk files (package/tsconfig manifests, gate harness, unknown
// root config, unregistered ledgers) stay fail-closed FULL.
// Kernel-metadata and fail-closed lanes: `tests/test-impact-generated-ledgers-kernel-and-global-risk.test.ts`;
// shared routing table: `tests/helpers/slow-split-generated-ledger-routes.ts`.
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { dataFileRoute, listFastTests } from '../scripts/lib/test-impact.ts'
import {
  DROP_IN,
  EXPECTED,
  gateLane,
  MOVE_SUITES,
  ROOT,
} from './helpers/slow-split-generated-ledger-routes.ts'

describe('generated ledger routing in the merge-gate graph lane', () => {
  it('each ledger has a route naming live fast suites (no unknown-file fallback)', () => {
    const universe = new Set(listFastTests(ROOT).universe)
    for (const [file, want] of Object.entries(EXPECTED)) {
      const route = dataFileRoute(file)
      assert.ok(route && route.mode !== 'full', `${file} is routed, not FULL`)
      assert.equal(route.mode, want.mode, file)
      for (const t of want.tests) {
        assert.ok(route.tests.includes(t), `${file} routes ${t}`)
        assert.ok(universe.has(t), `${file}: ${t} is a live fast suite`)
      }
    }
  })

  it('every ledger alone and all together select their suites, never the full inventory', () => {
    const together = gateLane(Object.keys(EXPECTED))
    assert.equal(together.mode, 'scoped', together.reason)
    assert.ok(together.selectedTests.length < together.fastTestCount, 'not the full inventory')
    for (const [file, want] of Object.entries(EXPECTED))
      for (const t of want.tests)
        assert.ok(together.selectedTests.includes(t), `${file} selects ${t}`)

    const dropIn = gateLane([DROP_IN])
    assert.equal(dropIn.mode, 'scoped', dropIn.reason)
    assert.match(dropIn.reason, /^pre-enqueue 1 scoped-json file\(s\), graph-scoped: /)
    for (const t of MOVE_SUITES) assert.ok(dropIn.selectedTests.includes(t), t)
    // Kernel/parity suites join only a kernel lane (arch-w0b-kernel-gov may still be always-on as a repo guard).
    assert.equal(
      dropIn.kernelTouched,
      false,
      'a move-ledger drop-in does not widen to the kernel suite',
    )
  })

  it('worker preflight (real process) selects the drop-in move-ledger suites at hop 1', () => {
    const cli = spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts/lib/preflight-test-select.ts'),
        '--root',
        ROOT,
        '--changed',
        DROP_IN,
        '--jobs',
        '1',
        '--budget-ms',
        '600000',
      ],
      { encoding: 'utf8', env: { ...process.env, KOVO_FAST_TEST_TIMINGS: 'off' }, timeout: 20_000 },
    )
    assert.equal(cli.status, 0, cli.stderr)
    const out = JSON.parse(cli.stdout) as { mode: string; hopsByTest: Record<string, number> }
    assert.equal(out.mode, 'scoped')
    for (const t of MOVE_SUITES) assert.equal(out.hopsByTest[t], 1, t)
  })
})

/**
 * Rung-1 guard (<5s, loopback-free): `file_boundary` host capability is gated per `(oracle, mode)`, never as a
 * whole-oracle lockout, and an unknown mode is refused instead of coerced to `out_of_root_read`.
 *
 *   1. FS-sentinel modes (`out_of_root_read` / `out_of_root_write` / `archive_slip`) fail closed without a sentinel
 *      mount (`fs_sentinel_unavailable`), at preflight (0 sends) and at settlement.
 *   2. `archive_entry_traversal` never depends on the mount: it fails closed with `archive_entry_custody_unavailable`
 *      on every port until the prove transport seals binary response bytes and mints an archive canary.
 *   3. A read-only mount keeps write-mode refusal at the mint / settlement (`fs_sentinel_read_only`), not preflight.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveFsSentinelPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE,
  fileBoundaryModeCapability,
  fileBoundaryOracleCapability,
  settleFileBoundary,
} from '../src/server/verify/coding-prove/prove-file-boundary-settlement.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const UNMOUNTED: ProveFsSentinelPort = { kind: 'unavailable', reason: 'unmounted container' }
const HOST_TMP: ProveFsSentinelPort = {
  kind: 'host_local_tmp',
  reason: 'test_loopback_colocated_target',
}
const READ_ONLY: ProveFsSentinelPort = {
  kind: 'mounted_lab_read_only',
  mount: {} as LabFsSentinelMount,
}
const FS_MODES = ['out_of_root_read', 'out_of_root_write', 'archive_slip'] as const

function reasonOf(s: ReturnType<typeof fileBoundaryModeCapability>): string | null {
  return s.available ? null : s.reason
}

describe('per-mode file_boundary capability', () => {
  test('FS-sentinel modes fail closed without a mount; the route default is out_of_root_read', () => {
    for (const mode of [...FS_MODES, undefined]) {
      assert.equal(
        reasonOf(fileBoundaryModeCapability(mode, UNMOUNTED)),
        'fs_sentinel_unavailable: unmounted container',
      )
      assert.equal(fileBoundaryModeCapability(mode, HOST_TMP).available, true, String(mode))
    }
  })

  test('archive_entry_traversal is refused on its own typed code on every port (mount-independent)', () => {
    for (const fs of [UNMOUNTED, HOST_TMP, READ_ONLY]) {
      const reason = reasonOf(fileBoundaryModeCapability('archive_entry_traversal', fs)) ?? ''
      assert.ok(reason.startsWith(`${ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE}: `), reason)
      assert.doesNotMatch(reason, /fs_sentinel/)
    }
  })

  test('read-only mount: write modes stay a mint / settlement refusal; unknown modes go to the invalid_mode lint', () => {
    for (const mode of FS_MODES)
      assert.equal(fileBoundaryModeCapability(mode, READ_ONLY).available, true)
    assert.equal(fileBoundaryModeCapability('out_of_root_reed', UNMOUNTED).available, true)
  })

  test('oracle-level capability is the union of its modes', () => {
    assert.equal(
      reasonOf(fileBoundaryOracleCapability(UNMOUNTED)),
      'fs_sentinel_unavailable: unmounted container',
    )
    assert.equal(fileBoundaryOracleCapability(HOST_TMP).available, true)
    assert.equal(fileBoundaryOracleCapability(READ_ONLY).available, true)
  })
})

describe('settleFileBoundary validates the mode exhaustively', () => {
  const coreOver = (fsSentinels: ProveFsSentinelPort) =>
    ({
      runId: 'run-fb-modes',
      fsSentinels,
      evidence: { kind: 'unbound', reason: 'x' },
    }) as unknown as ProveHostCore
  const state = () =>
    ({
      round: 1,
      explore: false,
      mints: new Map(),
      exchanges: [],
      deferred: [],
      seq: 1,
    }) as unknown as RoundState
  const settle = (fs: ProveFsSentinelPort, mode: string | undefined) =>
    settleFileBoundary(coreOver(fs), state(), {
      oracle: 'file_boundary',
      script: '',
      ...(mode ? { mode } : {}),
    })

  test('an unknown mode is refused, never coerced to out_of_root_read', () => {
    const out = settle(HOST_TMP, 'out_of_root_reed')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'unknown_file_boundary_mode')
    assert.equal(settle(HOST_TMP, undefined).reasonCode, 'missing_fs_sentinel')
  })

  test('unmounted host: FS modes reject fs_sentinel_unavailable, archive_entry_traversal its own code', () => {
    for (const mode of FS_MODES)
      assert.equal(settle(UNMOUNTED, mode).reasonCode, 'fs_sentinel_unavailable')
    const archive = settle(UNMOUNTED, 'archive_entry_traversal')
    assert.equal(archive.confirmed, false)
    assert.equal(archive.reasonCode, ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE)
    assert.equal(
      settle(HOST_TMP, 'archive_entry_traversal').reasonCode,
      ARCHIVE_ENTRY_CUSTODY_UNAVAILABLE,
    )
  })

  test('read-only mount still refuses write modes at settlement (swallowed mint refusal)', () => {
    assert.equal(settle(READ_ONLY, 'out_of_root_write').reasonCode, 'fs_sentinel_read_only')
    assert.equal(settle(READ_ONLY, 'archive_slip').reasonCode, 'fs_sentinel_read_only')
  })
})

describe('CodingProveHost exposes (oracle, mode) capability end to end', () => {
  const hostOver = (fsSentinels: ProveFsSentinelPort) => {
    let sends = 0
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      fsSentinels,
      runId: 'prove-file-boundary-mode-capability',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true }],
      send: async () => {
        sends += 1
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    return { host, sends: () => sends }
  }

  test('unmounted: FS-backed out_of_root_read is refused at preflight with 0 sends, naming its mode', async () => {
    const { host, sends } = hostOver(UNMOUNTED)
    assert.ok(!host.listOracles().includes('file_boundary'))
    const out = await host.runProofScript({
      oracle: 'file_boundary',
      mode: 'out_of_root_read',
      script: "await kovo.get('alice', '/files?name=a', { role: 'variant' })",
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'oracle_capability_unavailable', JSON.stringify(out))
    assert.match(out.hint ?? '', /fs_sentinel_unavailable: unmounted container/)
    assert.equal(sends(), 0)
    const archive = host.oracleCapabilityStatus('file_boundary', 'archive_entry_traversal')
    assert.equal(archive.available, false)
    assert.match(archive.available ? '' : archive.reason, /^archive_entry_custody_unavailable: /)
  })

  test('mounted: file_boundary is listed and its FS modes pass the gate, the archive mode does not', () => {
    const { host } = hostOver(HOST_TMP)
    assert.ok(host.listOracles().includes('file_boundary'))
    for (const mode of FS_MODES)
      assert.equal(host.oracleCapabilityStatus('file_boundary', mode).available, true)
    assert.equal(
      host.oracleCapabilityStatus('file_boundary', 'archive_entry_traversal').available,
      false,
    )
    assert.equal(host.oracleCapabilityStatus('cross_tenant_read', 'read').available, true)
  })
})

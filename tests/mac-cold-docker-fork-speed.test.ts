/**
 * Rung-1 (<5s, $0) contract of fork speed on a Mac, whose lab forks are all cold-Docker boots:
 *   (a) available memory is what `vm_stat` calls reclaimable, not the few free pages `os.freemem()` counts;
 *   (b) a prewarmed run boots its standby before any round asks, and that memory reading lets the stock deepen;
 *   (c) one round on a clean independent boot is the verdict, a predicted id included; a shared live target needs two.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { freemem, tmpdir, totalmem } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import {
  parseDarwinVmStatAvailBytes,
  readHostAvailMemBytes,
} from '../src/server/runtime/sandbox/worker-backend-docker.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { forkOf, GIB, scriptedForkPool, settle } from './helpers/lab-fork-pool-harness.ts'
import { SEQUENTIAL, sequentialApp } from './helpers/sequential-app-loopback.ts'
import { withEnv } from './helpers/with-env.ts'

useAuthzLoopbackHost()

const PAGE_BYTES = 16_384
const FREE_PAGES = 11_482
const RECLAIMABLE_PAGES = FREE_PAGES + 402_117 + 5_310 + 18_934

/** `vm_stat` as a 16 GiB Apple Silicon host prints it. */
const VM_STAT = `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               11482.
Pages active:                            408243.
Pages inactive:                          402117.
Pages speculative:                         5310.
Pages throttled:                              0.
Pages wired down:                        121944.
Pages purgeable:                          18934.
"Translation faults":                 812345678.
Pages copy-on-write:                   41234567.
Pages zero filled:                    398765432.
Pages reactivated:                      9876543.
Pages purged:                           1234567.
File-backed pages:                       251204.
Anonymous pages:                         564466.
Pages stored in compressor:              312875.
Pages occupied by compressor:             74210.
Decompressions:                         7654321.
Compressions:                          10987654.
Pageins:                               12345678.
Pageouts:                                 54321.
Swapins:                                      0.
Swapouts:                                     0.
`

describe('(a) macOS available memory', () => {
  it('sums the free, inactive, speculative and purgeable pages at the printed page size', () => {
    assert.equal(parseDarwinVmStatAvailBytes(VM_STAT), RECLAIMABLE_PAGES * PAGE_BYTES)
    assert.equal(
      parseDarwinVmStatAvailBytes(VM_STAT.replace(/^Pages purgeable:.*\n/m, '')),
      (RECLAIMABLE_PAGES - 18_934) * PAGE_BYTES,
      'purgeable is optional',
    )
    const intel = VM_STAT.replace('16384', '4096')
    assert.equal(parseDarwinVmStatAvailBytes(intel), RECLAIMABLE_PAGES * 4_096)
  })

  it('answers null for anything else', () => {
    const malformed = {
      empty: '',
      garbage: 'vm_stat: command not found\n',
      'no page size': VM_STAT.replace(/^Mach.*\n/, ''),
      'zero page size': VM_STAT.replace('16384', '0'),
      'no free counter': VM_STAT.replace(/^Pages free:.*\n/m, ''),
      'no inactive counter': VM_STAT.replace(/^Pages inactive:.*\n/m, ''),
      'no speculative counter': VM_STAT.replace(/^Pages speculative:.*\n/m, ''),
      'unreadable purgeable counter': VM_STAT.replace('18934', 'n/a'),
      'all zero': VM_STAT.replace(/^(Pages [a-z -]+:\s+)\d+/gm, '$10'),
    }
    for (const [name, stdout] of Object.entries(malformed))
      assert.equal(parseDarwinVmStatAvailBytes(stdout), null, name)
  })

  /** `readHostAvailMemBytes()` as a Mac runs it, over a `vm_stat` executable with this shell body. */
  const readOnMac = (t: TestContext, body: string): number => {
    const bin = mkdtempSync(join(tmpdir(), 'kovo-vm-stat-'))
    const platform = Object.getOwnPropertyDescriptor(process, 'platform')!
    t.after(() => rmSync(bin, { recursive: true, force: true }))
    writeFileSync(join(bin, 'vm_stat'), `#!/bin/sh\n${body}\n`)
    chmodSync(join(bin, 'vm_stat'), 0o755)
    using _env = withEnv({ PATH: `${bin}:${process.env.PATH ?? ''}` })
    Object.defineProperty(process, 'platform', { ...platform, value: 'darwin' })
    try {
      return readHostAvailMemBytes()
    } finally {
      Object.defineProperty(process, 'platform', platform)
    }
  }

  it('the host reading runs vm_stat', t => {
    const avail = readOnMac(t, `cat <<'EOF'\n${VM_STAT}EOF`)
    assert.equal(avail, RECLAIMABLE_PAGES * PAGE_BYTES)
  })

  it('a vm_stat that fails or prints garbage leaves the free-page reading', t => {
    for (const body of [`cat <<'EOF'\n${VM_STAT}EOF\nexit 1`, 'echo garbage']) {
      const avail = readOnMac(t, body)
      assert.notEqual(avail, RECLAIMABLE_PAGES * PAGE_BYTES)
      assert.ok(avail > 0 && avail <= totalmem(), `${avail}, free now ${freemem()}`)
    }
  })
})

describe('(b) cold-Docker prewarm at t=0', () => {
  /** Boots in flight once a round holds the prewarmed standby of a host with `hostBytes` available. */
  const stockAfterCheckout = async (t: TestContext, hostBytes: number): Promise<number> => {
    const h = scriptedForkPool(t, { hostBytes })
    // Asserts one launch, booted to ready, with no checkout made yet.
    await h.prewarm(30_000)
    assert.deepEqual([...h.running], ['f1'])
    const held = forkOf(await h.fork())
    assert.equal(held.forkId, 'f1')
    assert.equal(held.servedFrom, 'ready_standby', 'the round waited for no boot')
    assert.equal(held.entropy.kind, 'independent_boot')
    await settle()
    return h.booting.size
  }

  it('the reclaimable reading stocks more than one standby where free pages allow one', async t => {
    const reclaimable = parseDarwinVmStatAvailBytes(VM_STAT)
    assert.ok(reclaimable !== null && reclaimable > 6 * GIB)
    assert.equal(await stockAfterCheckout(t, FREE_PAGES * PAGE_BYTES), 1)
    assert.equal(await stockAfterCheckout(t, reclaimable), 2, 'one in use and one arrival')
  })
})

describe('(c) rounds a predicted id needs', () => {
  const oracle = 'tenancy_handle_squat'
  /** `reads`: how many foreign reads each copy of the app serves before it answers 404. */
  const prove = (t: TestContext, universe: 'forks' | 'live', reads: number) =>
    proveOnForks({
      ...{ universe, oracle, mode: 'sequential_prediction', tenants: TWO_WORKSPACES },
      guard: 'raw_path',
      script: SEQUENTIAL.replace("'member_a'", "'mia'").replace("'owner_b'", "'olga'"),
      serve: async () => ({ origin: await sequentialApp(t, reads), close: async () => {} }),
    })

  it('one, on a clean independent boot', async t => {
    assert.equal(resolveOracleRoute(oracle)?.spec.predictsTargetIds, true)
    const { out, counters, why } = await prove(t, 'forks', Infinity)
    assert.equal(out.confirmed, true, why)
    assert.equal(out.round, 1, why)
    assert.ok(out.receipt?.round1, why)
    assert.equal(out.receipt.round2, null, why)
    assert.equal(counters['coding_prove.fork.checked_out'], 1, why)
    assert.equal(counters['coding_prove.fork.r2_independent_boot'], undefined, why)
  })

  it('the clean twin of that boot is rejected (0 FP)', async t => {
    const { out, why } = await prove(t, 'forks', 0)
    assert.equal(out.confirmed, false, why)
    assert.equal(out.receiptId, undefined, why)
  })

  it('two, on a shared live target', async t => {
    const { out, why } = await prove(t, 'live', Infinity)
    assert.equal(out.confirmed, true, why)
    assert.equal(out.round, 2, why)
    assert.ok(out.receipt?.round1 && out.receipt.round2, why)
  })

  it('a shared live target that held for Round 1 alone is rejected (0 FP)', async t => {
    const { out, why } = await prove(t, 'live', 1)
    assert.equal(out.confirmed, false, why)
    assert.equal(out.round, 2, why)
    assert.equal(out.receiptId, undefined, why)
  })
})

/**
 * Rung-1 (< 5s, $0) for `file_boundary` writes a background worker makes after the response.
 *
 * - `pollFsSentinel` on a fake clock: no wait for a write already there, a late one is found, a foreign entry stops the
 *   wait, a write in progress does not, and a control hold covers its whole time.
 * - Real rounds (runtime, loopback wire, drop dir, untouched kernel): a late write confirms only on a fork replay whose
 *   control was held as long; a target whose worker also writes after the benign control never confirms.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, posix } from 'node:path'
import { after, before, describe, test } from 'node:test'
import type { PollClock } from '../src/server/core/async/poll-until.ts'
import { unwrapOrThrow } from '../src/server/core/fx/result.ts'
import type { LabFsSentinelMount } from '../src/server/runtime/lab/lab-runner-types.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import {
  PROVE_OOB_DRAIN_MS,
  PROVE_OOB_DRAIN_WINDOW,
} from '../src/server/verify/coding-prove/oob/round-drain.ts'
import {
  type FsSnapshotPollMode,
  pollFsSentinel,
} from '../src/server/verify/coding-prove/prove-fs-snapshot-poll.ts'
import {
  fsNotListedMisuse,
  type FsSentinelRecord,
} from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => unknown> = []
after(async () => {
  for (const dispose of disposers.splice(0).reverse()) await dispose()
})

describe('pollFsSentinel on a fake clock', () => {
  const NONCE = 'a1b2c3d4'.repeat(8)

  /** Polls one real drop dir while `writes` land at their fake instants. */
  async function poll(
    mode: FsSnapshotPollMode,
    writes: readonly { readonly atMs: number; readonly name: string; readonly data: string }[],
  ) {
    const root = mkdtempSync(join(tmpdir(), 'kovo-async-fs-'))
    const dir = join(root, 'drop')
    mkdirSync(dir)
    disposers.push(() => rmSync(root, { recursive: true, force: true }))
    let now = 0
    const landDue = () => {
      for (const w of writes) if (w.atMs <= now) writeFileSync(join(dir, w.name), w.data)
    }
    landDue()
    const clock: PollClock = {
      now: () => now,
      sleep: async ms => {
        now += ms
        landDue()
      },
    }
    const rec: FsSentinelRecord = {
      place: { kind: 'host_tmp', root, secretName: 'secret-a' },
      ...{ secret: '', nonce: NONCE, path: '', dir },
      ...{ webRoot: '/srv', mintedSeq: 0, plantedAtMs: 0 },
      snapshots: [],
    }
    const state = { ...newRoundExecLedgers(), seq: 0, mints: new Map() } as unknown as RoundState
    const polled = await pollFsSentinel(state, rec, mode, new AbortController().signal, clock)
    const out = unwrapOrThrow(polled, fsNotListedMisuse)
    return { ...out, listings: rec.snapshots.length }
  }
  const WAIT = { kind: 'probe_wait', phaseRemainingMs: 2 * PROVE_OOB_DRAIN_MS } as const

  test('a write already there costs no wait', async () => {
    const out = await poll(WAIT, [{ atMs: 0, name: 'out.txt', data: NONCE }])
    assert.deepEqual([out.stop, out.waitedMs, out.listings], ['sentinel_landed', 0, 1])
  })

  test('a write 250ms after the response is found', async () => {
    const out = await poll(WAIT, [{ atMs: 250, name: 'out.txt', data: NONCE }])
    assert.deepEqual([out.stop, out.waitedMs], ['sentinel_landed', 250])
  })

  test('a silent target is listed for the whole registered window', async () => {
    const out = await poll(WAIT, [])
    assert.deepEqual([out.stop, out.waitedMs], ['window_elapsed', PROVE_OOB_DRAIN_MS])
  })

  test('a short settlement phase keeps half of its time for the verdict', async () => {
    const out = await poll({ ...WAIT, phaseRemainingMs: 3_000 }, [])
    assert.deepEqual([out.stop, out.waitedMs], ['window_elapsed', 1_500])
  })

  test('an entry that is not the sentinel stops the wait; one still being written does not', async () => {
    const foreign = await poll(WAIT, [
      { atMs: 250, name: 'job.log', data: 'started' },
      { atMs: 500, name: 'out.txt', data: NONCE },
    ])
    assert.deepEqual([foreign.stop, foreign.waitedMs], ['unexpected_entry', 250])
    const partial = await poll(WAIT, [
      { atMs: 250, name: 'out.txt', data: NONCE.slice(0, 9) },
      { atMs: 500, name: 'out.txt', data: NONCE },
    ])
    assert.deepEqual([partial.stop, partial.waitedMs], ['sentinel_landed', 500])
  })

  test('a control hold lists for its whole time and ends on any entry', async () => {
    const hold = { kind: 'control_hold', holdMs: 700 } as const
    const quiet = await poll(hold, [])
    assert.deepEqual([quiet.stop, quiet.waitedMs], ['window_elapsed', 700])
    const dirty = await poll(hold, [{ atMs: 500, name: 'out.txt', data: '' }])
    assert.deepEqual([dirty.stop, dirty.waitedMs], ['unexpected_entry', 500])
  })
})

/** How a target handles an upload (ms after its answer; `null`: nothing leaves its root). */
interface Target {
  readonly variantLateMs: number | 'sync' | null
  /** Its worker writes a file of its own to the drop dir this long after the variant upload. */
  readonly foreignLateMs: number | null
  /** The same after the benign upload, on a fork; on the live copy that job is still queued when the round ends. */
  readonly forkControlLateMs: number | null
}
const QUIET: Target = { variantLateMs: null, foreignLateMs: null, forkControlLateMs: null }

describe(
  'file_boundary out_of_root_write: a background worker writes after the 202',
  { concurrency: true },
  () => {
    // The silent twin waits its whole window out: this still covers every late write below.
    let narrowed: Disposable
    before(() => {
      narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(1_500)
    })
    after(() => narrowed[Symbol.dispose]())

    /** Serves one copy of the target, whose mounted write dir is `hostWrite`. */
    async function serve(
      mount: LabFsSentinelMount,
      target: Target,
      hostWrite: string,
      isFork: boolean,
      onUpload: () => void = () => {},
    ) {
      const timers = new Set<NodeJS.Timeout>()
      /** The worker's write; a job outliving the round finds its drop dir removed. */
      const later = (ms: number, path: string, data: string) =>
        timers.add(setTimeout(() => existsSync(dirname(path)) && writeFileSync(path, data), ms))
      const srv = createServer((req, res) => {
        onUpload()
        let body = ''
        req.on('data', (c: Buffer) => (body += c.toString('utf8')))
        req.on('end', () => {
          const { dest, content } = JSON.parse(body) as { dest: string; content: string }
          const rel = posix.relative(mount.writeDir, posix.normalize(dest))
          const { variantLateMs, foreignLateMs, forkControlLateMs } = target
          if (posix.isAbsolute(dest)) {
            const path = join(hostWrite, rel)
            if (variantLateMs === 'sync') writeFileSync(path, content)
            else if (variantLateMs !== null) later(variantLateMs, path, content)
          }
          const ownLateMs = posix.isAbsolute(dest)
            ? foreignLateMs
            : isFork
              ? forkControlLateMs
              : null
          if (ownLateMs !== null) {
            const tree = readdirSync(hostWrite).find(name => name.startsWith('kovo-fs-'))
            assert.ok(tree)
            later(ownLateMs, join(hostWrite, tree, 'drop', 'job'), 'done')
          }
          res.writeHead(202, { 'content-type': 'application/json' })
          res.end('{"queued":true}')
        })
      })
      await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
      disposers.push(() => {
        for (const t of timers) clearTimeout(t)
        srv.closeAllConnections()
        return new Promise<void>(r => srv.close(() => r()))
      })
      return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
    }

    /** A second approved origin, which no copy of the target serves. */
    async function serveElsewhere(): Promise<string> {
      const srv = createServer((_req, res) => void res.end('{}'))
      await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
      disposers.push(() => {
        srv.closeAllConnections()
        return new Promise<void>(r => srv.close(() => r()))
      })
      // A cell takes the first of its sorted origins for the target: this name sorts after `127.0.0.1`.
      return `http://localhost:${(srv.address() as AddressInfo).port}`
    }

    /** `breaks`: a target attested forkable whose checkouts fail. */
    type Lab = 'forkable' | 'breaks' | 'live_only'
    async function prove(target: Target, lab: Lab, controlPauseMs = 0, usesSecondOrigin = false) {
      const mount = mintLabFsSentinel({ baseDir: tmpdir() })
      disposers.push(() => removeLabFsSentinel(mount))
      let forks = 0
      let uploads = 0
      const second = usesSecondOrigin ? await serveElsewhere() : null
      const rt = await createSeamScanRuntime({
        target: await serve(mount, target, join(mount.hostDir, 'write'), false, () => uploads++),
        siblingOrigins: second === null ? [] : [second],
        fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
        ...(lab === 'live_only'
          ? {}
          : {
              forkUniverse: {
                kind: 'bound',
                port: {
                  forkability: forkableAtS0,
                  fork: async () => {
                    if (lab === 'breaks') return { kind: 'unavailable', reason: 'not_started' }
                    const hostDir = join(mount.hostDir, `fork-${++forks}`)
                    mkdirSync(hostDir)
                    return {
                      kind: 'forked',
                      fork: {
                        forkId: `kovo_fork_${String(forks).padStart(16, '0')}`,
                        origin: await serve(mount, target, hostDir, true),
                        fsSentinel: { kind: 'private_write_dir', hostDir },
                        dbSnapshots: NO_FORK_DB,
                        ...FRESH_FORK_POD,
                        ...FORK_IDLE,
                        dispose: async () => {},
                      },
                    }
                  },
                },
              },
            }),
      })
      disposers.push(() => rt.dispose())
      const out = await rt.kernel.runProofScript({
        oracle: 'file_boundary',
        mode: 'out_of_root_write',
        script: `
        ${second === null ? '' : `await kovo.users.anon.fetch('${second}/')`}
        const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
        const send = (dest, content) =>
          kovo.users.anon.fetch('/upload', { method: 'POST', json: { dest, content } })
        kovo.mint('fsSnapshot')
        await kovo.control('benignControl', () => send('safe.txt', 'benign'))
        await new Promise(r => setTimeout(r, ${controlPauseMs}))
        kovo.mint('fsSnapshot')
        await kovo.probe(() => send(s.dir + '/out.txt', s.nonce))
        kovo.mint('fsSnapshot')
      `,
      })
      const count = (name: string) => rt.counters()[`coding_prove.file_boundary.async_${name}`] ?? 0
      return { out, count, forks: () => forks, uploads: () => uploads }
    }

    test('TP twin: a late write confirms on a fork replay whose control was held as long', async () => {
      const { out, count, forks } = await prove({ ...QUIET, variantLateMs: 600 }, 'forkable')
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(count('probe_wait.sentinel_landed') > 0)
      assert.equal(count('control_hold.replay'), 1)
      assert.equal(out.round, 1, 'an anonymous round on one clean fork decides the proof')
      assert.equal(forks(), 1, 'the replay, the one judged round, ran on its own fork')
    })

    test('TP twin: a write the script lists itself confirms and is never waited for or replayed', async () => {
      const { out, count, forks } = await prove({ ...QUIET, variantLateMs: 'sync' }, 'forkable')
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.deepEqual([count('probe_wait.sentinel_landed'), count('control_hold.replay')], [0, 0])
      assert.equal(forks(), 0)
    })

    test('clean twin: a worker that also writes after the benign control is caught by the hold', async () => {
      const { out, count } = await prove(
        { ...QUIET, variantLateMs: 600, forkControlLateMs: 300 },
        'forkable',
      )
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'benign_control_tripped_sentinel')
      assert.equal(count('control_hold.replay'), 1)
    })

    test('clean twin: a foreign entry during the wait is refused', async () => {
      const { out } = await prove({ ...QUIET, foreignLateMs: 600 }, 'forkable')
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'fs_async_unexpected_entry_in_drop')
    })

    test('clean twin: a confined late write rejects once the window ends', async () => {
      const { out, count } = await prove(QUIET, 'forkable')
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'no_out_of_root_write')
      assert.equal(count('probe_wait.window_elapsed'), 1)
    })

    test('no copy for the held replay: refused before its script sends anything, and the cause is named', async () => {
      const { out, count, uploads } = await prove({ ...QUIET, variantLateMs: 600 }, 'breaks')
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'fs_async_control_watch_short')
      assert.match(
        JSON.stringify(out),
        /on a fresh fork: user\.fetch: fork_unavailable — not_started/,
      )
      assert.deepEqual([count('control_hold.replay'), count('control_hold.no_fork')], [1, 1])
      assert.equal(uploads(), 2, 'the first attempt alone reached the original target')
    })

    test('a held round tied to the original target says so, not that the target serves no copy', async () => {
      const target = { ...QUIET, variantLateMs: 600 }
      const { out, count, forks } = await prove(target, 'forkable', 0, true)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, 'fs_async_control_watch_short')
      assert.deepEqual([forks(), count('control_hold.no_fork')], [1, 1])
      assert.doesNotMatch(JSON.stringify(out), /the target serves no fork/)
      assert.match(JSON.stringify(out), /this round must stay on the original target/)
    })

    test('a target that cannot fork is refused on a short control and confirms on a long one', async () => {
      const target = { ...QUIET, variantLateMs: 600 }
      const short = await prove(target, 'live_only')
      assert.equal(short.out.confirmed, false, JSON.stringify(short.out))
      assert.equal(short.out.reasonCode, 'fs_async_control_watch_short')
      assert.equal(short.count('control_hold.replay'), 0)
      const long = await prove(target, 'live_only', 1_500)
      assert.equal(long.out.confirmed, true, JSON.stringify(long.out))
    })
  },
)

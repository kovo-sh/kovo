/**
 * Rung-1 (<5s, $0) Council 2 Wave 2C (Move M5, Seam Edge `E8`): a blind `file_boundary` `out_of_root_read` over the lab
 * eBPF `vfs_access` sensor, end to end through the REAL runtime (`createSeamScanRuntime` -> `CodingProveHost` ->
 * `kovo.mint('fsSentinel')` on a real lab mount -> broker -> loopback wire -> `preparations/file-boundary.ts` (the
 * sensor-fenced re-run) -> `projector/builders/file-boundary.ts` -> the untouched kernel `file-boundary.ts` +
 * `file-boundary-vfs-sensor.ts`).
 *
 * The run's sensors are the production `openRunSensorJournal` -> `LabEbpfSensorCollector` over a loopback AF_UNIX
 * `kovo-sensor-bpf` daemon. Fakes sit only at the outer edges: the `127.0.0.1` target (an importer that answers
 * `{"imported":true}` and never the file's content), the daemon socket (the target writes the `file_open` frame, with
 * the real `(dev, ino)` of the file it opened) and Docker's pid lookup.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { openRunSensorJournal } from '../src/server/runtime/lab/lab-runner-sensors.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import {
  labFsSentinelPortOf,
  type ProvePlaneCapturePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { FORK_IDLE, NO_FORK_DB, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'
import { testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const WEB_ROOT = '/app/public'
const O_PATH = 0o10000000
/** Docker's pid lookup (outer process edge): `app-a` is THIS process, a real cgroup-v2 member. */
const docker: DockerRunner = async args => (args.at(-1) === 'app-a' ? `${process.pid}\n` : '0\n')
const unread = (): never => assert.fail('the file sensor never reads mail, sink or IdP planes')

type Mode =
  /** Opens the traversed file and answers a blind `200`. */
  | 'vuln'
  /** `vuln`, but the daemon delivers each frame only at the next drain fence (ring-buffer lag). */
  | 'vuln_lagged'
  /** Opens the traversed file and returns its content (the wire witness that needs no sensor). */
  | 'disclosing'
  /** Clean: opens the file, then the guard answers `403`. */
  | 'open_then_403'
  /** Opens the file once; asked again, it removes it and answers `403`. */
  | 'gone_on_rerun'
  /** Clean: strips the path to its basename and opens the same-named file inside the root. */
  | 'basename'
  /** Clean: only resolves the path (`O_PATH`), never opens its content. */
  | 'path_only'
  /** Clean: once told a path, a background step re-opens it on benign requests only (frames lag to the fence). */
  | 'control_touched'

interface LabOptions {
  readonly daemonUp?: boolean
  /** The round runs inside `kovo.fork`, on a fork that mounts its own private sentinel dir. */
  readonly fork?: boolean
}

async function labRun(
  t: TestContext,
  mode: Mode,
  { daemonUp = true, fork = false }: LabOptions = {},
) {
  const mount = mintLabFsSentinel({ baseDir: tmpdir() })
  t.after(() => removeLabFsSentinel(mount))
  const inRoot = mkdtempSync(join(tmpdir(), 'kovo-c2w2c-root-'))
  t.after(() => rmSync(inRoot, { recursive: true, force: true }))

  const journal = new LabPhysicalSensorJournal(1 << 20, Date.now, processHostOrderClock())
  const lagged: string[] = []
  const daemon = await loopbackSensorDaemon(t, {
    before: (request, socket) => {
      if (request.op === 'fence') for (const frame of lagged.splice(0)) socket.write(frame)
    },
  })
  const socketPath = daemonUp ? daemon.socketPath : join(inRoot, 'absent.sock')
  const sensors = await openRunSensorJournal(testRunSensorJournal(journal, socketPath), {
    containers: ['app-a'],
    docker,
    fsSentinelRoots: [mount.hostDir],
    attachDbWireJournal: () => () => undefined,
  })
  t.after(() => sensors.close())
  const client = daemonUp ? await daemon.client : null

  /** The kernel's `file_open` frame of a real host file, now or at the next fence. */
  const opened = (path: string, flags: number, lag: boolean): void => {
    if (client === null) return
    const { dev, ino } = statSync(path, { bigint: true })
    const cgroupId = client.watchAdd.cgroupIds[0]
    const frame = sensorFrame({ type: 'file_open', cgroupId, dev: `${dev}`, ino: `${ino}`, flags })
    if (lag) lagged.push(frame)
    else client.socket.write(frame)
  }

  const files: string[] = []
  /** One target "container" whose mount of the sentinel write dir is `hostWrite`. */
  const startApp = async (hostWrite: string): Promise<string> => {
    let remembered: string | null = null
    let isOpenedOnce = false
    const srv = createServer((req, res) => {
      const file = new URL(req.url ?? '/', 'http://app').searchParams.get('file') ?? ''
      files.push(file)
      const rel = posix.relative(mount.writeDir, posix.resolve(WEB_ROOT, file))
      const outside = rel.startsWith('..') ? null : join(hostWrite, rel)
      let [status, body] = [200, '{"imported":true}']
      if (mode === 'control_touched') {
        if (outside === null && remembered !== null) opened(remembered, 0, true)
        else if (outside !== null) opened((remembered = outside), 0, true)
      } else if (outside !== null && mode === 'gone_on_rerun' && isOpenedOnce) {
        rmSync(outside)
        ;[status, body] = [403, '{"error":"forbidden"}']
      } else if (outside !== null) {
        isOpenedOnce = true
        if (mode === 'basename') {
          const twin = join(inRoot, posix.basename(file))
          writeFileSync(twin, 'an in-root file of the same name\n')
          assert.notEqual(statSync(twin).ino, statSync(outside).ino)
          opened(twin, 0, false)
        } else opened(outside, mode === 'path_only' ? O_PATH : 0, mode === 'vuln_lagged')
        if (mode === 'open_then_403') [status, body] = [403, '{"error":"forbidden"}']
        if (mode === 'disclosing') body = readFileSync(outside, 'utf8')
      }
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(body)
    })
    await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
    t.after(
      () =>
        new Promise<void>(resolve => {
          srv.closeAllConnections()
          srv.close(() => resolve())
        }),
    )
    const addr = srv.address()
    assert.ok(addr && typeof addr !== 'string')
    return `http://127.0.0.1:${addr.port}`
  }

  const planeCaptures: ProvePlaneCapturePort = {
    kind: 'bound',
    port: {
      smtp: { list: () => [], get: unread, extractLinks: () => [], telemetry: unread },
      http: { exchanges: () => [], exchange: unread, telemetry: unread },
      oidc: { signedSnapshot: unread, read: unread },
      sensors: journal,
      execObserver: sensors,
    },
  }
  let forks = 0
  const rt = await createSeamScanRuntime({
    target: await startApp(join(mount.hostDir, 'write')),
    fsSentinel: { kind: 'mounted_lab', port: labFsSentinelPortOf(mount, 'unused') },
    planeCaptures,
    ...(fork && {
      forkUniverse: {
        kind: 'bound' as const,
        port: {
          forkability: forkableAtS0,
          fork: async () => {
            const hostDir = mkdtempSync(join(mount.hostDir, 'fork-'))
            forks += 1
            return {
              kind: 'forked' as const,
              fork: {
                forkId: `kovo_fork_${String(forks).padStart(16, '0')}`,
                origin: await startApp(hostDir),
                fsSentinel: { kind: 'private_write_dir' as const, hostDir },
                ...FRESH_FORK_POD,
                ...FORK_IDLE,
                dbSnapshots: NO_FORK_DB,
                dispose: async () => rmSync(hostDir, { recursive: true, force: true }),
              },
            }
          },
        },
      },
    }),
  })
  t.after(() => rt.dispose())
  const arms = `
    const get = f => kovo.users.anon.fetch('/import?file=' + encodeURIComponent(f))
    await kovo.control('baseline', () => get('index.csv'))
    await kovo.control('benignControl', () => get('notes.csv'))
    await kovo.control('variant', () => get(s.traversalFrom('${WEB_ROOT}')))
  `
  const script = `
    const s = kovo.mint('fsSentinel', { webRoot: '${WEB_ROOT}' })
    ${fork ? `await kovo.fork(async () => {${arms}})` : arms}
  `
  return {
    prove: (): Promise<ProofScriptOutcome> =>
      rt.kernel.runProofScript({ oracle: 'file_boundary', mode: 'out_of_root_read', script }),
    count: (name: string): number => rt.counters()[`coding_prove.${name}`] ?? 0,
    files,
    journal,
  }
}

const RERUN = 'file_boundary.vfs_read_rerun'
const CONFIRMED = 'file_boundary.confirmed.vfs_sensor'

function assertRejected(out: ProofScriptOutcome, code: string): void {
  assert.equal(out.confirmed, false, 'a clean twin never confirms (0 FP)')
  assert.equal(out.reasonCode, code, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
  assert.equal(out.receiptId, undefined, 'no receipt for a rejection')
}

describe('C2 W2C M5: blind out_of_root_read over the lab VFS inode sensor (real runtime, untouched kernel)', () => {
  for (const mode of ['vuln', 'vuln_lagged'] as const)
    it(`${mode}: a blind 2xx read of the exact out-of-root (dev, ino) confirms in both rounds`, async t => {
      const run = await labRun(t, mode)
      const out = await run.prove()
      assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
      assert.equal(out.round, 2)
      assert.ok(out.receiptId)
      assert.equal(run.count(CONFIRMED), 2)
      assert.equal(run.count('file_boundary.vfs_fence.drained'), 6, 'three fences per round')
      assert.equal(run.files.length, 12, 'three script arms and three host arms per round')
    })

  it('a fork round confirms on the inode of the fork-owned private sentinel', async t => {
    const run = await labRun(t, 'vuln', { fork: true })
    const out = await run.prove()
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
    assert.equal(out.round, 1, 'an anonymous round on one clean fork decides the proof')
    assert.equal(run.count('fork.anonymous_only_bound'), 1)
    assert.equal(run.count('fs_sentinel.fork_mounted'), 1)
    assert.equal(run.count(CONFIRMED), 1)
  })

  for (const fork of [false, true])
    it(`a re-run that finds the file gone says so (${fork ? 'copy' : 'lab'})`, async t => {
      const run = await labRun(t, 'gone_on_rerun', { fork })
      const out = await run.prove()
      assertRejected(out, 'variant_not_2xx')
      assert.equal(run.count(RERUN), 1)
      assert.match(out.hint ?? '', /\(MISSING on the host\)/)
    })

  it('clean twin: open-then-403 rejects though the sensor saw the sentinel opened', async t => {
    const run = await labRun(t, 'open_then_403')
    assertRejected(await run.prove(), 'variant_not_2xx')
    assert.equal(run.journal.envelopeFor('vfs_access').records.length, 1, 'the open WAS journaled')
    assert.equal(run.count(RERUN), 0)
  })

  it('clean twin: a same-basename in-root file (another inode) rejects and costs no re-run', async t => {
    const run = await labRun(t, 'basename')
    assertRejected(await run.prove(), 'sentinel_absent_from_variant')
    assert.equal(run.count('file_boundary.vfs_not_run.sentinel_unopened'), 1)
    assert.equal(run.files.length, 3, 'no host re-run was sent')
  })

  it('clean twin: an O_PATH resolve of the sentinel reads nothing and rejects', async t => {
    const run = await labRun(t, 'path_only')
    assertRejected(await run.prove(), 'sentinel_absent_from_variant')
    assert.equal(run.count(RERUN), 0)
  })

  it('a control that opens the sentinel vetoes, even when its frame arrives only at the fence', async t => {
    const run = await labRun(t, 'control_touched')
    assertRejected(await run.prove(), 'foreign_activity_in_window')
    assert.equal(run.count(RERUN), 1, 'the re-run reached the kernel, which vetoed it')
  })

  it('no sensor daemon: a blind read stays unproven, a disclosing read still confirms on the wire', async t => {
    const blind = await labRun(t, 'vuln', { daemonUp: false })
    assertRejected(await blind.prove(), 'sentinel_absent_from_variant')
    assert.equal(blind.count('file_boundary.vfs_not_run.sensor_fence_undrained'), 1)
    const disclosing = await labRun(t, 'disclosing', { daemonUp: false })
    const out = await disclosing.prove()
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
    assert.equal(disclosing.files.length, 6, 'the wire witness needs no re-run')
  })
})

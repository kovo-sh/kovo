/**
 * A target may map a second SQLite library after its first statement was witnessed (a lazily started process, an addon
 * loaded on first use). The host must hook it before the next statement bracket, and a bracket it was first hooked in
 * must never read `complete`.
 *
 * The late library is a real process in this test's cgroup, running a minimal ELF that defines `sqlite3_prepare_v2`; the
 * loopback daemon stands in for the kernel and, like it, reports a library's statements only once it was asked to hook it.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

import { runStatementJournalPort } from '../src/server/orchestration/run-session.ts'
import { attachLabEbpfSensors } from '../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { loopbackSensorDaemon, sensorFrame } from './helpers/kovo-sensor-bpf-loopback.ts'
import { sqliteElf } from './helpers/sqlite-elf.ts'
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

const signal = () => AbortSignal.timeout(10_000)

/** A collector over this process's cgroup; `mapLate` starts the process that maps the second SQLite library. */
async function lateLab(t: TestContext, mapped: 'before_attach' | 'on_demand' = 'on_demand') {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-late-sqlite-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const library = join(dir, 'late-sqlite')
  writeFileSync(library, sqliteElf(), { mode: 0o755 })
  const mapLate = async (): Promise<void> => {
    const { child } = spawnDisposable(t, library, [], { stdio: ['pipe', 'ignore', 'ignore'] })
    await once(child, 'spawn')
    // `spawn` fires when the exec starts, before the kernel has mapped the new image.
    while (!readFileSync(`/proc/${child.pid}/maps`, 'utf8').includes(library))
      await new Promise(resolve => setTimeout(resolve, 2))
  }
  if (mapped === 'before_attach') await mapLate()
  const daemon = await loopbackSensorDaemon(t)
  const attachment = await attachLabEbpfSensors(
    new LabPhysicalSensorJournal(1 << 20, () => 1, processHostOrderClock()),
    {
      containers: ['app-a'],
      docker: async () => `${process.pid}\n`,
      socketPath: daemon.socketPath,
      fsSentinelRoots: [],
      frameBudgetBytes: 1 << 20,
      signal: signal(),
    },
  )
  assert.ok(attachment.kind === 'attached', JSON.stringify(attachment))
  const { collector } = attachment
  t.after(() => collector.close())
  const { socket, watchAdd } = await daemon.client
  const hooked = (): boolean =>
    daemon.requests.some(
      r =>
        r.op === 'uprobe_add' &&
        Buffer.from(r.path ?? '', 'base64')
          .toString('utf8')
          .endsWith(library),
    )
  const prepare = (sql: string): void => {
    socket.write(
      sensorFrame({
        type: 'sqlite_prepare',
        cgroupId: watchAdd.cgroupIds[0]!,
        sql: Buffer.from(sql).toString('base64'),
        truncated: false,
      }),
    )
  }
  return {
    collector,
    mapLate,
    hooked,
    /** A statement prepared by the runtime's own SQLite, mapped before the attach. */
    prepareEarly: prepare,
    /** A statement prepared by the late library: the kernel sees it only through a uprobe on that file. */
    prepareLate: (sql: string): void => {
      if (hooked()) prepare(sql)
    },
    /** The log, once the target's first statement was witnessed. */
    log: async () => {
      while (collector.status().kind === 'streaming') {
        const log = collector.sqliteStatementLog()
        if (log !== null) return log
        await new Promise(resolve => setTimeout(resolve, 2))
      }
      return assert.fail('the sensor stream ended')
    },
  }
}

type Lab = Awaited<ReturnType<typeof lateLab>>

/** Prove a `/items?q=` whose statements all run in the late library. */
async function prove(t: TestContext, lab: Lab, statementOf: (q: string) => string) {
  const { origin } = await listenDisposable(t, (req, res) => {
    const q = new URL(req.url ?? '/', 'http://localhost').searchParams.get('q') ?? ''
    lab.prepareLate(statementOf(q))
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{"items":[]}')
  })
  const statementJournal = runStatementJournalPort(
    {
      statementLogsFor: () => [],
      sqliteStatementLogFor: () => lab.collector.sqliteStatementLog(),
    },
    'run-late-sqlite',
  )
  const { host } = loopbackProveHost(
    t,
    origin,
    [{ handle: 'alice', tenant: 't-a', role: 'member', token: 'sess-alice-late' }],
    { statementJournal },
  )
  return host.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: `const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
      for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
        await kovo.control(role, () => kovo.user('alice').fetch('/items', { query: { q: v } }))`,
  })
}

const INTERPOLATED = (q: string) => `SELECT id FROM items WHERE title = '${q}'`
const BOUND = () => 'SELECT id FROM items WHERE title = ?'

describe(
  'a SQLite library mapped after the first witnessed statement',
  { skip: process.platform !== 'linux' },
  () => {
    it('control: mapped before the attach, its interpolated slot confirms', async t => {
      const lab = await lateLab(t, 'before_attach')
      lab.prepareEarly('SELECT 1')
      await lab.log()
      const out = await prove(t, lab, INTERPOLATED)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })

    it('TP twin: mapped after it, its interpolated slot confirms', async t => {
      const lab = await lateLab(t)
      lab.prepareEarly('SELECT 1')
      await lab.log()
      await lab.mapLate()
      const out = await prove(t, lab, INTERPOLATED)
      assert.equal(lab.hooked(), true)
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })

    it('clean twin: mapped after it, its bound slot never confirms', async t => {
      const lab = await lateLab(t)
      lab.prepareEarly('SELECT 1')
      await lab.log()
      await lab.mapLate()
      const out = await prove(t, lab, BOUND)
      assert.equal(lab.hooked(), true)
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })

    it('mapped inside a bracket, that bracket reads truncated and the next one complete', async t => {
      const lab = await lateLab(t)
      lab.prepareEarly('SELECT 1')
      const log = await lab.log()
      const during = await log.open(signal())
      await lab.mapLate()
      lab.prepareLate('SELECT 2')
      const missed = await during.close(signal())
      assert.equal(missed.kind === 'truncated' && missed.cause, 'sqlite_uprobe_attached_late')

      const after = await log.open(signal())
      lab.prepareLate('SELECT 3')
      const read = await after.close(signal())
      assert.ok(read.kind === 'complete', JSON.stringify(read))
      assert.deepEqual(
        read.statements.map(s => s.sql),
        ['SELECT 3'],
      )
    })
  },
)

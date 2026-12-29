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
import { loopbackProveHost } from './helpers/universal-prove-loopback.ts'

/** `for (;;) read(0, sp, 1)`: the process stays mapped, idle, until it is killed. */
const IDLE_LOOP: Partial<Record<string, { machine: number; code: string }>> = {
  x64: { machine: 62, code: '31c031ff4889e6ba010000000f05ebf0' },
  arm64: { machine: 183, code: 'e80780d2000080d2e1030091220080d2010000d4fbffff17' },
}
const LOAD_VADDR = 0x400000n

/** A static ELF64-LE executable whose entry point is a function named `sqlite3_prepare_v2`. */
function sqliteElf(): Buffer {
  const arch = IDLE_LOOP[process.arch]
  assert.ok(arch !== undefined, `no idle loop for ${process.arch}`)
  const [codeAt, namesAt, symsAt, shdrsAt] = [128, 192, 256, 320]
  const names = Buffer.from('\0sqlite3_prepare_v2\0', 'latin1')
  const buf = Buffer.alloc(shdrsAt + 3 * 64)
  Buffer.from('7f454c46020101', 'hex').copy(buf)
  buf.writeUInt16LE(2, 0x10) // ET_EXEC
  buf.writeUInt16LE(arch.machine, 0x12)
  buf.writeUInt32LE(1, 0x14)
  buf.writeBigUInt64LE(LOAD_VADDR + BigInt(codeAt), 0x18)
  buf.writeBigUInt64LE(64n, 0x20)
  buf.writeBigUInt64LE(BigInt(shdrsAt), 0x28)
  buf.writeUInt16LE(64, 0x34)
  buf.writeUInt16LE(56, 0x36)
  buf.writeUInt16LE(1, 0x38)
  buf.writeUInt16LE(64, 0x3a)
  buf.writeUInt16LE(3, 0x3c)
  buf.writeUInt32LE(1, 64) // PT_LOAD, r-x
  buf.writeUInt32LE(5, 64 + 4)
  buf.writeBigUInt64LE(LOAD_VADDR, 64 + 16)
  buf.writeBigUInt64LE(LOAD_VADDR, 64 + 24)
  buf.writeBigUInt64LE(BigInt(buf.length), 64 + 32)
  buf.writeBigUInt64LE(BigInt(buf.length), 64 + 40)
  buf.writeBigUInt64LE(0x10000n, 64 + 48)
  Buffer.from(arch.code, 'hex').copy(buf, codeAt)
  names.copy(buf, namesAt)
  buf.writeUInt32LE(1, symsAt)
  buf[symsAt + 4] = 0x12 // STB_GLOBAL | STT_FUNC
  buf.writeUInt16LE(1, symsAt + 6)
  buf.writeBigUInt64LE(LOAD_VADDR + BigInt(codeAt), symsAt + 8)
  const [syms, strs] = [shdrsAt + 64, shdrsAt + 128]
  buf.writeUInt32LE(2, syms + 4) // SHT_SYMTAB
  buf.writeBigUInt64LE(BigInt(symsAt), syms + 24)
  buf.writeBigUInt64LE(24n, syms + 32)
  buf.writeUInt32LE(2, syms + 40)
  buf.writeUInt32LE(3, strs + 4)
  buf.writeBigUInt64LE(BigInt(namesAt), strs + 24)
  buf.writeBigUInt64LE(BigInt(names.length), strs + 32)
  return buf
}

const signal = () => AbortSignal.timeout(10_000)

/** A collector over this process's cgroup; `mapLate` starts the process that maps the second SQLite library. */
async function lateLab(
  t: TestContext,
  mapped: 'before_attach' | 'on_demand' = 'on_demand',
) {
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

/**
 * @kernel
 * SQL Token-Containment over SQLite, end to end: the ELF symbol resolver, the `kovo-sensor-bpf` wire (`sqlite_prepare`
 * frames over a loopback AF_UNIX daemon, the external edge), the bracketed statement log, the prove host and the kernel.
 * - Kernel pins: every rejecting FP (`truncated` text, `"..."` that may be a string literal, bound parameters, doubled
 *   quotes, bracketed / backticked names, comments) sits beside a confirming TP on the same boundary.
 * - Prove host: a loopback app over a real `node:sqlite` database whose executed SQL is what the daemon reports.
 * All fixtures are synthetic (`app-a`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { describe, it, type TestContext } from 'node:test'

import {
  settleQueryDifferentialRound,
  type SqlContainmentRound,
} from '../src/server/kernel/causal/adapters/observational-quotient-adapter.ts'
import type {
  SqlBreakoutCanary,
  SqlStatementEntry,
} from '../src/server/kernel/causal/effects/sql-containment.ts'
import type { OrderEpochId } from '../src/server/core/ports/kernel-host-ports.ts'
import { runStatementJournalPort } from '../src/server/orchestration/run-session.ts'
import { attachLabEbpfSensors } from '../src/server/runtime/lab/lab-ebpf-sensor-collector.ts'
import {
  resolveSqliteUprobeTargets,
  sqliteUprobeTargetsIn,
} from '../src/server/runtime/lab/lab-sqlite-uprobe-resolver.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  loopbackSensorDaemon,
  sensorFrame,
  type LoopbackSensorOptions,
} from './helpers/kovo-sensor-bpf-loopback.ts'
import {
  loopbackProveHost,
  type LoopbackProveHostPorts,
} from './helpers/universal-prove-loopback.ts'

const EPOCH = 'epoch-p70-2b-sqlite' as OrderEpochId
const RUN_A = 'Qw7ZkP2mXv9LtR4b'
const RUN_B = 'Hs6YcN3jUe8GdF5a'
const quoted = (q: string): SqlBreakoutCanary => ({
  kind: 'host_minted',
  value: `${RUN_A}${q}||${q}${RUN_B}`,
  quoteOffset: RUN_A.length,
  entropyBits: 190,
  mintedOrder: 5,
})
const SINGLE = quoted("'")
const DOUBLE = quoted('"')
const UNQUOTED: SqlBreakoutCanary = {
  kind: 'host_minted_unquoted',
  value: '-(select(48210973651102938475)-90317264850192837465)',
  operatorOffset: 30,
  entropyBits: 132,
  mintedOrder: 5,
}

type Text = SqlStatementEntry['text']
const whole = (sql: string): Text => ({ kind: 'whole', sql })
const TRUNCATED: Text = { kind: 'truncated' }

/** One probe whose `q` is `base + V`; `texts`: what SQLite was handed, in order. */
function settle(
  canary: SqlBreakoutCanary,
  textsOf: (slot: string) => readonly (string | Text)[],
  opts: { readonly base?: string; readonly also?: string } = {},
) {
  assert.ok(canary.kind !== 'model_supplied')
  const slot = `${opts.base ?? '7'}${canary.value}`
  const stamp = (startOrder: number, endOrder: number) =>
    ({ kind: 'stamped', span: { orderEpochId: EPOCH, startOrder, endOrder } }) as const
  const round = {
    kind: 'sql_containment',
    vulnClass: 'sqli_boolean',
    probe: {
      exchangeId: 'sql-probe',
      method: 'GET',
      origin: 'http://app-a.test',
      pathAndQuery: `/api/items?q=${encodeURIComponent(slot)}${opts.also ?? ''}`,
      stamp: stamp(10, 20),
      status: 200,
      requestHeaders: { accept: '*/*' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"items":[]}',
    },
    others: [],
    canary,
    journal: {
      kind: 'complete',
      orderEpochId: EPOCH,
      entries: textsOf(slot).map((t, i) => ({
        orderEpochId: EPOCH,
        hostOrder: 11 + i,
        source: { engine: 'sqlite', log: 'prepare_uprobe', location: 'client_statement' },
        text: typeof t === 'string' ? whole(t) : t,
      })),
    },
  } as unknown as SqlContainmentRound
  return settleQueryDifferentialRound(round)
}
const LONG = `SELECT id FROM items WHERE note <> '${'n'.repeat(700)}' AND `

describe('SQLite SQL Token-Containment: confirming TP pins', () => {
  const tp: readonly [string, SqlBreakoutCanary, (s: string) => string][] = [
    ['unquoted numeric slot', UNQUOTED, s => `SELECT id FROM items WHERE id = ${s} ORDER BY id`],
    ['unquoted LIMIT offset, count pair', UNQUOTED, s => `SELECT id FROM items LIMIT 5, ${s}`],
    ['single-quoted breakout', SINGLE, s => `SELECT id FROM items WHERE title = '${s}'`],
    [
      'boolean operand slot',
      SINGLE,
      s => `SELECT id FROM items WHERE live = 1 AND (title = '${s}' OR 0)`,
    ],
    ['statement over 256 bytes, quoted', SINGLE, s => `${LONG}title = '${s}'`],
    ['statement over 256 bytes, unquoted', UNQUOTED, s => `${LONG}id = ${s}`],
    [
      'names in every SQLite quoting beside the slot',
      SINGLE,
      s => `SELECT "id", [a'b], \`c'd\` FROM "items" WHERE "title" = '${s}' -- it's`,
    ],
    [
      'a backslash before the closing quote is a plain character',
      SINGLE,
      s => `SELECT id FROM items WHERE path = 'c:\\' AND title = '${s}'`,
    ],
    [
      'bound parameters beside the slot',
      SINGLE,
      s => `SELECT id FROM items WHERE a = ?1 AND b = :b AND c = @c AND d = $d AND e = '${s}'`,
    ],
  ]
  for (const [name, canary, sql] of tp)
    it(`TP twin: ${name} confirms`, () => {
      const v = settle(canary, s => [sql(s)])
      assert.equal(v.confirmed, true, v.reason)
    })
})

describe('SQLite SQL Token-Containment: rejecting FP pins', () => {
  const rejects = (v: ReturnType<typeof settle>, code?: string) => {
    assert.equal(v.confirmed, false, v.reason)
    if (code !== undefined) assert.equal(v.reasonCode, code, v.reason)
  }
  it('a truncated statement never confirms, alone or beside a whole breakout', () => {
    rejects(
      settle(SINGLE, () => [TRUNCATED]),
      'sensor_record_unread',
    )
    const breakout = (s: string) => `SELECT id FROM items WHERE title = '${s}'`
    rejects(
      settle(SINGLE, s => [TRUNCATED, breakout(s)]),
      'sensor_record_unread',
    )
    assert.equal(settle(SINGLE, s => [breakout(s)]).confirmed, true)
  })
  it('a "..." that may be a string literal or a name never confirms, whichever quote the canary holds', () => {
    for (const [canary, body] of [
      [DOUBLE, (s: string) => s.replaceAll('"', '""')],
      [DOUBLE, (s: string) => s],
      [SINGLE, (s: string) => s],
      [UNQUOTED, (s: string) => s],
    ] as const)
      rejects(settle(canary, s => [`SELECT id FROM items WHERE title = "${body(s)}"`]))
  })
  it('a parameterized statement never confirms', () => {
    for (const p of ['?', '?1', ':q', '@q', '$q', '$1'])
      for (const canary of [SINGLE, DOUBLE, UNQUOTED])
        rejects(
          settle(canary, () => [`SELECT id FROM items WHERE title = ${p}`]),
          'baseline_is_bound_param',
        )
  })
  it("a doubled '' stays inside its literal", () => {
    rejects(settle(SINGLE, s => [`SELECT '${s.replaceAll("'", "''")}'`]))
    for (const canary of [DOUBLE, UNQUOTED]) rejects(settle(canary, s => [`SELECT '${s}'`]))
  })
  it('a bracketed or backticked name and a comment hold the canary whole', () => {
    for (const canary of [SINGLE, UNQUOTED])
      for (const wrap of [
        (s: string) => `SELECT id FROM items ORDER BY [${s}]`,
        (s: string) => `SELECT id FROM items ORDER BY \`${s}\``,
        (s: string) => `SELECT id FROM items WHERE id = 1 -- ${s}`,
        (s: string) => `SELECT id FROM items WHERE id = /* ${s} */ 1`,
        // SQLite ends a line comment at `\n` alone.
        (s: string) => `SELECT id FROM items -- a\r WHERE title = '${s}'`,
      ])
        rejects(settle(canary, s => [wrap(s)]))
  })
  it('a client console field that holds the SQL before the slot is no breakout, "..." beside it included', () => {
    const sql = (s: string) => `SELECT id FROM items WHERE "a" = "x" LIMIT ${s}`
    for (const text of ['"a" = $x LIMIT $y', 'items WHERE', '"x" LIMIT'])
      rejects(
        settle(UNQUOTED, s => [sql(s)], { also: `&f=${encodeURIComponent(text)}` }),
        'operand_not_host_fresh',
      )
    assert.equal(settle(UNQUOTED, s => [sql(s)], { also: '&f=title' }).confirmed, true)
  })
})

/** A minimal ELF64-LE file: one PT_LOAD at vaddr 0x400000 (file offset 0) and one symbol table naming `symbols`. */
function elf(
  symbols: readonly { name: string; value: number; defined: boolean }[],
  table: 'symtab' | 'dynsym' | 'stripped',
): Buffer {
  const buf = Buffer.alloc(1024)
  buf.writeUInt32BE(0x7f454c46, 0)
  buf[4] = 2
  buf[5] = 1
  buf.writeBigUInt64LE(64n, 0x20) // e_phoff
  buf.writeBigUInt64LE(320n, 0x28) // e_shoff
  buf.writeUInt16LE(56, 0x36)
  buf.writeUInt16LE(1, 0x38)
  buf.writeUInt16LE(64, 0x3a)
  buf.writeUInt16LE(table === 'stripped' ? 1 : 3, 0x3c)
  buf.writeUInt32LE(1, 64) // PT_LOAD
  buf.writeBigUInt64LE(0x400000n, 64 + 16)
  buf.writeBigUInt64LE(1024n, 64 + 32)
  const names = Buffer.from(`\0${symbols.map(s => `${s.name}\0`).join('')}`, 'latin1')
  names.copy(buf, 128)
  let nameAt = 1
  symbols.forEach((s, i) => {
    const at = 224 + i * 24
    buf.writeUInt32LE(nameAt, at)
    buf[at + 4] = 0x12 // STB_GLOBAL | STT_FUNC
    buf.writeUInt16LE(s.defined ? 1 : 0, at + 6)
    buf.writeBigUInt64LE(BigInt(s.value), at + 8)
    nameAt += s.name.length + 1
  })
  if (table === 'stripped') return buf
  const [syms, strs] = [320 + 64, 320 + 128]
  buf.writeUInt32LE(table === 'symtab' ? 2 : 11, syms + 4)
  buf.writeBigUInt64LE(224n, syms + 24)
  buf.writeBigUInt64LE(BigInt(symbols.length * 24), syms + 32)
  buf.writeUInt32LE(2, syms + 40) // sh_link -> strtab
  buf.writeBigUInt64LE(128n, strs + 24)
  buf.writeBigUInt64LE(BigInt(names.length), strs + 32)
  return buf
}

describe('SQLite prepare entry: ELF symbol resolution', () => {
  const V2 = { name: 'sqlite3_prepare_v2', value: 0x400280, defined: true }
  const V3 = { name: 'sqlite3_prepare_v3', value: 0x4002c0, defined: true }
  const mappedFile = (hostPath: string) => ({ id: hostPath, hostPaths: [hostPath] })
  const scratch = (t: TestContext): string => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-p702b-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }
  it('finds both entries in a shared library and in an addon that linked SQLite in', async t => {
    const dir = scratch(t)
    for (const [file, table] of [
      ['libsqlite3.so.0', 'dynsym'],
      ['addon.node', 'symtab'],
      ['_native.so', 'symtab'],
    ] as const) {
      const hostPath = join(dir, file)
      writeFileSync(hostPath, elf([V2, V3], table))
      assert.deepEqual(await sqliteUprobeTargetsIn([mappedFile(hostPath)], new Set()), {
        kind: 'resolved',
        targets: [
          { fileId: hostPath, hostPath, symbol: V2.name, fileOffset: 0x280n },
          { fileId: hostPath, hostPath, symbol: V3.name, fileOffset: 0x2c0n },
        ],
      })
    }
  })
  it('an import, a longer name, a stripped file, a script or a missing file resolves nothing', async t => {
    const dir = scratch(t)
    const file = (name: string, bytes: Buffer | string): string => {
      writeFileSync(join(dir, name), bytes)
      return join(dir, name)
    }
    const paths = [
      file('import.so', elf([{ ...V2, value: 0, defined: false }], 'dynsym')),
      file('other.so', elf([{ ...V2, name: 'sqlite3_prepare_v2_hook' }], 'symtab')),
      file('stripped.node', elf([], 'stripped')),
      file('script', '#!/bin/sh\n'),
      join(dir, 'missing'),
    ]
    for (const hostPaths of [[], ...paths.map(p => [p])])
      assert.equal(
        (await sqliteUprobeTargetsIn(hostPaths.map(mappedFile), new Set())).kind,
        'absent',
        hostPaths.join(),
      )
    assert.equal((await resolveSqliteUprobeTargets('/kovo-no-cgroup', new Set())).kind, 'absent')
  })
})

/** The app's reading of `q`: the statement it hands SQLite, and what it binds. */
type Query = (q: string) => { readonly sql: string; readonly bind: readonly string[] }
const plain = (sql: string) => ({ sql, bind: [] })
const FORK_CGROUP = '987654321'

/** A collector over this process's own cgroup, whose loopback daemon reports `app-a`'s real `node:sqlite` statements. */
async function sqliteLab(
  t: TestContext,
  query: Query,
  opts: {
    readonly frameOf?: (sql: string, own: string) => string
    readonly daemon?: LoopbackSensorOptions
  } = {},
) {
  const daemon = await loopbackSensorDaemon(t, opts.daemon)
  const attachment = await attachLabEbpfSensors(
    new LabPhysicalSensorJournal(1 << 20, () => 1, processHostOrderClock()),
    {
      containers: ['app-a'],
      docker: async () => `${process.pid}\n`,
      socketPath: daemon.socketPath,
      fsSentinelRoots: [],
      frameBudgetBytes: 1 << 20,
      signal: AbortSignal.timeout(10_000),
    },
  )
  assert.ok(attachment.kind === 'attached', JSON.stringify(attachment))
  const { collector } = attachment
  t.after(() => collector.close())
  const { socket, watchAdd } = await daemon.client
  const own = watchAdd.cgroupIds[0]!
  const uprobe = () => {
    const s = collector.status()
    assert.ok(s.kind === 'streaming', JSON.stringify(s))
    return s.sqliteUprobe
  }
  while (uprobe().kind === 'resolving') await new Promise(resolve => setTimeout(resolve, 2))
  const frameOf = opts.frameOf ?? ((sql: string, id: string) => prepared(sql, id))
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  db.exec(`CREATE TABLE items (id INTEGER, title TEXT); INSERT INTO items VALUES (7, 'x')`)
  const { origin } = await listenDisposable(t, (req, res) => {
    const { sql, bind } = query(
      new URL(req.url ?? '/', 'http://localhost').searchParams.get('q') ?? '',
    )
    socket.write(frameOf(sql, own))
    let status = 200
    try {
      db.prepare(sql).all(...bind)
    } catch {
      status = 500
    }
    // The body never shows the query's effect, so only the statement log can tell the twins apart.
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end('{"items":[]}')
  })
  const port = runStatementJournalPort(
    { statementLogsFor: () => [], sqliteStatementLogFor: () => collector.sqliteStatementLog() },
    'run-p70-2b',
  )
  return { origin, port, collector, socket, own, uprobe, requests: daemon.requests }
}
const prepared = (sql: string, cgroupId: string, truncated = false): string =>
  sensorFrame({
    type: 'sqlite_prepare',
    cgroupId,
    sql: Buffer.from(sql).toString('base64'),
    truncated,
  })

const PAIR = (style: 'numeric' | 'single_quote' | 'double_quote') =>
  `const m = kovo.mint('booleanPair', { baseValue: '7', style: '${style}' })`
const OPERANDS = `const o = kovo.mint('booleanOperands')
  const arm = b => \`7' AND '\${o.a}'='\${b}\`
  const m = { base: '7', trueArm: arm(o.bEqual), falseArm: arm(o.bUnequal) }`

async function prove(
  t: TestContext,
  lab: Awaited<ReturnType<typeof sqliteLab>>,
  mints: string,
  ports: Pick<LoopbackProveHostPorts, 'sensorFaults'> = {},
) {
  const { host, counters } = loopbackProveHost(
    t,
    lab.origin,
    [{ handle: 'alice', tenant: 't-a', role: 'member', token: 'sess-alice-p702b' }],
    { statementJournal: lab.port, ...ports },
  )
  // The target's own earlier traffic: the log is attached once a statement was witnessed.
  await (await fetch(`${lab.origin}/items?q=7`)).text()
  while (lab.collector.sqliteStatementLog() === null)
    await new Promise(resolve => setTimeout(resolve, 2))
  const script = `${mints}
    for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
      await kovo.control(role, () => kovo.user('alice').fetch('/items', { query: { q: v } }))`
  const out = await host.runProofScript({
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script,
  })
  assert.ok((counters.get('coding_prove.query_diff.statement_probe_sent') ?? 0) >= 1)
  const journal = (read: 'read' | 'unavailable') =>
    counters.get(`coding_prove.sensors.statement_journal.${read}`) ?? 0
  return { ...out, journal: { read: journal('read'), unavailable: journal('unavailable') } }
}

describe('SQLite statements witnessed by the host sensor: collector to verdict', () => {
  const NUMERIC: Query = q => plain(`SELECT id FROM items WHERE id = ${q}`)
  const QUOTED: Query = q => plain(`SELECT id FROM items WHERE title = '${q}'`)
  const PAD = `title <> '${'n'.repeat(700)}' AND `

  for (const [name, query, mints] of [
    ['an unquoted numeric slot', NUMERIC, PAIR('numeric')],
    ['a single-quoted slot', QUOTED, PAIR('single_quote')],
    ['a single-quoted slot through boolean operands', QUOTED, OPERANDS],
    [
      'a statement over 256 bytes',
      q => plain(`SELECT id FROM items WHERE ${PAD}title = '${q}'`),
      PAIR('single_quote'),
    ],
  ] as readonly [string, Query, string][])
    it(`TP twin: ${name} confirms`, async t => {
      const lab = await sqliteLab(t, query)
      const out = await prove(t, lab, mints)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      assert.ok(lab.requests.some(r => r.op === 'uprobe_add'))
    })

  for (const [name, query, mints] of [
    [
      'a bound parameter',
      q => ({ sql: 'SELECT id FROM items WHERE title = ?', bind: [q] }),
      PAIR('single_quote'),
    ],
    [
      'a doubled single quote',
      q => plain(`SELECT id FROM items WHERE title = '${q.replaceAll("'", "''")}'`),
      PAIR('single_quote'),
    ],
    [
      'a doubled double quote',
      q => plain(`SELECT id FROM items WHERE title = "${q.replaceAll('"', '""')}"`),
      PAIR('double_quote'),
    ],
  ] as readonly [string, Query, string][])
    it(`clean twin: ${name} never confirms`, async t => {
      const out = await prove(t, await sqliteLab(t, query), mints)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.ok(out.journal.read >= 1 && out.journal.unavailable === 0, 'the journal was read')
    })

  for (const [name, frameOf] of [
    ['a statement the sensor cut', (sql, own) => prepared(sql, own, true)],
    [
      'a loss in the target cgroup',
      (sql, own) => prepared(sql, own) + sensorFrame({ type: 'lost', cgroupId: own, count: 1 }),
    ],
  ] as readonly [string, (sql: string, own: string) => string][])
    it(`an interpolated slot never confirms on ${name}`, async t => {
      const lab = await sqliteLab(t, QUOTED, { frameOf })
      const out = await prove(t, lab, PAIR('single_quote'), { sensorFaults: 'injected' })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.journal.read, 0)
      assert.ok(out.journal.unavailable >= 1, 'the cut journal is counted as no reading')
    })

  it("no log is attached for a target that prepared nothing, nor on a fork's statements", async t => {
    const lab = await sqliteLab(t, QUOTED)
    assert.equal(lab.uprobe().kind, 'attached')
    assert.equal(lab.collector.sqliteStatementLog(), null)
    assert.equal((await lab.collector.watch([FORK_CGROUP as never])).kind, 'acked')
    lab.socket.write(prepared('SELECT 1', FORK_CGROUP))
    assert.equal((await lab.collector.fence(AbortSignal.timeout(5_000))).kind, 'drained')
    assert.deepEqual(lab.port.kind === 'bound' && lab.port.journals(), [])
    lab.socket.write(prepared('SELECT 1', lab.own))
    await lab.collector.fence(AbortSignal.timeout(5_000))
    assert.equal(lab.port.kind === 'bound' && lab.port.journals().length, 1)
  })

  it('a refused uprobe is reported and attaches no log', async t => {
    const refused: LoopbackSensorOptions = { uprobeErrno: 13 }
    const lab = await sqliteLab(t, QUOTED, { daemon: refused })
    const uprobe = lab.uprobe()
    assert.ok(uprobe.kind === 'absent' && uprobe.reason === 'sqlite_uprobe_attach_failed')
    assert.match(uprobe.detail, /errno 13/)
    lab.socket.write(prepared('SELECT 1', lab.own))
    await lab.collector.fence(AbortSignal.timeout(5_000))
    assert.equal(lab.collector.sqliteStatementLog(), null)
  })
})

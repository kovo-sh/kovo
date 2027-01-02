/**
 * Kovo's server with one copy of a lab, for `lab-copy-large-docker.test.ts`: it runs in a container beside the gate, and reads
 * the copy through the server's own modules, as a proof does.
 *
 *   node lab-copy-reader.ts <origin of the app> <name of the lab> <address of the gate> <table> <key of a row in it>
 *
 * It prints one JSON line for each thing it read: how long that took, and what this process held at the most while it did.
 */
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { textOf } from '../../src/server/core/ids/lab-ids.ts'
import { isLabName } from '../../src/domain/lab-copies.ts'
import { bindLabCopySnapshotPort } from '../../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { InstalledLabCopies } from '../../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { readForkRows, rowChangeOf } from '../../src/server/verify/coding-prove/prove-fork-rows.ts'

const [origin = '', lab, gate = '', table = '', pk = ''] = process.argv.slice(2)
if (!isLabName(lab)) throw new Error('no lab')
const never = new AbortController().signal
const copies = new InstalledLabCopies(180_000, mkdtempSync(join(tmpdir(), 'reader-')))
const MIB = 2 ** 20

async function measured<T>(what: string, work: () => Promise<T>, say: (out: T) => unknown) {
  globalThis.gc?.()
  const before = process.memoryUsage()
  let [heap, all] = [0, 0]
  const look = (): void => {
    const { heapUsed, rss } = process.memoryUsage()
    heap = Math.max(heap, heapUsed - before.heapUsed)
    all = Math.max(all, rss - before.rss)
  }
  const looking = setInterval(look, 20)
  const from = performance.now()
  const out = await work()
  const ms = Math.round(performance.now() - from)
  look()
  clearInterval(looking)
  globalThis.gc?.()
  const kept = process.memoryUsage()
  const keptMiB = Math.round(
    (kept.heapUsed + kept.arrayBuffers - before.heapUsed - before.arrayBuffers) / MIB,
  )
  const [heapMiB, rssMiB] = [heap, all].map(bytes => Math.round(bytes / MIB))
  console.log(JSON.stringify({ what, ms, heapMiB, rssMiB, keptMiB, out: say(out) }))
  return out
}

const out = await copies
  .portFor('run-of-reader', { origin, lab, gate, reads: ['/'] })
  .fork(never, { kind: 'fresh_state' })
if (out.kind !== 'forked') throw new Error(`no copy: ${JSON.stringify(out)}`)
const { fork } = out
if (fork.sql.kind !== 'copy_rows') throw new Error('the copy has no rows')
const port = bindLabCopySnapshotPort(fork.sql.read)
if (port.kind !== 'bound') throw new Error('the copy has no reader')

const sizeOf = (rows: Awaited<ReturnType<typeof readForkRows>>) =>
  rows.kind === 'read' ? { rows: rows.index.size } : rows
const before = await measured('every row, before', () => readForkRows(port, never), sizeOf)
await (await fetch(fork.origin, { method: 'POST' })).text()
const after = await measured('every row, after', () => readForkRows(port, never), sizeOf)
const universe = { kind: 'fork', forkId: textOf(fork.forkId) } as const
await measured(
  'what changed',
  () => rowChangeOf(universe, before, after),
  change => (change.kind === 'observed' ? { changed: change.rows } : change),
)
await measured(
  'one row by its key',
  () => port.capture([{ table, pk, owner: null }], { personas: [] }, never),
  ({ capture }) => (capture.kind === 'complete' ? { rows: capture.rows.length } : capture),
)
await measured(
  'every row that a key names',
  () => port.locateAddressedRows([pk], never),
  read => (read.kind === 'complete' ? { rows: read.rows.length } : read),
)
await measured(
  'every row for the kernel',
  () => port.scanGrantRows(0, never),
  read => (read.kind === 'complete' ? { rows: read.rows.length } : read),
)
await copies.disposeAll()
console.log(JSON.stringify({ what: 'done' }))
process.exit(0)

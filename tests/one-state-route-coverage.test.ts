/**
 * The order-dependent states of `RouteCoverageSpill`: nothing waits, one write waits behind a running one, or the writer
 * is closed. Each case drives the public writer over a real directory; reading the facts marks the start of a write.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { RouteCoverageSpill } from '../src/server/engine/coding-swarm/route-coverage-spill.ts'
import { EMPTY_COVERAGE } from './helpers/root-surface-host.ts'

const LATE = 'root.route_coverage.request_after_close'
const FAILED = 'root.route_coverage.write_failed'

function setup(t: TestContext) {
  const hostDir = mkdtempSync(join(tmpdir(), 'kovo-one-state-coverage-'))
  t.after(() => rmSync(hostDir, { recursive: true, force: true }))
  const file = join(hostDir, 'route-coverage.json')
  /** `reads`: the state each started write carried. `onRead` runs once, inside the start of the next write. */
  const run = { state: 0, reads: [] as number[], onRead: (): void => {} }
  const counters: string[] = []
  const spill = new RouteCoverageSpill(
    { hostDir, mountedAt: '/kovo-shared' },
    () => {
      run.reads.push(run.state)
      const { state, onRead } = run
      run.onRead = () => {}
      onRead()
      return { ...EMPTY_COVERAGE, declared_spec_ops: state }
    },
    name => void counters.push(name),
  )
  const onDisk = (): number => JSON.parse(readFileSync(file, 'utf8')).declared_spec_ops
  /** Start a write of `state` and return while it runs: its facts are read, its file is not in place yet. */
  const startWrite = async (state: number): Promise<{ readonly write: Promise<void> }> => {
    run.state = state
    const started = Promise.withResolvers<void>()
    run.onRead = started.resolve
    const write = spill.flush()
    await started.promise
    return { write }
  }
  /** A directory in the file's place, so the rename of a write fails. */
  const block = (): void => void mkdirSync(join(file, 'in-the-way'), { recursive: true })
  const unblock = (): void => rmSync(file, { recursive: true, force: true })
  return { spill, run, counters, onDisk, startWrite, block, unblock }
}

test('close while a write waits joins it: one more write, with every fact recorded before the close', async t => {
  const { spill, run, counters, onDisk, startWrite } = setup(t)
  const { write } = await startWrite(1)
  run.state = 2
  const waiting = spill.flush()
  run.state = 3
  await Promise.all([write, waiting, spill.close()])
  assert.deepEqual([run.reads, onDisk(), counters], [[1, 3], 3, []])
})

test('close while a write runs and none waits: one last write follows the running one', async t => {
  const { spill, run, counters, onDisk, startWrite } = setup(t)
  const { write } = await startWrite(1)
  run.state = 2
  await Promise.all([write, spill.close()])
  assert.deepEqual([run.reads, onDisk(), counters], [[1, 2], 2, []])
})

test('closed stays closed: before, at and after the start of the last write a request is only counted', async t => {
  const { spill, run, counters, onDisk, startWrite } = setup(t)
  const { write } = await startWrite(1)
  run.state = 2
  const closing = spill.close()
  await spill.flush()
  assert.deepEqual(
    [run.reads, counters],
    [[1], [LATE]],
    'refused at once: the last write still waits',
  )
  let late: Promise<void> | undefined
  run.onRead = () => {
    run.state = 3
    late = spill.flush()
  }
  await Promise.all([write, closing])
  await late
  await spill.flush()
  await spill.close()
  assert.deepEqual([run.reads, onDisk()], [[1, 2], 2])
  assert.deepEqual(counters, [LATE, LATE, LATE, LATE], 'a second close is one more late request')
})

test('a request made as a write reads its facts gets a write of its own', async t => {
  const { spill, run, counters, onDisk } = setup(t)
  let next: Promise<void> | undefined
  run.onRead = () => {
    run.state = 2
    next = spill.flush()
  }
  run.state = 1
  await spill.flush()
  await next
  assert.deepEqual([run.reads, onDisk(), counters], [[1, 2], 2, []])
})

test('a running write fails while one waits: counted once, and the waiting one still starts', async t => {
  const { spill, run, counters, onDisk, startWrite, block, unblock } = setup(t)
  block()
  const { write } = await startWrite(1)
  const failed = assert.rejects(write)
  run.state = 2
  run.onRead = unblock
  await Promise.all([failed, spill.flush()])
  assert.deepEqual([run.reads, onDisk(), counters], [[1, 2], 2, [FAILED]])
})

test('the write that a close joined fails: counted once, and every caller that joined it is told', async t => {
  const { spill, run, counters, startWrite, block } = setup(t)
  const { write } = await startWrite(1)
  const waiting = assert.rejects(spill.flush())
  run.onRead = block
  await Promise.all([write, waiting, assert.rejects(spill.close())])
  await spill.flush()
  assert.deepEqual(
    [run.reads, counters],
    [
      [1, 1],
      [FAILED, LATE],
    ],
  )
})

/**
 * Two dispatchers whose `exclusive` DAG nodes park behind the same running lease holder: when the holder finishes, one
 * parked node must go and the other must follow it. A parked node holds nothing, so it may never block another one.
 * Every dispatcher is a real process over the real runner (`openDagRun` + `runDag` + `withNodeExclusiveGate` +
 * `nodeExclusiveWaiter`: real meta.json, claims and wakes); only the coding worker behind the node is a stand-in.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { compileCacheEnv } from './helpers/drainer-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const lib = (name: string) => JSON.stringify(pathToFileURL(join(ROOT, 'scripts/lib', name)).href)
/** Hang guard, never a speed budget: each dispatcher keeps the production 2h wait, so a mutual block hangs into it. */
const timeout = 25_000

/** argv: <name> <exclusive 0|1> <scratch dir>. The node body runs until `<dir>/finish-<name>` exists. */
const DISPATCHER = `
import { existsSync } from 'node:fs'
import { join } from 'node:path'
const { runDag } = await import(${lib('kovo-dispatch-dag.mjs')})
const { openDagRun } = await import(${lib('kovo-dispatch-dag-inbox.mts')})
const { dagRunsDir } = await import(${lib('kovo-dispatch-dag-inbox.mts')})
const { nodeExclusiveWaiter, withNodeExclusiveGate } = await import(${lib('kovo-dispatch-exclusive-gate.mts')})
const [name, exclusive, dir] = process.argv.slice(2)
const { env } = process
const say = line => console.log(line)
const fileAt = async file => {
  while (!existsSync(join(dir, file))) await new Promise(r => setTimeout(r, 10))
}
say('READY')
await fileAt('go-' + name)
const node = { id: name, kind: 'job', job: { stream: name }, lease: ['src/shared.ts'], dependsOn: [] }
if (exclusive === '1') node.exclusive = true
const live = openDagRun({ env, repo: dir, baseRef: 'main', waveTitle: 'w', kernelFlags: { allowKernel: false, kernelReview: false }, appendWindowSec: 0, say() {} })
const wait = nodeExclusiveWaiter(
  { queuePollMs: 50 },
  { repoDir: dir, stateDir: dagRunsDir(env), say },
)
const gate = { wait, signal: new AbortController().signal, abortExit: 130 }
const body = async () => {
  say('BODY_START ' + Date.now())
  await fileAt('finish-' + name)
  say('BODY_END ' + Date.now())
  return { exit: 0 }
}
const runNode = n => withNodeExclusiveGate(n, gate, body)
const results = await runDag([node], { runNode, live, env })
live.close()
const { status, detail } = results.get(name)
say('RESULT ' + JSON.stringify({ status, detail: detail ?? null }))
process.exit(0)
`

function fleet(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-exclusive-parked-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const script = join(dir, 'dispatcher.mjs')
  writeFileSync(script, DISPATCHER)
  const touch = (file: string) => writeFileSync(join(dir, file), '')
  const start = (name: string, exclusive: boolean) => {
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [script, name, exclusive ? '1' : '0', dir],
      {
        env: { ...process.env, ...suiteStateEnv(dir), ...compileCacheEnv() },
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let out = ''
    let closed = false
    child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (out += chunk))
    child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (out += chunk))
    child.on('close', () => (closed = true))
    const until = async (mark: string) => {
      while (!out.includes(mark)) {
        assert.ok(!t.signal.aborted && !closed, `${name}: no ${mark}\n${out}`)
        await sleep(10)
      }
    }
    return {
      out: () => out,
      until,
      go: () => touch(`go-${name}`),
      finish: () => touch(`finish-${name}`),
      result: async () => {
        await until('RESULT ')
        return JSON.parse(/^RESULT (.*)$/m.exec(out)![1]!) as { status: string; detail: unknown }
      },
      span: () => [/BODY_START (\d+)/, /BODY_END (\d+)/].map(re => Number(re.exec(out)?.[1])),
    }
  }
  return { dir, start }
}

test(
  'one exclusive node parked behind a running holder goes once the holder finishes',
  { timeout },
  async t => {
    const { start } = fleet(t)
    const holder = start('holder', false)
    const a = start('node-a', true)
    await Promise.all([holder.until('READY'), a.until('READY')])
    holder.go()
    await holder.until('BODY_START')
    a.finish()
    a.go()
    await a.until('QUEUE_WAIT ')
    assert.ok(!a.out().includes('BODY_START'), a.out())
    holder.finish()
    assert.deepEqual(await a.result(), { status: 'ok', detail: null }, a.out())
    assert.ok(a.span()[0]! >= holder.span()[1]!, 'the parked node waited for the holder')
  },
)

test(
  'two exclusive nodes parked behind one holder run one after the other',
  { timeout },
  async t => {
    const { dir, start } = fleet(t)
    const holder = start('holder', false)
    const a = start('node-a', true)
    const b = start('node-b', true)
    await Promise.all([holder, a, b].map(d => d.until('READY')))
    holder.go()
    await holder.until('BODY_START')
    for (const d of [a, b]) {
      d.finish() // a body that gets to run finishes at once
      d.go()
    }
    await Promise.all([a, b].map(d => d.until('QUEUE_WAIT ')))
    assert.ok(!existsSync(join(dir, 'finish-holder')))
    holder.finish()
    const [ra, rb] = await Promise.all([a.result(), b.result()])
    const logs = `--- node-a\n${a.out()}--- node-b\n${b.out()}`
    const ok = { status: 'ok', detail: null }
    assert.deepEqual({ a: ra, b: rb }, { a: ok, b: ok }, logs)
    const [first, second] = [a.span(), b.span()].sort((x, y) => x[0]! - y[0]!)
    assert.ok(second![0]! >= first![1]!, `exclusive bodies overlapped\n${logs}`)
  },
)

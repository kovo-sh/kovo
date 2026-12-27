import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { mkdtempSync, rmSync } from 'node:fs'
import { Agent, createServer, get as httpGet, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import type { SupervisedTargetState } from '../src/server/runtime/sandbox/container-supervisor-contract.ts'
import {
  closeForwarderBounded,
  trackForwarderSockets,
} from '../src/server/runtime/sandbox/container-supervisor-forwarders.ts'
import * as reaper from '../src/server/runtime/sandbox/container-supervisor-reaper.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import {
  BoundedLineDecoder,
  MAX_WORKER_LINE_BYTES,
  WorkerOutputStreamError,
} from '../src/server/runtime/sandbox/worker-backend-types.ts'

/** Loopback server whose `/events` handler holds an SSE stream open forever. */
async function startHeldOpenServer() {
  const server = createServer((req, res) => {
    if (req.url === '/events') {
      res.writeHead(200, { 'content-type': 'text/event-stream', connection: 'keep-alive' })
      res.write('data: hello\n\n')
      return // never ends
    }
    res.end('ok')
  })
  await new Promise<void>(res => server.listen(0, '127.0.0.1', () => res()))
  const { port } = server.address() as AddressInfo
  return { server, port }
}

function openStream(port: number, agent: Agent): Promise<IncomingMessage> {
  return new Promise((resolve, reject) => {
    const req = httpGet({ host: '127.0.0.1', port, path: '/events', agent }, res => {
      res.once('data', () => resolve(res))
    })
    req.on('error', reject)
  })
}

describe('lab teardown closes a forwarder held open by a streaming client', () => {
  test('stopRun destroys the held SSE socket and still reaches docker rm --force', async t => {
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-reaper-'))
    t.after(() => rmSync(stateDir, { recursive: true, force: true }))
    const { server, port } = await startHeldOpenServer()
    const dockerCalls: string[][] = []
    let forwarderListeningAtRm: boolean | null = null
    const supervisor = new ContainerSupervisor({
      stateDir,
      env: {},
      docker: async args => {
        if (args[0] === 'container' && args[1] === 'rm' && forwarderListeningAtRm === null) {
          forwarderListeningAtRm = server.listening
        }
        dockerCalls.push(args)
        return ''
      },
    })
    const state = {
      handle: { runId: 'run-held', networkName: 'kovo-lab-net-held', sanitizedRepoDir: '' },
      builtImages: [],
      containerNames: ['kovo-lab-app-held'],
      containerIds: [],
      volumes: [],
      forwarder: server,
      proxyContainerName: 'kovo-lab-proxy-held',
      proxyDir: '',
    } as unknown as SupervisedTargetState
    supervisor.registerActiveRun('run-held', state)

    const agent = new Agent({ keepAlive: true })
    t.after(() => agent.destroy())
    const stream = await openStream(port, agent)
    const streamClosed = new Promise<void>(res => stream.socket.once('close', () => res()))

    const started = Date.now()
    await supervisor.stopRun('run-held')
    const elapsed = Date.now() - started

    checkPerfBudget({
      file: import.meta.filename,
      name: 'held-stream-teardown',
      ms: elapsed,
      budgetMs: 4_000,
    })
    await streamClosed
    assert.equal(server.listening, false)
    assert.equal(forwarderListeningAtRm, false, 'forwarder closed before docker rm --force')
    const removed = dockerCalls
      .filter(a => a[0] === 'container' && a[1] === 'rm')
      .map(a => a.at(-1))
    assert.ok(removed.includes('kovo-lab-proxy-held'))
    assert.ok(removed.includes('kovo-lab-app-held'))
  })

  test('closeForwarderBounded reports a graceful close when no client lingers', async () => {
    const { server } = await startHeldOpenServer()
    assert.equal(await closeForwarderBounded(server, 200), 'closed')
  })

  test('a socket tracked through the reaper path is destroyed by a direct close', async t => {
    assert.equal(reaper.trackForwarderSockets, trackForwarderSockets)
    assert.equal(reaper.closeForwarderBounded, closeForwarderBounded)
    const { server, port } = await startHeldOpenServer()
    reaper.trackForwarderSockets(server)
    const agent = new Agent({ keepAlive: true })
    t.after(() => agent.destroy())
    const stream = await openStream(port, agent)
    const streamClosed = new Promise<void>(res => stream.socket.once('close', () => res()))
    assert.equal(await closeForwarderBounded(server, 100), 'forced')
    await streamClosed
  })

  test('closeForwarderBounded gives up on an untracked held socket after two grace windows', async t => {
    const { server, port } = await startHeldOpenServer()
    const agent = new Agent({ keepAlive: true })
    t.after(() => agent.destroy())
    await openStream(port, agent) // connected without tracking: nothing to destroy
    const started = Date.now()
    assert.equal(await closeForwarderBounded(server, 100), 'abandoned')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'untracked-forwarder-abandoned',
      ms: Date.now() - started,
      budgetMs: 1_000,
    })
  })
})

describe('worker NDJSON decoder accounts bytes per line', () => {
  test('a long-lived session streams > 5 MiB of short lines without tripping a ceiling', () => {
    const decoder = new BoundedLineDecoder()
    const line = JSON.stringify({ id: 'x', ok: true, pad: 'p'.repeat(200) })
    const batch = Buffer.from(`${line}\n`.repeat(256))
    let streamed = 0
    let decoded = 0
    while (streamed <= 5 * 1024 * 1024 + batch.length) {
      // Split each batch mid-line so partial-line buffering is exercised across pushes.
      const cut = 1_000
      decoded += decoder.push(batch.subarray(0, cut)).length
      decoded += decoder.push(batch.subarray(cut)).length
      streamed += batch.length
      assert.ok(decoder.pendingBytes <= line.length)
    }
    assert.ok(streamed > 5 * 1024 * 1024)
    assert.equal(decoded, streamed / (line.length + 1))
    assert.equal(decoder.pendingBytes, 0)
  })

  test('an oversized single line is still rejected after healthy traffic', () => {
    const decoder = new BoundedLineDecoder()
    decoder.push(`${'{"ok":true}\n'.repeat(10_000)}`)
    const half = Buffer.alloc(MAX_WORKER_LINE_BYTES / 2 + 1, 0x41)
    assert.deepEqual(decoder.push(half), [])
    assert.throws(
      () => decoder.push(half),
      (err: unknown) => err instanceof WorkerOutputStreamError && err.limit === 'line',
    )
  })

  test('an oversized completed line inside one chunk is rejected', () => {
    const decoder = new BoundedLineDecoder()
    const big = Buffer.concat([Buffer.alloc(MAX_WORKER_LINE_BYTES + 1, 0x41), Buffer.from('\n')])
    assert.throws(
      () => decoder.push(big),
      (err: unknown) => err instanceof WorkerOutputStreamError && err.limit === 'line',
    )
  })
})

describe('removeContainerOutcome surfaces docker rm failures and retries one transient busy refusal', () => {
  const NAME = 'kovo-lab-app-busy'
  /** A supervisor whose Docker exec edge answers `container rm` from a script and `inspect` from `inspected`. */
  function supervisorOf(
    rmReplies: readonly (string | null)[],
    inspected: string | null,
    stopReply: string | null = null,
  ) {
    const stateDir = mkdtempSync(join(tmpdir(), 'kovo-reaper-rm-'))
    const calls: string[][] = []
    let rmCount = 0
    const supervisor = new ContainerSupervisor({
      stateDir,
      env: {},
      docker: async args => {
        calls.push(args)
        if (args[0] === 'container' && args[1] === 'stop') {
          if (stopReply !== null) throw new Error(stopReply)
          return ''
        }
        if (args[0] === 'container' && args[1] === 'rm') {
          const failure = rmReplies[rmCount++] ?? null
          if (failure !== null) throw new Error(failure)
          return ''
        }
        if (args[0] === 'inspect') {
          if (inspected !== null) throw new Error(inspected)
          return 'sha256:0123'
        }
        return ''
      },
    })
    const rmCalls = () => calls.filter(a => a[0] === 'container' && a[1] === 'rm').length
    return {
      supervisor,
      calls,
      rmCalls,
      cleanup: () => rmSync(stateDir, { recursive: true, force: true }),
    }
  }

  test('a removal already in progress is re-issued once and then settles removed', async t => {
    const busy = `Error response from daemon: removal of container ${NAME} is already in progress`
    const lab = supervisorOf([busy, null], null)
    t.after(lab.cleanup)
    assert.equal(
      await lab.supervisor.removeContainerOutcome(undefined, 'run-busy', NAME),
      'removed',
    )
    assert.equal(lab.rmCalls(), 2)
  })

  test('a busy container gone by the retry still settles absent through inspect', async t => {
    const busy = `Error response from daemon: removal of container ${NAME} is already in progress`
    const lab = supervisorOf(
      [busy, `Error response from daemon: No such container: ${NAME}`],
      'No such object',
    )
    t.after(lab.cleanup)
    assert.equal(await lab.supervisor.removeContainerOutcome(undefined, 'run-busy', NAME), 'absent')
    assert.equal(lab.rmCalls(), 2)
  })

  test('a hard rm failure is never retried and the retained warning carries docker stderr', async t => {
    const warn = t.mock.method(console, 'warn', () => {})
    const stderr = `Error response from daemon: cannot remove container ${NAME}: could not kill: permission denied`
    const lab = supervisorOf([stderr], null)
    t.after(lab.cleanup)
    assert.equal(
      await lab.supervisor.removeContainerOutcome(undefined, 'run-hard', NAME),
      'retained',
    )
    assert.equal(lab.rmCalls(), 1)
    const warned = warn.mock.calls.map(c => String(c.arguments[0]))
    assert.ok(
      warned.some(w => w.includes(NAME) && w.includes(stderr) && w.includes('run-hard')),
      JSON.stringify(warned),
    )
  })

  test('a zero-grace stop precedes rm, and a failed stop never blocks the removal', async t => {
    const lab = supervisorOf([null], null, `Error: container ${NAME} is not running`)
    t.after(lab.cleanup)
    assert.equal(
      await lab.supervisor.removeContainerOutcome(undefined, 'run-stop', NAME),
      'removed',
    )
    const verbs = lab.calls.filter(a => a[0] === 'container')
    assert.deepEqual(verbs, [
      ['container', 'stop', '--time', '0', NAME],
      ['container', 'rm', '--force', '--volumes', NAME],
    ])
  })
})

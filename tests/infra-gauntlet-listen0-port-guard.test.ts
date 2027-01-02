/**
 * A gauntlet app declared a host process never keeps an ephemeral port that a running container publishes: an engine
 * that forwards ports in the packet filter holds no socket on them, so `listen(0)` can be handed one and the scan then
 * refuses its own target. 127.0.0.1 only, `$0`; the container engine is a `docker` shim on `PATH`.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import type { GauntletReport } from '../scripts/lib/flash-gauntlet/gate.mts'
import {
  mintPrincipals,
  type PublishersOf,
  serveHostProcessApp,
} from '../scripts/lib/flash-gauntlet/wire-helpers.mts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const SCRATCH = mkdtempSync(join(tmpdir(), 'kovo-gauntlet-ports-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))

function serve(publishersOf: PublishersOf) {
  const dir = mkdtempSync(join(SCRATCH, 'app-'))
  mkdirSync(join(dir, 'src'))
  writeFileSync(
    join(dir, 'src', 'app.mjs'),
    `export const createApp = () => (_req, res) => res.end('ok')\n`,
  )
  const principals = mintPrincipals([{ handle: 'ada', tenant: 'acme', role: 'member' }])
  return serveHostProcessApp(dir, principals, publishersOf)
}

async function accepts(origin: string): Promise<boolean> {
  const socket = connect(Number(new URL(origin).port), '127.0.0.1')
  try {
    await once(socket, 'connect')
    return true
  } catch (err) {
    assert.equal((err as NodeJS.ErrnoException).code, 'ECONNREFUSED')
    return false
  } finally {
    socket.destroy()
  }
}

describe('a host-process app and published container ports', () => {
  test('a port no container publishes is kept at the first attempt', async () => {
    const asked: string[] = []
    const server = await serve(async origin => {
      asked.push(origin)
      return []
    })
    try {
      assert.deepEqual(asked, [server.origin])
      assert.equal(await (await fetch(server.origin)).text(), 'ok')
    } finally {
      await server.close()
    }
  })

  test('a published port is held until a free one is found, then closed', async () => {
    const asked: string[] = []
    const server = await serve(async origin => {
      asked.push(origin)
      if (asked.length === 1) return ['published-1']
      assert.equal(await accepts(asked[0]!), true, 'the refused port stays bound meanwhile')
      return []
    })
    try {
      assert.equal(asked.length, 2)
      assert.equal(server.origin, asked[1])
      assert.notEqual(server.origin, asked[0])
      assert.equal(await accepts(asked[0]!), false)
      assert.equal(await (await fetch(server.origin)).text(), 'ok')
    } finally {
      await server.close()
    }
    assert.equal(await accepts(server.origin), false)
  })

  test('when every attempt collides it fails, names each port and leaves no listener', async () => {
    const asked: string[] = []
    const fault = await serve(async origin => {
      asked.push(origin)
      return ['published-1']
    }).then(
      () => assert.fail('no port was free'),
      (err: Error) => err,
    )
    assert.match(fault.message, /containers publish every loopback port tried/)
    assert.ok(asked.length > 1)
    assert.equal(new Set(asked).size, asked.length, 'no port is tried twice')
    for (const origin of asked) {
      assert.ok(fault.message.includes(`${origin} (published-1)`), fault.message)
      assert.equal(await accepts(origin), false, origin)
    }
  })

  test('a lookup that rejects leaves no listener', async () => {
    const asked: string[] = []
    const served = serve(async origin => {
      asked.push(origin)
      throw new Error('lookup failed')
    })
    await assert.rejects(served, /lookup failed/)
    assert.equal(asked.length, 1)
    assert.equal(await accepts(asked[0]!), false)
  })
})

/** One running container; the first `inspect` of the run finds it publishing every port, a later one none. */
const DOCKER_SHIM = `#!${process.execPath}
const { appendFileSync, readFileSync } = require('node:fs')
const verb = process.argv[2]
appendFileSync(__LOG__, verb + '\\n')
if (verb === 'ps') console.log('c1')
else if (verb === 'inspect') {
  const nth = readFileSync(__LOG__, 'utf8').split('\\n').filter(v => v === 'inspect').length
  const all = Array.from({ length: 65535 }, (_, i) => ({ HostIp: '127.0.0.1', HostPort: String(i + 1) }))
  const ports = { '80/tcp': nth === 1 ? all : [] }
  console.log(JSON.stringify(['c1', ports, {}, '/c1', 'bridge']))
} else process.exit(1)
`

const STUB_CLI = `import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
const arg = name => process.argv[process.argv.indexOf(name) + 1]
const answer = await fetch(arg('--origin') + '/healthz')
writeFileSync(join(arg('--output-dir'), 'seen.json'), JSON.stringify({ origin: arg('--origin'),
  declared: process.env.KOVO_LAB_HOST_PROCESS_ORIGIN, status: answer.status }))
writeFileSync(join(arg('--output-dir'), 'summary.json'), JSON.stringify({ confirmedCount: 0, findingsTotal: 0,
  spentUsd: 0, stopReason: 'finished', sarifPath: null }))
`

/** An operator data dir with one enabled profile (the runner copies its rows, never its key). */
async function operatorDataDir(): Promise<string> {
  const dir = mkdtempSync(join(SCRATCH, 'operator-'))
  const store = openPrimedStore(dir)
  try {
    const { providerId } = saveModelProvider(
      { name: 'p', endpoint: 'https://api.example/v1', protocol: 'responses', key: 'sk-test-0001' },
      store,
    )
    const rates = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    await saveModelProfile(
      { providerId, name: 'm', model: 'vendor/model-a', contextWindow: 128_000, ...rates },
      store,
      { skipConnectionCheck: true },
    )
  } finally {
    store.close()
  }
  return dir
}

test('real process: a live run asks the engine and moves off a published port', async t => {
  const bin = join(SCRATCH, 'bin')
  mkdirSync(bin)
  const log = join(SCRATCH, 'docker.log')
  writeFileSync(join(bin, 'docker'), DOCKER_SHIM.replaceAll('__LOG__', JSON.stringify(log)))
  chmodSync(join(bin, 'docker'), 0o755)
  const cli = join(SCRATCH, 'kovo-cli.mjs')
  writeFileSync(cli, STUB_CLI)
  const outDir = join(SCRATCH, 'run')
  const caseId = 'csv-export-cross-tenant'
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [
      resolve(import.meta.dirname, '..', 'scripts', 'flash-gauntlet.mts'),
      ...['--mode', 'live', '--json', '--cases', caseId, '--concurrency', '1'],
      ...['--kovo-cli', cli, '--data-dir', await operatorDataDir(), '--out-dir', outDir],
    ],
    {
      env: {
        ...process.env,
        PATH: `${bin}:${process.env.PATH}`,
        DOCKER_HOST: `unix://${join(SCRATCH, 'engine.sock')}`,
        KOVO_NODE_LOCKS_DIR: join(SCRATCH, 'node-locks'),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  let stdout = ''
  let stderr = ''
  child.stdout?.setEncoding('utf8').on('data', (chunk: string) => (stdout += chunk))
  child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (stderr += chunk))
  await once(child, 'close')
  const report = JSON.parse(stdout) as GauntletReport
  assert.equal(report.inconclusive, 0, stderr)
  for (const variant of ['vulnerable', 'clean_twin']) {
    const file = join(outDir, 'cells', `${caseId}-${variant}`, 'out', 'seen.json')
    const seen = JSON.parse(readFileSync(file, 'utf8')) as Record<string, unknown>
    assert.equal(seen.declared, seen.origin, variant)
    assert.equal(seen.status, 200, variant)
  }
  const inspects = readFileSync(log, 'utf8')
    .split('\n')
    .filter(verb => verb === 'inspect')
  assert.equal(inspects.length, 3, 'one cell collided once, the other never')
  assert.doesNotMatch(stderr, /not checked against published ports/)
})

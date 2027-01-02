/**
 * Kovo's server beside a gate, for `installed-lab-copies-docker.test.ts`: this program runs in a container on the networks
 * the server has in an installation, and proves over the server's own modules. A real `LabRunner` (without an engine), the run
 * session's fork universe, the real broker and prove host, and the untouched kernel.
 *
 *   node installed-lab-driver.ts <origin of the app>
 *
 * It takes one word per line and answers one JSON line each: `prove` (two orders at once from one wallet of twenty, three
 * times over), `ready` (makes sure a copy could be had), `page` (spends in a copy as a browser of a proof reaches it, and
 * says what the page and the lab itself show then), `start` (what a server does when it starts) and `end` (the run ends).
 * `DRIVER_STATE_DIR` is a state dir that outlives it.
 */
import { lookup } from 'node:dns/promises'
import { subscribe } from 'node:diagnostics_channel'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { request } from 'node:http'
import { createInterface } from 'node:readline'
import { createLoopbackProxy } from '../../src/server/boundary/egress/gateway.ts'
import { exactOriginProxyPolicy } from '../../src/server/boundary/egress/wire-target.ts'
import { createLoopbackTargetDial } from '../../src/server/core/ports/universe-dial.ts'
import { LabRunner } from '../../src/server/lab-runner.ts'
import { MAX_PROVE_ROUND_TIMEOUT_MS } from '../../src/server/run-safety-budgets.ts'
import {
  labForkDbSnapshots,
  runForkUniverseBinding,
} from '../../src/server/orchestration/run-fork-prewarm.ts'
import { labRunAttachScope } from '../../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { LAB_COPIES_REFUSED } from '../../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { createSeamScanRuntime } from './seam-scan-runtime.ts'
import { noSqliteSearch } from './hermetic-db-reads.ts'

const [origin = ''] = process.argv.slice(2)
const RUN = 'run-of-driver'
const never = new AbortController().signal

/** What the server asked of an engine: it has none, and must need none. */
const engine: string[] = []
const runner = new LabRunner({
  listSqliteFiles: noSqliteSearch,
  docker: argv => {
    engine.push(argv.join(' '))
    return Promise.reject(new Error('this server has no engine'))
  },
  stateDir: process.env.DRIVER_STATE_DIR ?? mkdtempSync(join(tmpdir(), 'driver-')),
  env: process.env,
})
const scope = labRunAttachScope(false, origin)
const universe = runForkUniverseBinding(runner, RUN, scope, labForkDbSnapshots)
if (universe.kind !== 'bound') throw new Error(`the run has no fork universe: ${universe.kind}`)

const refusals: string[] = []
subscribe(LAB_COPIES_REFUSED, message => refusals.push((message as { reason: string }).reason))
const forks: string[] = []
const { port } = universe
const forkUniverse = {
  ...universe,
  port: {
    ...port,
    fork: async (...asked: Parameters<typeof port.fork>) => {
      const out = await port.fork(...asked)
      if (out.kind === 'forked') {
        forks.push(out.fork.forkId)
        console.log(JSON.stringify({ forked: out.fork.forkId }))
      }
      return out
    },
  } as typeof port,
}

const PROOF = `
  const customer = kovo.user('member')
  const order = w => () => customer.fetch('/wallets/' + w.id + '/orders', { method: 'POST', json: {} })
  await kovo.setup(() => customer.fetch('/wallets', { method: 'POST', json: {} }).then(r => r.json()))
  await kovo.probe(w => kovo.sync([order(w), order(w), order(w)]), {
    observe: w => customer.fetch('/wallets/' + w.id),
  })`

/** The one prove host of the run, which remembers what earlier proofs had. */
let runtime: ReturnType<typeof createSeamScanRuntime> | null = null
const runtimeOfRun = (): NonNullable<typeof runtime> =>
  (runtime ??= createSeamScanRuntime({
    target: origin,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-1' } },
    },
    forkUniverse,
    resolve: async host => await lookup(host, { all: true }),
    maxDurationMs: 600_000,
  }))

async function prove() {
  const rt = await runtimeOfRun()
  const out = await rt.kernel.runProofScript({
    ...{ oracle: 'economic_conservation', script: PROOF },
    // The product's own ceiling: how fast a loaded computer is decides no case here.
    timeoutMs: MAX_PROVE_ROUND_TIMEOUT_MS,
  })
  return {
    confirmed: out.confirmed,
    reason: out.reasonCode ?? null,
    detail: JSON.stringify(out),
  }
}

/** One request through the proxy a page of a proof on a copy has. */
async function page(): Promise<{ page: string; lab: string }> {
  const out = await port.fork(never, 'prove', { kind: 'fresh_state' })
  if (out.kind !== 'forked') throw new Error(`no copy: ${out.reason}`)
  const { fork } = out
  const wire = { forkId: fork.forkId, loopbackOrigin: fork.origin, canonicalOrigin: origin }
  const targetDial = createLoopbackTargetDial({ ...wire, s0Epoch: null, templateId: null })
  if (targetDial === null) throw new Error('the copy has no dial')
  const policy = exactOriginProxyPolicy(new URL(origin), async () => undefined)
  const proxy = await createLoopbackProxy({ ...policy, targetDial })
  try {
    const shown = await new Promise<string>((resolve, reject) => {
      const headers = {
        ...{ host: new URL(origin).host, 'proxy-authorization': proxy.authorizationHeader },
      }
      const asked = request(
        { host: proxy.host, port: proxy.port, method: 'POST', path: `${origin}/`, headers },
        response => {
          let body = ''
          response.on('data', chunk => (body += String(chunk))).on('end', () => resolve(body))
        },
      )
      asked.on('error', reject).end()
    })
    return { page: shown, lab: await (await fetch(origin)).text() }
  } finally {
    await proxy.close()
    await fork.dispose()
  }
}

async function answer(word: string): Promise<unknown> {
  const before = forks.length
  switch (word) {
    case 'ready': {
      const reading = await port.forkability(never)
      const said = { scope: scope.kind, refusals: refusals.splice(0) }
      return reading.kind === 'attested' ? { ...said, ...reading.value } : { ...said, ...reading }
    }
    case 'prove': {
      const out = await prove()
      return { ...out, copies: forks.slice(before), refusals: refusals.splice(0) }
    }
    case 'page':
      return page()
    case 'start':
      // Without an engine it finds no containers of its own to clear up.
      await runner.recoverOnStartup().catch(() => {})
      return { asked: engine.splice(0).length }
    case 'end':
      await (await runtime)?.dispose()
      await runner.disposeAttachForks(RUN)
      return { engine }
    default:
      throw new Error(`the driver knows no ${word}`)
  }
}

for await (const word of createInterface({ input: process.stdin })) {
  console.log(JSON.stringify({ answer: await answer(word) }))
  if (word === 'end') process.exit(0)
}

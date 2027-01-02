/**
 * `createInProcessExecutionSeam` canary listener lifecycle (Rung-1 loopback): a `local-lab` cell mints reachable
 * `http://127.0.0.1:<port>/c/...` OOB callbacks through the seam's own `oobCustody` (never the synthetic `https://`
 * fallback), the listener it started is stopped at dispose with no leaked server handle, a caller-started listener
 * is left running, concurrent cells share one refcounted listener, and a `public` cell starts nothing. A loopback
 * callback origin raises one structured `canary.loopback_callback_origin` diagnostic naming the bind/advertise overrides;
 * a non-loopback advertised origin raises none.
 */
import { SECRET_READBACK_REPLY } from '../src/server/boundary/transport/canary-broker-readback-reply.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import {
  createInProcessExecutionSeam,
  type InProcessExecutionSeam,
  type InProcessExecutionSeamOptions,
} from '../src/server/app/in-process-execution-seam.ts'
import { leaseLocalLabCanaryListener } from '../src/server/app/local-lab-canary-listener.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
process.env.KOVO_SCA_TRIVY = 'off'
for (const key of [
  'KOVO_CANARY_PUBLIC_URL',
  'KOVO_CANARY_BASE_URL',
  'KOVO_CANARY_PORT',
  'KOVO_CANARY_DNS_HOST',
  'KOVO_CANARY_DNS_PORT',
])
  delete process.env[key]

const INERT_PROFILE = {
  name: 'Canary-Lifecycle-Inert',
  endpoint: 'http://127.0.0.1:9/v1',
  model: 'kovo-canary-lifecycle-inert',
  protocol: 'responses' as const,
  key: `sk-cell-${randomUUID().replace(/-/g, '')}`,
  priority: 100,
  enabled: true,
  contextWindow: 128_000,
  maxTokens: 4096,
  thinkingLevel: 'medium' as const,
  roleAffinity: 'tactical' as const,
  inputCostPerMtok: 0,
  cachedInputCostPerMtok: 0,
  outputCostPerMtok: 0,
}

let target: Server
let origin = ''
const dirs: string[] = []

before(async () => {
  target = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end('{}')
  })
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
})

after(async () => {
  await new Promise<void>(r => target.close(() => r()))
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

type Harness = {
  readonly cell: (
    environment?: InProcessExecutionSeamOptions['environment'],
    repo?: InProcessExecutionSeamOptions['repo'],
  ) => Promise<InProcessExecutionSeam>
  readonly canary: ReturnType<typeof getAppRuntime>['canaryBroker']
  readonly loopbackDiagnostics: (cell: InProcessExecutionSeam) => readonly LoopbackDiagnostic[]
}

type LoopbackDiagnostic = { readonly message: string; readonly detail: Record<string, unknown> }
const LOOPBACK_DIAGNOSTIC = 'canary.loopback_callback_origin'
const LOOPBACK_COUNTER = 'seam.in_process.canary_loopback_callback_origin'

async function withHarness(fn: (h: Harness) => Promise<void>): Promise<void> {
  const dir = mkdtempSync(join(tmpdir(), 'in-process-canary-'))
  dirs.push(dir)
  const storage = new Store(dir)
  await saveModelProfile(INERT_PROFILE, storage, { skipConnectionCheck: true })
  const runtime = getAppRuntime({ dataDir: dir, store: storage })
  const canary = runtime.canaryBroker
  const broker = new RequestBroker({
    storage,
    canaryBroker: canary,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  const services = { broker, personaAuth: new PersonaAuthManager(), canaryBroker: canary }
  const cell = (
    environment: InProcessExecutionSeamOptions['environment'] = 'local-lab',
    repo: InProcessExecutionSeamOptions['repo'] = {
      kind: 'whitebox',
      repoDir: SOURCE_REPO_DIR,
    },
  ) =>
    createInProcessExecutionSeam({
      storage,
      repo,
      services,
      // A public project seeds an HTTPS origin; the cell sends nothing, only the listener lifecycle is observed.
      target: environment === 'public' ? 'https://public-cell.example' : origin,
      environment,
      capabilityTier: 2,
      goal: 'canary listener lifecycle cell',
      personas: [
        {
          id: 'lifecycle_persona',
          tenantId: 'tenant-one',
          role: 'viewer',
          privilegeTier: 'low',
          authKind: 'bearer',
          secret: `tok-${randomUUID()}`,
        },
      ],
      budgetUsd: 1,
      maxDurationMs: 10_000,
      signal: new AbortController().signal,
    })
  try {
    const loopbackDiagnostics = (c: InProcessExecutionSeam): readonly LoopbackDiagnostic[] =>
      storage
        .eventsAfter(c.run.id, 0)
        .filter(e => e.kind === LOOPBACK_DIAGNOSTIC)
        .map(e => ({ message: e.message, detail: e.detail as Record<string, unknown> }))
    await fn({ cell, canary, loopbackDiagnostics })
  } finally {
    await canary.stopListener()
    await runtime.dispose()
    storage.close()
  }
}

const serverHandles = (): number =>
  process.getActiveResourcesInfo().filter(r => r === 'TCPServerWrap').length

function mintLive(cell: InProcessExecutionSeam): { token: string; value: string } {
  const custody = cell.seam.swarmRuntime?.oobCustody
  assert.ok(custody, 'seam exposes OOB custody')
  assert.equal(custody.kind, 'bound')
  return custody.mintOobCallback('live', SECRET_READBACK_REPLY)
}

describe('createInProcessExecutionSeam canary listener lifecycle', () => {
  it('local-lab: starts a loopback listener, records hits, and stops it at dispose without leaks', async () => {
    await withHarness(async ({ cell, canary, loopbackDiagnostics }) => {
      assert.equal(canary.listenerInfo().running, false, 'no caller started the listener')
      const handlesBefore = serverHandles()
      const c = await cell()
      const info = canary.listenerInfo()
      assert.equal(info.running, true)
      assert.equal(info.host, '127.0.0.1')
      assert.equal(c.counters()['seam.in_process.canary_listener_owned'], 1)
      assert.equal(c.counters()[LOOPBACK_COUNTER], 1)
      const [diag, ...extra] = loopbackDiagnostics(c)
      assert.ok(diag, 'loopback callback origin raises a structured run diagnostic')
      assert.equal(extra.length, 0, 'exactly one diagnostic per cell')
      assert.equal(diag.detail['callbackOrigin'], `http://127.0.0.1:${info.port}`)
      assert.equal(diag.detail['bindHost'], '127.0.0.1')
      assert.deepEqual(diag.detail['overrideEnv'], [
        'KOVO_CANARY_HOST',
        'KOVO_CANARY_ADVERTISE_HOST',
        'KOVO_CANARY_PUBLIC_URL',
      ])
      assert.match(diag.message, /container or network namespace/)
      assert.match(diag.message, /KOVO_CANARY_HOST/)
      assert.match(diag.message, /KOVO_CANARY_ADVERTISE_HOST/)
      const minted = mintLive(c)
      assert.match(
        minted.value,
        /^http:\/\/127\.0\.0\.1:\d+\//,
        'live loopback URL, not synthetic https',
      )
      assert.ok(minted.value.startsWith(`http://127.0.0.1:${info.port}/`))
      const res = await fetch(minted.value)
      const body = await res.text()
      assert.equal(res.status, 200)
      assert.equal(res.headers.get('content-length'), String(Buffer.byteLength(body)))
      const check = canary.checkCanary(minted.token, { runId: c.run.id })
      assert.ok(check.hits.length >= 1, 'callback hit recorded')
      await c.dispose()
      await c.dispose() // idempotent
      assert.equal(canary.listenerInfo().running, false, 'seam-started listener stopped')
      assert.equal(serverHandles(), handlesBefore, 'no leaked listener socket')
      await assert.rejects(fetch(minted.value), 'closed listener refuses connections')
    })
  })

  it('caller-started listener is reused and left running at dispose', async () => {
    await withHarness(async ({ cell, canary, loopbackDiagnostics }) => {
      const started = await canary.startListener({ host: '127.0.0.1', port: 0 })
      const c = await cell()
      assert.equal(c.counters()['seam.in_process.canary_listener_external'], 1)
      assert.equal(
        c.counters()[LOOPBACK_COUNTER],
        1,
        'a caller-started loopback listener is diagnosed too',
      )
      assert.equal(loopbackDiagnostics(c).length, 1)
      assert.equal(c.counters()['seam.in_process.canary_listener_owned'], undefined)
      assert.ok(mintLive(c).value.startsWith(`http://127.0.0.1:${started.port}/`))
      await c.dispose()
      assert.equal(canary.listenerInfo().running, true, 'caller-owned listener untouched')
      assert.equal(canary.listenerInfo().port, started.port)
    })
  })

  it('concurrent local-lab cells share one listener until the last cell disposes', async () => {
    await withHarness(async ({ cell, canary }) => {
      const [a, b] = await Promise.all([cell(), cell()])
      const port = canary.listenerInfo().port
      assert.ok(mintLive(a).value.startsWith(`http://127.0.0.1:${port}/`))
      assert.ok(mintLive(b).value.startsWith(`http://127.0.0.1:${port}/`))
      await a.dispose()
      assert.equal(canary.listenerInfo().running, true, 'still held by the second cell')
      await b.dispose()
      assert.equal(canary.listenerInfo().running, false)
    })
  })

  it('a lease acquired while the last holder is releasing owns a fresh listener (stop in flight is awaited)', async () => {
    await withHarness(async ({ canary }) => {
      const counters: string[] = []
      const diag = { bump: (name: string) => void counters.push(name), event: () => {} }
      const releaseFirst = await leaseLocalLabCanaryListener(canary, 'local-lab', diag)
      const stalePort = canary.listenerInfo().port
      // The acquirer suspends at its stop-in-flight check; the last holder's release then starts the stop in the
      // same tick, so the listener still reports `running` when the acquirer resumes.
      const acquiring = leaseLocalLabCanaryListener(canary, 'local-lab', diag)
      const releasing = releaseFirst()
      assert.equal(canary.listenerInfo().running, true, 'stop is in flight, server not yet cleared')
      const releaseSecond = await acquiring
      await releasing
      assert.deepEqual(
        counters.filter(c => c.startsWith('seam.in_process.canary_listener_')),
        ['seam.in_process.canary_listener_owned', 'seam.in_process.canary_listener_owned'],
        'the racing acquirer owns a listener, never the external no-op lease',
      )
      const info = canary.listenerInfo()
      assert.equal(info.running, true, 'racing acquirer holds a live listener')
      const res = await fetch(`http://127.0.0.1:${info.port}/`).catch((err: unknown) => err)
      assert.ok(
        res instanceof Response,
        `listener port ${info.port} (stale ${stalePort}) accepts connections`,
      )
      await releaseSecond()
      assert.equal(
        canary.listenerInfo().running,
        false,
        'the racing acquirer stops the listener it owns',
      )
    })
  })

  it('local-lab: a non-loopback advertised callback origin raises no loopback diagnostic', async () => {
    await withHarness(async ({ cell, canary, loopbackDiagnostics }) => {
      await canary.startListener({
        host: '127.0.0.1',
        port: 0,
        publicBaseUrl: 'https://oob.kovo-lab.test',
      })
      assert.equal(
        new URL(canary.listenerInfo().effectiveBaseUrl ?? '').hostname,
        'oob.kovo-lab.test',
      )
      const c = await cell()
      try {
        assert.equal(c.counters()['seam.in_process.canary_listener_external'], 1)
        assert.equal(c.counters()[LOOPBACK_COUNTER], undefined)
        assert.equal(loopbackDiagnostics(c).length, 0)
      } finally {
        await c.dispose()
      }
    })
  })

  it(
    'a repo mount removal failure (a file under a 0555 dir) still releases the seam-owned listener',
    {
      skip: process.getuid?.() === 0 ? 'root bypasses directory write permission' : false,
    },
    async () => {
      const repoDir = mkdtempSync(join(tmpdir(), 'in-process-canary-repo-'))
      dirs.push(repoDir)
      const locked = join(repoDir, 'locked')
      mkdirSync(locked)
      writeFileSync(join(locked, 'file.txt'), 'x')
      chmodSync(locked, 0o555)
      const unlock: string[] = [locked]
      try {
        await withHarness(async ({ cell, canary }) => {
          const handlesBefore = serverHandles()
          const c = await cell('local-lab', { kind: 'whitebox', repoDir })
          assert.equal(canary.listenerInfo().running, true)
          const mount = c.seam.v9RepoDir
          assert.ok(mount, 'white-box cell mounts the repo clone')
          unlock.push(join(mount, 'locked'))
          // macOS reports the parent it could not empty, Linux the file it could not remove.
          const code = process.platform === 'darwin' ? 'ENOTEMPTY' : 'EACCES'
          await assert.rejects(c.dispose(), { code })
          assert.equal(
            canary.listenerInfo().running,
            false,
            'listener released despite the failed rmSync',
          )
          assert.equal(serverHandles(), handlesBefore, 'no leaked listener socket')
        })
      } finally {
        for (const d of unlock) chmodSync(d, 0o755)
      }
    },
  )

  it('public cell never starts the listener', async () => {
    await withHarness(async ({ cell, canary, loopbackDiagnostics }) => {
      const c = await cell('public')
      try {
        assert.equal(canary.listenerInfo().running, false)
        assert.equal(c.counters()['seam.in_process.canary_listener_owned'], undefined)
        assert.equal(c.counters()[LOOPBACK_COUNTER], undefined)
        assert.equal(loopbackDiagnostics(c).length, 0)
      } finally {
        await c.dispose()
      }
    })
  })
})

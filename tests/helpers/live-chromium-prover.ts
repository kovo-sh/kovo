/**
 * The whole `browser_exec` chain over a loopback app, for tests: real Chromium, the engine's own round custody over one
 * real `RequestBroker` and its origin barrier, the real prove host and the untouched kernel. Two users, alice and bob,
 * each with a session cookie (or the same session as a bearer token). The run fact log is the `sealedProveRun` test fill of the broker WireTap.
 */
import assert from 'node:assert/strict'
import { rmSync } from 'node:fs'
import { after, before } from 'node:test'

import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import { createSeamRoundCustody } from '../../src/server/engine/coding-swarm/seam-kernel-port.ts'
import type { V9Option7ExecutionSeam } from '../../src/server/engine/index.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/prove-host.ts'
import { makeLabGrant } from '../v4-tier-helpers.ts'
import { sealedProveRun } from './browser-exec-causal-host.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
  createTestCodingSwarmSeam,
  seamFieldsFor,
} from './seam-test-factory.ts'
import { storeScratchDir } from './store-scratch-root.ts'
import { openPrimedStore } from './store-template.ts'

const USERS = ['alice', 'bob'] as const
const sessionOf = (user: string) => `${user}-session-7be1d04a`

/** Who a request's session cookie names. */
export function userOf(cookie: string | undefined): (typeof USERS)[number] | 'anonymous' {
  const cookies = (cookie ?? '').split(/;\s*/)
  return USERS.find(u => cookies.includes(`sid=${sessionOf(u)}`)) ?? 'anonymous'
}

/** Who a request's bearer token names. */
export const bearerOf = (authorization: string | undefined) =>
  USERS.find(u => authorization === `Bearer ${sessionOf(u)}`) ?? 'anonymous'

type SignIn = 'cookie' | 'bearer'

const personaOf = (user: string, origin: string, signIn: SignIn) =>
  ({
    ...{ id: user, handle: user, roleLabel: 'member', tenantRef: 'org-a', canaryMarkers: [] },
    originAllowlist: [origin],
    ...(signIn === 'cookie'
      ? { authKind: 'cookie', headerName: 'Cookie', secret: `sid=${sessionOf(user)}` }
      : { authKind: 'bearer', headerName: null, secret: sessionOf(user) }),
  }) as unknown as ResolvedPersona

export interface LiveProverApp {
  readonly runId: string
  readonly origin: string
  /** Body of the last write the app took: what a page's own write is sealed with. */
  readonly lastWrittenBody: () => string | null
  /** How both users sign in (absent: with their cookie). */
  readonly signIn?: SignIn
}

/** Registers the file's `before` / `after` hooks: one browser and broker for every test. */
export function liveChromiumProver(scratchPrefix: `kovo-${string}-`) {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const storeDir = storeScratchDir(scratchPrefix)
  const storage = openPrimedStore(storeDir)
  let scoped: ScopedBrowser | null = null
  let gap: string | null = null
  before(async () => {
    try {
      const options = buildPlaywrightChromiumLaunchOptions({ env: process.env })
      await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
      scoped = new ScopedBrowser(broker)
    } catch (err) {
      gap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
    }
  })
  after(async () => {
    await scoped?.close()
    await broker.closeTransport()
    storage.close()
    rmSync(storeDir, { recursive: true, force: true })
  })

  const hostFor = ({ runId, origin, lastWrittenBody, signIn = 'cookie' }: LiveProverApp) => {
    const run = sealedProveRun(async (persona, req) => {
      const res = await fetch(req.url, {
        method: req.method,
        headers: {
          ...req.headers,
          ...(signIn === 'cookie'
            ? { cookie: `sid=${sessionOf(persona)}` }
            : { authorization: `Bearer ${sessionOf(persona)}` }),
        } as HeadersInit,
        ...(typeof req.body === 'string' ? { body: req.body } : {}),
        redirect: 'manual',
      })
      const headers = Object.fromEntries(res.headers)
      return { status: res.status, headers, body: await res.text() }
    })
    const grant = makeLabGrant(origin, {
      ...{ tier: 3, maxRpsPerOrigin: 1_000 },
      personas: new Map(USERS.map(user => [user, personaOf(user, origin, signIn)])),
      isStateChangeApproved: () => ({ kind: 'approved' }),
      // The run whose origin barrier admits the round's page hops.
      scopePolicy: { mode: 'ephemeral_lab', targetOrigins: [origin], runId },
    }) as unknown as Grant
    assert.ok(scoped !== null)
    const browser = bindLiveSeamBrowser(scoped, grant, [origin], ex => {
      const url = new URL(ex.pathAndQuery, ex.origin)
      if (ex.method === 'GET') return run.sealLoad(ex.personaHandle, url.href, ex.status, ex.body)
      return run.sealHop(ex.personaHandle, {
        ...{ method: ex.method, url, status: ex.status, responseBody: ex.body },
        ...{
          requestHeaders: { 'content-type': 'application/json' },
          body: lastWrittenBody(),
        },
        responseHeaders: { 'content-type': 'application/json' },
      })
    })
    assert.ok(browser !== null)
    const seam: V9Option7ExecutionSeam = {
      ...NO_SEAM_RUN_CONTROLS,
      frontierStore: NO_FRONTIER_STORE,
      getMetrics: ZERO_SEAM_METRICS,
      hostRuntime: liveHostRuntime,
      ...seamFieldsFor(createTestCodingSwarmSeam()),
      ...{ storage, browser },
      v9ProveRoundBroker: { workerId: 'w-page-plant', broker },
      v9CrossOriginRead: null,
      v9CrossSiteOrigin: null,
      hostPassiveIntrospect: { kind: 'unavailable' },
      v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
      v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
      v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
      v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
      v9LabCopy: { state: () => ({ kind: 'idle' }) },
      v9ForkUniverse: { kind: 'unavailable', reason: 'no_lab_fork' },
      v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
    }
    const state = { runId, seam, counters: new Map(), bump: () => undefined }
    const custody = createSeamRoundCustody(state, run.send)
    const counters: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(run.evidence),
      ...{ runId, targetOrigin: origin, send: run.send, runtime: custody.runtime },
      ...{ browserPort: custody.browser, originQuiesce: custody.originQuiesce },
      personas: attestedPersonas(
        USERS.map(id => ({
          ...{ id, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
        })),
      ),
      onCounter: name => void counters.push(name),
    })
    return { host, counters }
  }

  return { hostFor, gap: () => gap }
}

/**
 * A session-labelled hop with nothing to carry rides a detached jar (`lazy_skipped`). When its response only clears
 * cookies, the jar must still join the table so the open page drops its own copy (a cookie seeded from the vault), and
 * a jar with nothing but such records must never cost a live session its place. Real broker and wire tap; the upstream
 * and the browser context are recorders.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import { MAX_JARS_PER_ASSIGNMENT } from '../src/server/run-safety-budgets.ts'
import { brokerRunStateCounts } from './helpers/broker-run-state.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

const ORIGIN = 'https://app.detached-jar.example'
const HOST = new URL(ORIGIN).hostname
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const RUN = 'run-detached-clear'
const SID_SLOT = { name: 'sid', domain: HOST, path: '/' }

/** `/set/<name>/<value>` issues a cookie, `/clear/<name>` ends one; a `?hold` answer waits for `release()` (oldest first). */
function harness() {
  const cookies: string[] = []
  const held: Array<() => void> = []
  const transport = async (
    url: URL,
    _address: unknown,
    _signal: unknown,
    options?: { headers?: Record<string, string> },
  ) => {
    const sent = Object.entries(options?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')
    cookies.push(sent?.[1] ?? '')
    if (url.search === '?hold') await new Promise<void>(resolve => held.push(resolve))
    const [, verb, name, value] = url.pathname.split('/')
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    if (verb === 'set') headers['set-cookie'] = `${name}=${value}; Path=/; Secure`
    if (verb === 'clear') headers['set-cookie'] = `${name}=; Path=/; Max-Age=0; Secure`
    return { status: 200, headers, body: '{"ok":true}' }
  }
  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: false,
    maxRpsPerOrigin: 1000,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    transport: transport as never,
  })
  const scopeOf = (session: string) => ({ runId: RUN, assignmentId: 'a1', session })
  const send = (pathAndQuery: string, session: string, csrfBind = false) =>
    broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null } as const,
        ...{ origin: ORIGIN, method: 'GET', pathAndQuery, ...scopeOf(session) },
        ...(csrfBind ? { csrfBind } : {}),
      },
      grant,
      AbortSignal.timeout(5_000),
    )
  const untilHeld = async (n: number) => {
    for (let i = 0; i < 200 && held.length < n; i += 1) await new Promise(r => setImmediate(r))
    assert.equal(held.length, n)
  }
  /** One page request through the wire tap; returns the cookie writes the page's context received. */
  const tapped = async (path: string, session: string) => {
    const writes: unknown[] = []
    const denied: unknown[] = []
    const route: WireTapRoute = {
      request: () => ({
        url: () => ORIGIN + path,
        method: () => 'GET',
        headers: () => ({}),
        postData: () => null,
        resourceType: () => 'fetch',
        isNavigationRequest: () => false,
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async () => undefined,
      fulfill: async () => undefined,
    }
    const context = {
      addInitScript: async () => undefined,
      route: async () => undefined,
      clearCookies: async (filter?: object) => void writes.push(['clear', filter]),
      addCookies: async (set: { name: string }[]) =>
        void writes.push(['set', set.map(c => c.name)]),
    }
    await interceptBrowserRequest(route, context, wireTapDeps, {
      ...{ broker, grant, tier: 3, allowLocalLab: false, assetScope: undefined },
      ...{ pageOrigin: ORIGIN, persona: undefined, brokerScope: scopeOf(session), secrets: [] },
      beforeWireSend: async () => undefined,
      ...{ quiesceOf: HOP_LEASE_ONLY, requestGuard: UNGUARDED_REQUESTS, timeoutMs: 2_000 },
      ...{ signal: AbortSignal.timeout(2_000), xhrBodyBudget: { chars: 0 } },
      onDenied: d => void denied.push(d.reason),
      onRecord: () => undefined,
    })
    assert.deepEqual(denied, [])
    return writes
  }
  return {
    ...{ broker, cookies, send, tapped, untilHeld },
    release: (n = held.length) => held.splice(0, n).forEach(resolve => resolve()),
    delta: (session: string) => broker.jarRotationDeltaForBrowser(scopeOf(session), ORIGIN),
    jars: () => brokerRunStateCounts(broker, RUN).sessionJars,
  }
}

describe('a detached jar whose response only clears cookies', () => {
  test('joins the table, so the page drops the cleared cookie', async t => {
    const h = harness()
    t.after(() => h.broker.closeTransport())
    assert.deepEqual(await h.tapped('/clear/sid', 's'), [['clear', SID_SLOT]])
    assert.equal(h.jars(), 1)
  })

  test('a jar already in the table clears the same slot, and a plain response joins nothing', async t => {
    const h = harness()
    t.after(() => h.broker.closeTransport())
    assert.deepEqual(await h.tapped('/plain', 'idle'), [])
    assert.equal(h.jars(), 0)
    await h.send('/set/theme/dark', 's')
    const writes = await h.tapped('/clear/sid', 's')
    assert.deepEqual(writes, [
      ['clear', SID_SLOT],
      ['set', ['theme']],
    ])
  })

  test('merged into a sibling that joined first, a later clear ends its cookie and nothing else', async t => {
    const h = harness()
    t.after(() => h.broker.closeTransport())
    const clearing = h.send('/clear/sid?hold', 's')
    await h.untilHeld(1)
    await h.send('/set/sid/SIBLING_SID', 's')
    await h.send('/set/theme/dark', 's')
    h.release()
    await clearing
    await h.send('/plain', 's')
    assert.equal(h.cookies.at(-1), 'theme=dark')
    assert.deepEqual(h.delta('s').cleared, [SID_SLOT])
  })

  test('shared by two exchanges, its clear is merged once and never ends a later login', async t => {
    const h = harness()
    t.after(() => h.broker.closeTransport())
    const clearing = h.send('/clear/sid?hold', 's', true)
    await h.untilHeld(1)
    const plain = h.send('/plain?hold', 's')
    await h.untilHeld(2)
    // Idle jars push the shared jar out of the table while both exchanges still hold it; a sibling then joins.
    for (let i = 0; i < MAX_JARS_PER_ASSIGNMENT; i += 1) await h.send('/plain', `idle${i}`, true)
    await h.send('/set/sid/OLD_SID', 's')
    h.release(1)
    await clearing
    await h.send('/plain', 's')
    assert.equal(h.cookies.at(-1), '')
    await h.send('/set/sid/FRESH_SID', 's')
    h.release()
    await plain
    await h.send('/plain', 's')
    assert.equal(h.cookies.at(-1), 'sid=FRESH_SID')
  })

  test('torn down mid-flight, it never joins the table', async t => {
    const h = harness()
    t.after(() => h.broker.closeTransport())
    const clearing = h.send('/clear/sid?hold', 's')
    await h.untilHeld(1)
    h.broker.revokeScope(RUN, 7)
    h.release()
    await clearing
    assert.equal(h.jars(), 0)
  })
})

describe('jar table ceiling', () => {
  test('cleared records yield to live sessions', async t => {
    const h = harness()
    t.after(() => h.broker.closeTransport())
    for (let i = 0; i < MAX_JARS_PER_ASSIGNMENT; i += 1) await h.send('/clear/sid', `out${i}`)
    assert.equal(h.jars(), MAX_JARS_PER_ASSIGNMENT)
    for (let i = 0; i < MAX_JARS_PER_ASSIGNMENT; i += 1)
      await h.send(`/set/sid/LIVE_${i}`, `live${i}`)
    assert.equal(h.jars(), MAX_JARS_PER_ASSIGNMENT)
    // Every jar is a live session now: a clear-only answer still returns, and evicts none of them.
    assert.equal((await h.send('/clear/sid', 'late')).status, 200)
    assert.deepEqual(h.delta('late').cleared, [])
    await h.send('/plain', 'live0')
    assert.equal(h.cookies.at(-1), 'sid=LIVE_0')
  })

  test('an empty jar is evicted before an older one that holds cleared records', async t => {
    const h = harness()
    t.after(() => h.broker.closeTransport())
    await h.send('/clear/sid', 'out')
    for (let i = 0; i < MAX_JARS_PER_ASSIGNMENT; i += 1) await h.send('/plain', `idle${i}`, true)
    assert.equal(h.jars(), MAX_JARS_PER_ASSIGNMENT)
    assert.deepEqual(h.delta('out').cleared, [SID_SLOT])
  })
})

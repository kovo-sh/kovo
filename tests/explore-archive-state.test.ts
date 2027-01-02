/**
 * Explore exchange archive + explore-only `kovo.state`, over a real loopback HTTP target.
 *
 * A 128 KiB response whose benign reference marker sits past byte 100,000 is fetched inside a real explore round
 * (`runExploreRound` over a real `node:vm` realm + `VmRejectionScope`). The full exact-scrubbed body must land in
 * `<scratch>/exchanges/<runTag>-e1.body` with a matching SHA-256, while the fake sentinel credentials (request
 * `authorization` / `cookie`, response `set-cookie`, and their echoes in the body) never reach disk.
 * `openExploreState` must persist across two separate explore rounds; inside `--prove` rounds
 * `createProveSnapshotState` reads a frozen snapshot whose writes stay round-local (C46).
 *
 * Defensive QA verification only: every exchange is a benign loopback GET against a test-owned fixture.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createContext } from 'node:vm'
import { after, before, describe, test } from 'node:test'

import { renderExploreRun } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import {
  type ExploreRecordedExchange,
  type ExploreRoundIo,
  type ProveExploreExchange,
  runExploreRound,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  createProveSnapshotState,
  ExploreStateError,
  openExploreState,
  readExploreStateSnapshot,
} from '../src/server/verify/coding-prove/prove-explore-state.ts'
import { PROVE_SCRIPT_IO_BUDGETS } from '../src/server/verify/coding-prove/prove-io-budgets.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { openVmRejectionScope } from '../src/server/verify/coding-prove/vm-rejection-scope.ts'
import { UNARMED_SENSORS } from './helpers/unarmed-sensors.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'

const AUTH_SENTINEL = 'tok-sentinel-auth-5f0c9a7e31d4'
const COOKIE_SENTINEL = 'sid-sentinel-cookie-8b2e6d4c90aa'
const SET_COOKIE_SENTINEL = 'rotated-sentinel-session-3c7f1e9b'
const MARKER = 'exportRef:"ref_marker_44a1b2c3"'
const BODY_BYTES = 128 * 1024

function bigBody(): string {
  const head = `{"echo":"${AUTH_SENTINEL} ${COOKIE_SENTINEL}","pad":"`
  const filler = 'a'.repeat(100_500 - head.length)
  const tail = `${MARKER} ${SET_COOKIE_SENTINEL}`
  return `${head}${filler}${tail}`.padEnd(BODY_BYTES - 2, 'b') + '"}'
}

const BODY = bigBody()
let origin = ''
const dirs: string[] = []
const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  const authed = req.headers.authorization === `Bearer ${AUTH_SENTINEL}`
  const body = authed ? BODY : '{"error":"unauthenticated"}'
  res.writeHead(authed ? 200 : 401, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'set-cookie': `sess=${SET_COOKIE_SENTINEL}; Path=/; HttpOnly`,
  })
  res.end(body)
})

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => {
  server.close()
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function scratch(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-explore-archive-'))
  dirs.push(d)
  return d
}

/** One explore round whose `user.fetch` is a real loopback fetch recording host-shaped exchanges. */
function openRound() {
  const exchanges: ExploreRecordedExchange[] = []
  const http = async (persona: string, pathAndQuery: string) => {
    const requestHeaders = {
      authorization: `Bearer ${AUTH_SENTINEL}`,
      cookie: `theme=dark; sid=${COOKIE_SENTINEL}`,
      accept: 'application/json',
    }
    const res = await fetch(`${origin}${pathAndQuery}`, { headers: requestHeaders })
    const responseBody = await res.text()
    exchanges.push({
      exchangeId: `x${exchanges.length + 1}`,
      actorPersona: persona,
      method: 'GET',
      origin,
      pathAndQuery,
      status: res.status,
      requestHeaders,
      requestBody: undefined,
      responseHeaders: Object.fromEntries(res.headers.entries()),
      responseBody,
    })
    return { status: res.status, bytes: responseBody.length }
  }
  const user = (id: string) => ({ fetch: (pathAndQuery: string) => http(id, pathAndQuery) })
  return (io: ExploreRoundIo) => {
    const vmContext = createContext({ kovo: { user, ...(io.state ? { state: io.state } : {}) } })
    return {
      vmContext,
      clock: new ProveRoundClock(liveHostRuntime),
      scope: openVmRejectionScope(vmContext),
      roundAbort: new AbortController(),
      readOpenPages: async () => undefined,
      deferred: [],
      cleanupWarnings: [],
      notes: new Map(),
      exchanges,
      consoleSnapshot: () => [],
      redirectCanaryOrigins: () => new Set<string>(),
      universeOf: () => ({ kind: 'canonical' as const }),
      personaCanaries: () => [],
      sensors: async () => UNARMED_SENSORS,
      logsOf: () => ({ kind: 'unavailable' as const, reason: 'no_lab_target' as const }),
      scrub: (t: string) => t,
    }
  }
}

/** The run-shared plane (`/kovo-shared`) the host binds beside a worker scratch dir. */
function sharedOf(scratchDir: string) {
  return { dir: join(scratchDir, 'shared'), containerDir: '/kovo-shared' }
}

function deps(counters: Map<string, number>, archive?: { scratchDir: string; runTag: string }) {
  return {
    timeoutMs: 2_000,
    onCounter: (name: string, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    reasonCodeOf: (err: unknown) => (err instanceof ExploreStateError ? err.reasonCode : undefined),
    errorClassOf: () => 'script_error' as const,
    cancel: null,
    ...(archive ? { archive: { ...archive, shared: sharedOf(archive.scratchDir) } } : {}),
  }
}

describe('explore exchange archive', () => {
  test('writes the full exact-scrubbed 128 KiB body with digest; zero sentinel bytes on disk', async () => {
    const dir = scratch()
    const counters = new Map<string, number>()
    const out = await runExploreRound(
      { script: "await kovo.user('alice').fetch('/orgs/o1/export?page=1')" },
      openRound(),
      deps(counters, { scratchDir: dir, runTag: 'r1' }),
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(counters.get('coding_prove.explore.exchange_archived'), 1)
    const ex = out.exchanges[0] as ProveExploreExchange
    const a = ex.archive
    assert.ok(a, `archive ref missing (${ex.archiveError})`)
    assert.equal(a.artifact, '/kovo-scratch/exchanges/r1-e1.body')
    assert.equal(a.contentType, 'application/json; charset=utf-8')
    assert.equal(a.bodyTruncated, false)
    assert.ok(a.bodyBytes >= 128_000, `bodyBytes=${a.bodyBytes}`)
    // Inline preview stays bounded; the archive carries the rest.
    assert.ok(Buffer.byteLength(ex.preview, 'utf8') < 1200)
    assert.ok(!ex.preview.includes(MARKER))

    const exDir = join(dir, 'exchanges')
    assert.deepEqual(readdirSync(exDir).sort(), ['r1-e1.body', 'r1-e1.meta.json'])
    const bodyBuf = readFileSync(join(exDir, 'r1-e1.body'))
    assert.equal(bodyBuf.length, a.bodyBytes)
    const digest = `sha256:${createHash('sha256').update(bodyBuf).digest('hex')}`
    assert.equal(a.bodyDigest, digest)
    const at = bodyBuf.indexOf(MARKER)
    assert.ok(at > 100_000, `marker at ${at}`)
    // The sandboxed worker (a different uid) reads the archive back: world-readable file, traversable dirs.
    assert.equal(statSync(join(exDir, 'r1-e1.body')).mode & 0o777, 0o644)
    assert.equal(statSync(join(exDir, 'r1-e1.meta.json')).mode & 0o777, 0o644)
    assert.equal(statSync(exDir).mode & 0o777, 0o755)

    const metaText = readFileSync(join(exDir, 'r1-e1.meta.json'), 'utf8')
    const meta = JSON.parse(metaText) as Record<string, unknown>
    assert.equal(meta['status'], 200)
    assert.equal(meta['method'], 'GET')
    assert.equal(meta['url'], `${origin}/orgs/o1/export?page=1`)
    assert.equal(meta['bodyDigest'], digest)
    assert.equal(meta['bodyBytes'], bodyBuf.length)
    assert.equal((meta['requestHeaders'] as Record<string, string>)['accept'], 'application/json')
    for (const secret of [AUTH_SENTINEL, COOKIE_SENTINEL, SET_COOKIE_SENTINEL]) {
      assert.equal(bodyBuf.includes(secret), false, 'sentinel credential reached the archived body')
      assert.equal(metaText.includes(secret), false, 'sentinel credential reached the archive meta')
      assert.equal(ex.preview.includes(secret), false, 'sentinel credential reached the preview')
    }

    const rendered = renderExploreRun('r1', out)
    assert.match(
      rendered,
      /body: \/kovo-scratch\/exchanges\/r1-e1\.body application\/json; charset=utf-8 \d+ B/,
    )
    assert.ok(!rendered.includes('bodyTruncated'))
  })

  test('no scratch dir -> no archive; a failed write is surfaced, never silent', async () => {
    const counters = new Map<string, number>()
    const plain = await runExploreRound(
      { script: "await kovo.user('alice').fetch('/a')" },
      openRound(),
      deps(counters),
    )
    assert.equal((plain.exchanges[0] as ProveExploreExchange).archive, undefined)
    const bad = await runExploreRound(
      { script: "await kovo.user('alice').fetch('/a')" },
      openRound(),
      deps(counters, { scratchDir: scratch(), runTag: '../escape' }),
    )
    const ex = bad.exchanges[0] as ProveExploreExchange
    assert.equal(ex.archive, undefined)
    assert.equal(ex.archiveError, 'archive_write_failed')
    assert.equal(counters.get('coding_prove.explore.exchange_archive_failed'), 1)
    assert.match(renderExploreRun('r2', bad), /body: archive failed \(archive_write_failed\)/)
  })
})

describe('explore-only kovo.state', () => {
  test('persists across two separate explore rounds; mutations counted; file is owner-only', async () => {
    const dir = scratch()
    const counters = new Map<string, number>()
    const first = await runExploreRound(
      { script: "kovo.state.set('cursor', { page: 2, ids: ['a', 'b'] }); 'saved'" },
      openRound(),
      deps(counters, { scratchDir: dir, runTag: 's1' }),
    )
    assert.equal(first.ok, true, JSON.stringify(first.error))
    const second = await runExploreRound(
      { script: "({ cursor: kovo.state.get('cursor'), keys: kovo.state.keys() })" },
      openRound(),
      deps(counters, { scratchDir: dir, runTag: 's2' }),
    )
    assert.equal(second.ok, true, JSON.stringify(second.error))
    assert.deepEqual(second.returnValue, { cursor: { page: 2, ids: ['a', 'b'] }, keys: ['cursor'] })
    assert.equal(counters.get('coding_prove.explore.state_ops'), 1)
    assert.equal(statSync(join(dir, 'state.json')).mode & 0o777, 0o600)

    // No scratch dir -> no `kovo.state` is bound at all.
    const none = await runExploreRound(
      { script: 'typeof kovo.state' },
      openRound(),
      deps(new Map()),
    )
    assert.equal(none.returnValue, 'undefined')

    const s = openExploreState(dir, {
      onCounter: n => counters.set(n, (counters.get(n) ?? 0) + 1),
    })
    assert.equal(s.del('cursor'), true)
    assert.deepEqual(s.all(), {})
    assert.equal(counters.get('coding_prove.explore.state_ops'), 2)
    assert.throws(
      () => s.set('n', 10n),
      (e: unknown) => e instanceof ExploreStateError && e.reasonCode === 'state_not_serializable',
    )
  })

  test('scrubs minted secrets before persisting', () => {
    const dir = scratch()
    const s = openExploreState(dir, { scrub: t => t.split('plain-mint-9931').join('kovo_exp_h1') })
    s.set('k', { v: 'id=plain-mint-9931' })
    assert.ok(!readFileSync(join(dir, 'state.json'), 'utf8').includes('plain-mint-9931'))
    assert.deepEqual(s.get('k'), { v: 'id=kovo_exp_h1' })
  })

  test('prove rounds read a frozen snapshot; writes stay round-local and never cross rounds', () => {
    const snapshot = Object.freeze({ cursor: { page: 3 } })
    const counters = new Map<string, number>()
    const opts = {
      realm: () => undefined,
      onCounter: (n: string) => counters.set(n, (counters.get(n) ?? 0) + 1),
    }
    const r1 = createProveSnapshotState(snapshot, opts)
    const r2 = createProveSnapshotState(snapshot, opts)
    assert.ok(Object.isFrozen(r1))
    assert.deepEqual(r1.get('cursor'), { page: 3 })
    r1.set('seen', [1])
    assert.equal(r1.del('cursor'), true)
    assert.deepEqual(r1.all(), { seen: [1] })
    // Round 2 starts from the same frozen snapshot: Round 1's writes are discarded with it.
    assert.deepEqual(r2.all(), { cursor: { page: 3 } })
    assert.deepEqual(r2.keys(), ['cursor'])
    assert.deepEqual(snapshot, { cursor: { page: 3 } })
    assert.equal(counters.get('coding_prove.state.round_local_writes'), 2)
    assert.throws(
      () => r1.set('', 1),
      (e: unknown) => e instanceof ExploreStateError && e.reasonCode === 'state_invalid_key',
    )
    assert.throws(
      () => r1.set('n', 10n),
      (e: unknown) => e instanceof ExploreStateError && e.reasonCode === 'state_not_serializable',
    )
  })

  test('explore file and prove snapshot share one validator set (key, JSON, stateBytes + rollback)', () => {
    const counters = new Map<string, number>()
    const onCounter = (n: string, d = 1) => counters.set(n, (counters.get(n) ?? 0) + d)
    const stores = [
      openExploreState(scratch(), { onCounter }),
      createProveSnapshotState({ keep: 1 }, { realm: () => undefined, onCounter }),
    ]
    const huge = 'x'.repeat(PROVE_SCRIPT_IO_BUDGETS.stateBytes)
    for (const store of stores) {
      store.set('keep', 1)
      const reasons = [
        () => store.get(''),
        () => store.set('n', 1n),
        () => store.set('keep', huge),
      ].map(fn => {
        try {
          fn()
          return 'none'
        } catch (e) {
          return e instanceof ExploreStateError ? e.reasonCode : 'untyped'
        }
      })
      assert.deepEqual(reasons, ['state_invalid_key', 'state_not_serializable', 'state_too_large'])
      // An over-bound write never lands: the previous value survives.
      assert.deepEqual(store.all(), { keep: 1 })
    }
    assert.equal(counters.get('coding_prove.explore.state_too_large'), 2)
  })

  test('values read back are built inside the VM realm, never with the host Object.prototype', async () => {
    const dir = scratch()
    const counters = new Map<string, number>()
    await runExploreRound(
      { script: "kovo.state.set('k', { a: [1] }); 1" },
      openRound(),
      deps(counters, { scratchDir: dir, runTag: 'v1' }),
    )
    const out = await runExploreRound(
      {
        script: `const v = kovo.state.get('k'); const ks = kovo.state.keys();
          return ({ obj: v instanceof Object, arr: v.a instanceof Array, keys: ks instanceof Array,
             all: kovo.state.all() instanceof Object })`,
      },
      openRound(),
      deps(counters, { scratchDir: dir, runTag: 'v2' }),
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, { obj: true, arr: true, keys: true, all: true })
  })
})

describe('kovo.state through the real CodingProveHost', () => {
  const host = () =>
    createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'sl2-explore-state',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([
        { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
      ]),
      send: async () => ({
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: '{}',
      }),
    })

  test('explore rounds persist kovo.state; --prove rounds read its frozen snapshot', async () => {
    const dir = scratch()
    const h = host()
    const first = await h.runExploreScript({
      script: "kovo.state.set('cursor', { page: 3 }); return kovo.round",
      archive: { scratchDir: dir, shared: sharedOf(dir), runTag: 'r1' },
    })
    assert.equal(first.ok, true, JSON.stringify(first.error))
    assert.equal(first.returnValue, 0)
    const second = await h.runExploreScript({
      script:
        "const c = kovo.state.get('cursor')\nreturn { c, realm: c instanceof Object, keys: kovo.state.keys() }",
      archive: { scratchDir: dir, shared: sharedOf(dir), runTag: 'r1' },
    })
    assert.equal(second.ok, true, JSON.stringify(second.error))
    assert.deepEqual(second.returnValue, { c: { page: 3 }, realm: true, keys: ['cursor'] })

    // Without a host-bound scratch dir there is no state to bind.
    const none = await h.runExploreScript({ script: 'typeof kovo.state' })
    assert.equal(none.returnValue, 'undefined')

    const corrupt = scratch()
    writeFileSync(join(corrupt, 'state.json'), 'not json')
    const bad = await h.runExploreScript({
      script: "kovo.state.get('k')",
      archive: { scratchDir: corrupt, shared: sharedOf(corrupt), runTag: 'r1' },
    })
    assert.equal(bad.ok, false)
    assert.equal(bad.error?.reasonCode, 'state_corrupt')

    const prove = await h.runProofScript({
      oracle: 'tenancy_canary',
      script:
        "console.log(JSON.stringify(kovo.state.get('cursor')), String(kovo.state.get('x')))\n" +
        "kovo.state.set('x', kovo.round); console.log(String(kovo.state.get('x')))",
      stateSnapshot: readExploreStateSnapshot(dir),
    })
    assert.equal(prove.confirmed, false)
    assert.notEqual(prove.errorClass, 'script_error', JSON.stringify(prove))
    assert.deepEqual(prove.console?.round1, ['{"page":3} undefined', '1'])
    // The explore file is never written by a proving round.
    assert.deepEqual(JSON.parse(readFileSync(join(dir, 'state.json'), 'utf8')), {
      cursor: { page: 3 },
    })
  })

  test('explore exchanges archive under the host scratch dir with worker-readable modes', async () => {
    const dir = scratch()
    const out = await host().runExploreScript({
      script: "(await kovo.user('alice').fetch('/api/health')).status",
      archive: { scratchDir: dir, shared: sharedOf(dir), runTag: 'r1' },
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const ref = (out.exchanges[0] as ProveExploreExchange).archive
    assert.ok(ref, 'archived')
    const exDir = join(dir, 'exchanges')
    const [body] = readdirSync(exDir).filter(f => f.endsWith('.body'))
    assert.ok(body)
    assert.equal(statSync(join(exDir, body)).mode & 0o777, 0o644)
    assert.equal(statSync(exDir).mode & 0o777, 0o755)
  })
})

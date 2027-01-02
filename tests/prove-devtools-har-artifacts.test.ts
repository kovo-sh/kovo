/**
 * Round DevTools HAR 1.2 artifact (`/kovo-scratch/rounds/r<N>/network.har`) over a real loopback HTTP target.
 *
 * A real explore round (`runExploreRound` over a real `node:vm` realm + `VmRejectionScope`) drives `user.fetch`, whose
 * fake host entry stamps each recorded exchange with the SAME V8 call-site capture the sandbox uses
 * (`captureScriptCall` / `stampScriptCall`). The written HAR must be schema-valid HAR 1.2, link every scripted entry to
 * its `script.ts:<line>` (TypeScript source) or `script.js:<line>` (plain JS) callsite, and carry zero bytes of any
 * fake sentinel credential in ANY encoding — including a cookie first seen on exchange 1 and echoed base64 / URL /
 * hex / JSON-escaped in exchange 2's body and query (round-wide scrub). A failed write is surfaced, never silent.
 *
 * Defensive QA verification only: every exchange is a benign loopback GET against a test-owned fixture.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createContext } from 'node:vm'
import { after, before, describe, test } from 'node:test'

import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import type { ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  type ExploreRecordedExchange,
  type ExploreRoundIo,
  runExploreRound,
} from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildRoundHar,
  type HarLog,
  scriptSourceLabelOf,
} from '../src/server/verify/coding-prove/prove-devtools-har.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  captureScriptCall,
  proveScriptFilenameOf,
  stampScriptCall,
} from '../src/server/verify/coding-prove/unsat-callsite-table.ts'
import { openVmRejectionScope } from '../src/server/verify/coding-prove/vm-rejection-scope.ts'
import { UNARMED_SENSORS } from './helpers/unarmed-sensors.ts'

// Fake sentinel credentials with URL-significant bytes so every encoded variant differs from the raw value.
const AUTH_SENTINEL = 'tok/sentinel+auth=5f0c9a7e31d4'
const COOKIE_SENTINEL = 'sid-sentinel/cookie+8b2e6d4c90aa'
const MINT_PLAINTEXT = 'mint-plaintext-7d1e2f3a4b5c'

function encodingsOf(secret: string): string[] {
  const buf = Buffer.from(secret, 'utf8')
  return [
    secret,
    encodeURIComponent(secret),
    encodeURIComponent(encodeURIComponent(secret)),
    buf.toString('base64'),
    buf.toString('base64url'),
    buf.toString('hex'),
    JSON.stringify(secret).slice(1, -1).replaceAll('/', '\\/'),
  ]
}

let origin = ''
const dirs: string[] = []
const server = createServer((req: IncomingMessage, res: ServerResponse) => {
  const url = new URL(req.url ?? '/', 'http://fixture.invalid')
  // `/echo` reflects the cookie value (seen on exchange 1) in every encoding: only a round-wide scrub removes it.
  // Plain text lines (never re-escaped by a JSON encoder): each encoded form appears in the body verbatim.
  const echo = url.pathname === '/echo'
  const body = echo
    ? [...encodingsOf(COOKIE_SENTINEL), ...encodingsOf(AUTH_SENTINEL)].join('\n')
    : JSON.stringify({ ok: true, minted: MINT_PLAINTEXT })
  res.writeHead(200, {
    'content-type': echo ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8',
    'set-cookie': `sid=${COOKIE_SENTINEL}; Path=/; HttpOnly`,
    ...(url.pathname === '/login'
      ? { location: `/home?next=${encodeURIComponent(COOKIE_SENTINEL)}` }
      : {}),
  })
  res.end(body)
})

before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(async () => {
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function scratch(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-round-har-'))
  dirs.push(d)
  return d
}

/**
 * One explore round whose `user.fetch` is a real loopback fetch. Like the sandbox's `kovo.*` membrane it captures the
 * caller's V8 frames synchronously at entry and stamps the recorded exchange; `hostRecorded` appends one exchange no
 * script call stamped (a host path: auto control / matrix row).
 */
function openRound(opts: { readonly hostRecorded?: boolean } = {}) {
  const exchanges: ExploreRecordedExchange[] = []
  const record = async (persona: string, pathAndQuery: string, cookie: string) => {
    const requestHeaders = {
      authorization: `Bearer ${AUTH_SENTINEL}`,
      ...(cookie ? { cookie } : {}),
      accept: 'application/json',
    }
    const res = await fetch(`${origin}${pathAndQuery}`, {
      headers: requestHeaders,
      redirect: 'manual',
    })
    const responseBody = await res.text()
    const hop = new HostHop({ kind: 'stamped', sentOrder: 1, doneOrder: 2 }, 'can_be_sent')
    const fields: ExploreRecordedExchange = {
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
    }
    const rec = withHostHop(fields, hop)
    exchanges.push(rec)
    return rec
  }
  const user = (persona: string) => {
    const send = (pathAndQuery: string, init: { headers?: { cookie?: string } } = {}) => {
      const site = captureScriptCall(send, proveScriptFilenameOf(0), 'user.fetch')
      return record(persona, pathAndQuery, init.headers?.cookie ?? '').then(rec => {
        stampScriptCall(rec as unknown as RecordedProveExchange, site)
        return { status: rec.status }
      })
    }
    return { fetch: send }
  }
  return (_io: ExploreRoundIo) => {
    const vmContext = createContext({ kovo: { user } })
    return {
      vmContext,
      clock: new ProveRoundClock(liveHostRuntime),
      scope: openVmRejectionScope(vmContext),
      roundAbort: new AbortController(),
      readOpenPages: async () => undefined,
      deferred: opts.hostRecorded ? [() => record('alice', '/host-control', '')] : [],
      cleanupWarnings: [],
      notes: new Map(),
      exchanges,
      consoleSnapshot: () => [],
      redirectCanaryOrigins: () => new Set<string>(),
      universeOf: () => ({ kind: 'canonical' as const }),
      personaCanaries: () => [],
      sensors: async () => UNARMED_SENSORS,
      logsOf: () => ({ kind: 'unavailable' as const, reason: 'no_lab_target' as const }),
      // The host mint scrub: a minted plaintext never leaves the round.
      scrub: (t: string) => t.replaceAll(MINT_PLAINTEXT, '__KOVO_MINT_1__'),
    }
  }
}

function deps(counters: Map<string, number>, scratchDir: string, runTag: string) {
  return {
    timeoutMs: 2_000,
    onCounter: (name: string, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    reasonCodeOf: () => undefined,
    errorClassOf: () => 'script_error' as const,
    cancel: null,
    archive: {
      scratchDir,
      runTag,
      shared: { dir: join(scratchDir, 'shared'), containerDir: '/kovo-shared' },
    },
  }
}

/** HAR 1.2 required-field check (http://www.softwareishard.com/blog/har-12-spec/), returning every violation. */
function har12Violations(doc: unknown): string[] {
  const bad: string[] = []
  const isObj = (v: unknown): v is Record<string, unknown> =>
    v !== null && typeof v === 'object' && !Array.isArray(v)
  const nv = (arr: unknown, at: string) => {
    if (!Array.isArray(arr)) return bad.push(`${at} not an array`)
    arr.forEach((p, i) => {
      if (!isObj(p) || typeof p['name'] !== 'string' || typeof p['value'] !== 'string')
        bad.push(`${at}[${i}] not {name,value}`)
    })
  }
  const num = (o: Record<string, unknown>, k: string, at: string) =>
    typeof o[k] !== 'number' && bad.push(`${at}.${k} not a number`)
  const str = (o: Record<string, unknown>, k: string, at: string) =>
    typeof o[k] !== 'string' && bad.push(`${at}.${k} not a string`)
  if (!isObj(doc) || !isObj(doc['log'])) return ['missing log']
  const log = doc['log']
  if (log['version'] !== '1.2') bad.push('log.version != 1.2')
  if (!isObj(log['creator'])) bad.push('log.creator missing')
  else (str(log['creator'], 'name', 'creator'), str(log['creator'], 'version', 'creator'))
  const pageIds = new Set<unknown>()
  for (const [i, p] of (Array.isArray(log['pages']) ? log['pages'] : []).entries()) {
    if (!isObj(p)) continue
    pageIds.add(p['id'])
    for (const k of ['startedDateTime', 'id', 'title']) str(p, k, `pages[${i}]`)
    if (!isObj(p['pageTimings'])) bad.push(`pages[${i}].pageTimings missing`)
  }
  if (!Array.isArray(log['entries'])) return [...bad, 'log.entries not an array']
  log['entries'].forEach((e: unknown, i: number) => {
    const at = `entries[${i}]`
    if (!isObj(e)) return bad.push(`${at} not an object`)
    if (e['pageref'] !== undefined && !pageIds.has(e['pageref'])) bad.push(`${at}.pageref dangling`)
    str(e, 'startedDateTime', at)
    if (Number.isNaN(Date.parse(String(e['startedDateTime']))))
      bad.push(`${at}.startedDateTime not ISO`)
    num(e, 'time', at)
    if (!isObj(e['cache'])) bad.push(`${at}.cache missing`)
    const t = e['timings']
    if (!isObj(t)) bad.push(`${at}.timings missing`)
    else for (const k of ['send', 'wait', 'receive']) num(t, k, `${at}.timings`)
    const q = e['request']
    if (!isObj(q)) return bad.push(`${at}.request missing`)
    for (const k of ['method', 'url', 'httpVersion']) str(q, k, `${at}.request`)
    for (const k of ['cookies', 'headers', 'queryString']) nv(q[k], `${at}.request.${k}`)
    for (const k of ['headersSize', 'bodySize']) num(q, k, `${at}.request`)
    if (
      q['postData'] !== undefined &&
      (!isObj(q['postData']) || typeof q['postData']['mimeType'] !== 'string')
    )
      bad.push(`${at}.request.postData malformed`)
    const r = e['response']
    if (!isObj(r)) return bad.push(`${at}.response missing`)
    num(r, 'status', `${at}.response`)
    for (const k of ['statusText', 'httpVersion', 'redirectURL']) str(r, k, `${at}.response`)
    for (const k of ['cookies', 'headers']) nv(r[k], `${at}.response.${k}`)
    for (const k of ['headersSize', 'bodySize']) num(r, k, `${at}.response`)
    const c = r['content']
    if (!isObj(c)) return bad.push(`${at}.response.content missing`)
    num(c, 'size', `${at}.response.content`)
    str(c, 'mimeType', `${at}.response.content`)
  })
  return bad
}

/** Every string value of a parsed document (names and values), so an escaped-in-file leak is still caught. */
function stringsOf(v: unknown): string[] {
  if (typeof v === 'string') return [v]
  if (Array.isArray(v)) return v.flatMap(stringsOf)
  if (v !== null && typeof v === 'object')
    return Object.entries(v).flatMap(([k, x]) => [k, ...stringsOf(x)])
  return []
}

const TS_SCRIPT = [
  "const who: string = 'alice'",
  "await kovo.user(who).fetch('/login')",
  '',
  `await kovo.user(who).fetch('/echo?sid=${encodeURIComponent(COOKIE_SENTINEL)}', { headers: { cookie: 'sid=${COOKIE_SENTINEL}' } })`,
].join('\n')

describe('round DevTools HAR 1.2 artifact', () => {
  test('writes a schema-valid HAR with script.ts:<line> linkage and zero sentinel bytes in any encoding', async () => {
    const dir = scratch()
    const counters = new Map<string, number>()
    const out = await runExploreRound({ script: TS_SCRIPT }, openRound(), deps(counters, dir, 'r3'))
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.roundHar, {
      kind: 'written',
      path: '/kovo-scratch/rounds/r3/network.har',
      entries: 2,
    })
    assert.equal(counters.get('coding_prove.round_har.entries_written'), 2)

    const file = join(dir, 'rounds', 'r3', 'network.har')
    assert.equal(statSync(file).mode & 0o777, 0o644)
    assert.equal(statSync(join(dir, 'rounds', 'r3')).mode & 0o777, 0o755)
    const text = readFileSync(file, 'utf8')
    const har = JSON.parse(text) as HarLog
    assert.deepEqual(har12Violations(har), [])

    const [login, echo] = har.log.entries
    assert.ok(login && echo)
    assert.equal(login._kovoCallsite, 'script.ts:2')
    assert.equal(echo._kovoCallsite, 'script.ts:4')
    // DevTools initiator frames are 0-based.
    const initiator = login._initiator
    assert.ok(initiator.type === 'script' && 'stack' in initiator)
    const [frame] = initiator.stack.callFrames
    assert.equal(frame?.url, 'script.ts')
    assert.equal(frame?.lineNumber, 1)
    assert.ok(Number.isInteger(frame?.columnNumber) && (frame?.columnNumber ?? -1) >= 0)
    assert.equal(login.request.url, `${origin}/login`)
    assert.equal(login.response.status, 200)
    assert.equal(login.response.content.mimeType, 'application/json; charset=utf-8')
    assert.equal(login._kovoPersona, 'alice')
    assert.deepEqual(
      echo.request.queryString.map(p => p.name),
      ['sid'],
    )
    // Host mint scrub reaches the HAR (minted plaintext -> its handle).
    assert.ok(login.response.content.text.includes('__KOVO_MINT_1__'))
    assert.ok(!text.includes(MINT_PLAINTEXT))
    // Credential-bearing headers are replaced wholesale; benign headers survive verbatim.
    const reqHeader = (name: string) => login.request.headers.find(h => h.name === name)?.value
    assert.equal(reqHeader('accept'), 'application/json')
    assert.notEqual(reqHeader('authorization'), undefined)
    // Round-wide multi-encoding scrub: the cookie seen on exchange 1 never survives in exchange 2 (any encoding).
    assert.equal(echo.response.content.mimeType, 'text/plain; charset=utf-8')
    const strings = stringsOf(har)
    for (const secret of [AUTH_SENTINEL, COOKIE_SENTINEL]) {
      for (const form of encodingsOf(secret)) {
        const leaked = strings.filter(s => s.includes(form))
        assert.deepEqual(leaked, [], `sentinel form ${JSON.stringify(form)} reached network.har`)
      }
    }

    // The model is told where the HAR is (text footer + JSON artifacts).
    const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
    assert.match(
      renderExploreOutput('r3', out, plane, false),
      /har \/kovo-scratch\/rounds\/r3\/network\.har \(2 entries\)/,
    )
    const doc = JSON.parse(renderExploreOutput('r3', out, plane, true)) as {
      artifacts: { har: ExploreScriptOutcome['roundHar'] }
    }
    assert.deepEqual(doc.artifacts.har, out.roundHar)
  })

  test('plain JS links script.js:<line>; a host-recorded exchange is initiator `other` with no callsite', async () => {
    const dir = scratch()
    const out = await runExploreRound(
      { script: "const p = '/plain'\n\nawait kovo.user('alice').fetch(p)" },
      openRound({ hostRecorded: true }),
      deps(new Map(), dir, 'r4'),
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const har = JSON.parse(readFileSync(join(dir, 'rounds', 'r4', 'network.har'), 'utf8')) as HarLog
    assert.deepEqual(har12Violations(har), [])
    assert.equal(har.log.entries.length, 2)
    const [scripted, host] = har.log.entries
    assert.equal(scripted?._kovoCallsite, 'script.js:3')
    assert.deepEqual(host?._initiator, { type: 'other' })
    assert.equal(host?._kovoCallsite, undefined)
  })

  test('a failed write is surfaced as write_failed with its code, never silent', async () => {
    const dir = scratch()
    // `rounds` is a regular file: the round directory cannot be created.
    writeFileSync(join(dir, 'rounds'), 'occupied')
    const counters = new Map<string, number>()
    const out = await runExploreRound(
      { script: "await kovo.user('alice').fetch('/plain')" },
      openRound(),
      deps(counters, dir, 'r5'),
    )
    assert.equal(out.ok, true)
    assert.equal(out.roundHar?.kind, 'write_failed')
    assert.equal(counters.get('coding_prove.round_har.write_failed'), 1)
  })

  test('dialect label: erasable TypeScript -> script.ts, plain JS -> script.js', () => {
    assert.equal(scriptSourceLabelOf('const n: number = 1\nreturn n'), 'script.ts')
    assert.equal(scriptSourceLabelOf('const n = 1\nreturn n'), 'script.js')
  })

  test('truncated response bodies are marked; no secrets => mint scrub only', () => {
    const har = buildRoundHar(
      [
        {
          exchangeId: 'x1',
          actorPersona: 'anonymous',
          method: 'POST',
          origin: 'http://127.0.0.1:1',
          pathAndQuery: '/submit?a=1&a=2',
          status: 302,
          requestBody: 'q=1',
          requestHeaders: { 'Content-Type': 'application/x-www-form-urlencoded' },
          responseHeaders: { Location: '/done' },
          responseBody: 'partial',
          bodyTruncated: true,
        },
      ],
      'r9',
      'script.js',
      { scrub: t => t, secrets: [] },
      '2026-12-17T00:00:00.000Z',
    )
    assert.deepEqual(har12Violations(har), [])
    const e = har.log.entries[0]
    assert.ok(e)
    assert.equal(e.response.content._kovoBodyTruncated, true)
    assert.equal(e.response.redirectURL, '/done')
    assert.deepEqual(e.request.postData, {
      mimeType: 'application/x-www-form-urlencoded',
      text: 'q=1',
    })
    assert.deepEqual(e.request.queryString, [
      { name: 'a', value: '1' },
      { name: 'a', value: '2' },
    ])
    assert.deepEqual(e._initiator, { type: 'other' })
  })
})

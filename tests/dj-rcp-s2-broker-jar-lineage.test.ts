/**
 * DJ-RCP S2: the broker `JarLineage` producer driven through the production broker pipeline (`RequestBroker` ->
 * H1 stages -> wire stub -> projection), plus the incarnation / principal registry, the channel intervals, the
 * tolerated-rotation rule, the context-header digest, per-line `Set-Cookie` truncation and the raw jar-write gate.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { rawHeaderCustody } from '../src/server/boundary/egress/gateway-http1.ts'
import { HEADER_VALUE_CEILING_CHARS } from '../src/server/boundary/egress/gateway-types.ts'
import {
  browserWsPrincipalOf,
  BrowserWsVisitLedger,
} from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import {
  type BrokerExchangeResult,
  type Grant,
  type PublicAddress,
  type RawHttpResponse,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { principalLineage } from '../src/server/boundary/transport/broker-jar-types.ts'
import { workerCsrfHandle } from '../src/server/boundary/transport/broker-jar-csrf.ts'
import {
  bumpJarIncarnation,
  computeNonCookieContextHeaderDigest,
  computeSentCookieSources,
  createPrincipalLineageRegistry,
  isToleratedCookieRotation,
  type LineageHmac,
} from '../src/server/boundary/transport/broker-jar-incarnation.ts'
import { newSessionJar } from '../src/server/boundary/transport/broker-jar-policy.ts'
import type { JarCookieEntry } from '../src/server/boundary/transport/broker-jar-types.ts'
import {
  freezeJarLineage,
  type JarLineage,
  type WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'

const origin = 'https://app.lineage.example'
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
const VAULT_SID = 'Vq7f9kZ2mX4pL8wR3tB6'
const STRONG_A = 'Rk3Jq9Zt7Lm2Xc5Vb8Nw'
const STRONG_B = 'Hp6Ys1Gd4Fq0Wk9Tz3Mx'

type Attested = Extract<JarLineage, { kind: 'attested' }>

const hmac: LineageHmac = value =>
  createHash('sha256').update(value).digest('hex') as WireBindingHmac

function jws(claims: Record<string, unknown>, sig: string): string {
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
  return `${enc({ alg: 'HS256', typ: 'JWT' })}.${enc(claims)}.${sig}`
}

function persona(handle: string): ResolvedPersona {
  return {
    id: `id-${handle}`,
    handle,
    roleLabel: handle,
    originAllowlist: [origin],
    authKind: 'cookie',
    headerName: null,
    secret: `sid=${VAULT_SID}`,
    canaryMarkers: [],
  }
}

let runSeq = 0
function harness(respond: (url: URL, n: number) => RawHttpResponse | Promise<RawHttpResponse>) {
  const runId = `run-dj-rcp-s2-${(runSeq += 1)}`
  let n = 0
  const sent: Record<string, string>[] = []
  const broker = new RequestBroker({
    resolve: async () => [publicAddr],
    transport: async (url, _address, _signal, options) => {
      sent.push({ ...(options?.headers ?? {}) })
      return respond(url, n++)
    },
  })
  const grant: Grant = {
    origin,
    tier: 2,
    maxRpsPerOrigin: 1_000,
    personas: new Map([['member_a', persona('member_a')]]),
    canRead: (o: string) => o === origin,
    audit: () => {},
  }
  const get = (pathAndQuery: string, extra: Record<string, unknown> = {}) =>
    broker.executeHttp(
      { origin, method: 'GET', pathAndQuery, persona: 'member_a', runId, ...extra },
      grant,
      AbortSignal.timeout(10_000),
    )
  return { broker, grant, runId, get, sent }
}

const ok = (headers: Record<string, string | string[]> = {}, status = 200): RawHttpResponse => ({
  status,
  headers: { 'content-type': 'application/json', ...headers },
  body: '{"ok":true}',
  bodyBytes: 11,
})

function attested(res: BrokerExchangeResult): Attested {
  const lineage = res.jarLineage
  assert.ok(lineage, 'every projected H1 exchange stamps a jar lineage')
  assert.equal(lineage.kind, 'attested', JSON.stringify(lineage))
  assert.deepEqual(freezeJarLineage(lineage), lineage, 'the minted lineage is already sealed')
  return lineage as Attested
}

/** Epoch of `persona` in `runKey` as a fresh hop would read it (the probe hop never bumps). */
function epochOf(runKey: string, handle: string): number {
  return principalLineage.beginHop(runKey, handle).settle({ bumpEpoch: false })
    .principalEpochAtSettle
}

describe('DJ-RCP S2 incarnation registry', () => {
  test('CE-6a: the run-global incarnation never repeats across jar teardown + recreate or run disposal', () => {
    const registry = createPrincipalLineageRegistry()
    const resolved = {
      jarKey: 'k',
      assignmentKey: 'a',
      runId: 'r1',
      assignmentId: 'w',
      role: 'default',
      runScoped: true,
    }
    const fields = {
      session: 'p',
      persona: 'p',
      scopeRevision: 0,
      roundBaseKey: null,
      vaultRefreshedAt: undefined,
    }
    const first = newSessionJar(registry, resolved, fields)
    const recreated = newSessionJar(registry, resolved, fields)
    assert.ok(recreated.lineage.value > first.lineage.value)
    assert.notEqual(recreated.lineage, first.lineage, 'each base jar owns its own cell')
    const high = bumpJarIncarnation(registry, 'r1', recreated)
    registry.disposeRun('r1')
    assert.ok(newSessionJar(registry, resolved, fields).lineage.value > high)
    const hop = registry.beginHop('r1', 'p')
    registry.disposeRun('r1')
    assert.ok(registry.beginHop('r1', 'p').startSeqAtSend > hop.startSeqAtSend)
  })

  test('CE-6b: a bump through an Object.create worker handle is visible on the base jar and its siblings', () => {
    const registry = createPrincipalLineageRegistry()
    const base = newSessionJar(
      registry,
      {
        jarKey: 'k',
        assignmentKey: 'a',
        runId: 'r',
        assignmentId: 'w',
        role: 'default',
        runScoped: true,
      },
      {
        session: 'p',
        persona: 'p',
        scopeRevision: 0,
        roundBaseKey: null,
        vaultRefreshedAt: undefined,
      },
    )
    const w1 = workerCsrfHandle(base, 'w1')
    const w2 = workerCsrfHandle(base, 'w2')
    assert.notEqual(w1, base)
    const bumped = bumpJarIncarnation(registry, 'r', w1)
    assert.equal(base.lineage.value, bumped)
    assert.equal(w2.lineage.value, bumped)
  })

  test('CE-15: a hop started while another is in flight is visible on both intervals', () => {
    const registry = createPrincipalLineageRegistry()
    const a = registry.beginHop('r', 'p')
    const b = registry.beginHop('r', 'p')
    assert.equal(a.inFlightAtSend, 0)
    assert.equal(b.inFlightAtSend, 1)
    const settledA = a.settle({ bumpEpoch: false })
    assert.ok(settledA.startSeqAtSettle > a.startSeqAtSend)
    assert.deepEqual(
      a.settle({ bumpEpoch: true }),
      settledA,
      'settle is idempotent (first outcome wins)',
    )
    assert.equal(b.settle({ bumpEpoch: false }).principalEpochAtSettle, b.principalEpochAtSend)
  })

  test('CE-5: no transport / browser module writes a raw jar cookie map outside the incarnation writer', () => {
    const root = join(import.meta.dirname, '..', 'src', 'server', 'boundary')
    const offenders: string[] = []
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const path = join(dir, entry.name)
        if (entry.isDirectory()) walk(path)
        else if (entry.name.endsWith('.ts') && entry.name !== 'broker-jar-incarnation.ts') {
          const text = readFileSync(path, 'utf8')
          for (const op of ['.cookies.set(', '.cookies.delete(', '.cookies.clear('])
            if (text.includes(op)) offenders.push(`${path}: ${op}`)
        }
      }
    }
    walk(root)
    assert.deepEqual(offenders, [])
  })
})

describe('DJ-RCP S2 broker pipeline lineage', () => {
  test('a rotation chains: hop 2 sends at exactly hop 1 settle, with attested jar + vault sources', async () => {
    const h = harness((_url, n) => ok(n === 0 ? { 'set-cookie': `pref=${STRONG_A}; Path=/` } : {}))
    const one = attested(await h.get('/api/a'))
    assert.ok(one.incarnationAtSettle > one.incarnationAtSend, 'the Set-Cookie write moved the jar')
    assert.equal(
      one.principalEpochAtSettle,
      one.principalEpochAtSend + 1,
      'Set-Cookie bumps the principal',
    )
    const two = attested(await h.get('/api/b'))
    assert.equal(two.incarnationAtSend, one.incarnationAtSettle)
    assert.equal(two.incarnationAtSettle, two.incarnationAtSend)
    assert.equal(two.principalEpochAtSend, one.principalEpochAtSettle)
    assert.equal(two.principalEpochAtSettle, two.principalEpochAtSend)
    assert.equal(two.startSeqAtSettle, two.startSeqAtSend, 'no foreign start during the hop')
    assert.equal(two.inFlightAtSend, 0)
    assert.equal(two.redirectHopCount, 0)
    assert.equal(two.jarId, one.jarId)
    assert.deepEqual(
      two.sentCookieSources.map(s => [s.name, s.source]),
      [
        ['pref', 'jar'],
        ['sid', 'vault'],
      ],
    )
    const cookie = Object.entries(h.sent[1]!).find(([k]) => k.toLowerCase() === 'cookie')?.[1]
    assert.equal(cookie, `pref=${STRONG_A}; sid=${VAULT_SID}`)
  })

  test('CE-1: a redirect intermediate Set-Cookie moves incarnation and epoch across the exchange', async () => {
    const h = harness((_url, n) =>
      n === 0 ? ok({ location: '/landing', 'set-cookie': `step=${STRONG_A}; Path=/` }, 302) : ok(),
    )
    const res = await h.get('/start')
    assert.equal(res.status, 200)
    const lineage = attested(res)
    assert.equal(lineage.redirectHopCount, 1)
    assert.ok(lineage.incarnationAtSettle > lineage.incarnationAtSend)
    assert.ok(lineage.principalEpochAtSettle > lineage.principalEpochAtSend)
    assert.equal(lineage.startSeqAtSettle - lineage.startSeqAtSend, lineage.redirectHopCount)
    assert.ok(lineage.sentCookieSources.some(s => s.name === 'step' && s.source === 'jar'))
  })

  test('CE-15/CE-16: a channel opened during the hop shows as a foreign start and its activity bumps the epoch', async () => {
    let runKey = ''
    const h = harness(() => {
      principalLineage.beginExternalChannel(runKey, 'member_a').close(true)
      return ok()
    })
    runKey = h.runId
    const lineage = attested(await h.get('/api/x'))
    assert.equal(lineage.startSeqAtSettle, lineage.startSeqAtSend + 1)
    assert.equal(lineage.principalEpochAtSettle, lineage.principalEpochAtSend + 1)
  })

  test('CE-16: a persona page socket is a channel; only client frames bump the epoch', () => {
    const runId = `run-dj-rcp-s2-ws-${(runSeq += 1)}`
    const ledger = new BrowserWsVisitLedger(() => {}, browserWsPrincipalOf(runId, 'member_a'))
    const before = epochOf(runId, 'member_a')
    const frame = (direction: 'c2s' | 's2c', seq: number) =>
      ({
        provenance: 'browser_observed',
        connectionId: 'c1',
        seq,
        direction,
        opcode: 'text',
        byteLength: 1,
        sha256: '0',
      }) as const
    ledger.open({ connectionId: 'c1', url: 'wss://app.lineage.example/ws' })
    ledger.frame(frame('s2c', 0))
    ledger.close({
      provenance: 'browser_observed',
      connectionId: 'c1',
      closedBy: 'server',
      code: 1000,
      reason: null,
    })
    assert.equal(epochOf(runId, 'member_a'), before, 'a read-only socket never bumps')
    ledger.open({ connectionId: 'c1', url: 'wss://app.lineage.example/ws' })
    ledger.frame(frame('c2s', 0))
    ledger.flush()
    assert.equal(epochOf(runId, 'member_a'), before + 1)
    assert.deepEqual(browserWsPrincipalOf(runId, null), { kind: 'anonymous' })
  })

  test('CE-18: a 403 re-issue of a strong cookie is tolerated (no incarnation move); a 200 re-issue is not', async () => {
    const h = harness((_url, n) =>
      n === 0
        ? ok({ 'set-cookie': `tok=${STRONG_A}; Path=/` })
        : n === 1
          ? ok({ 'set-cookie': `tok=${STRONG_B}; Path=/` }, 403)
          : ok({ 'set-cookie': `tok=${STRONG_A}; Path=/` }),
    )
    await h.get('/a')
    const tolerated = attested(await h.get('/b'))
    assert.equal(tolerated.incarnationAtSettle, tolerated.incarnationAtSend)
    assert.ok(
      tolerated.principalEpochAtSettle > tolerated.principalEpochAtSend,
      'the epoch still moves',
    )
    const moved = attested(await h.get('/c'))
    assert.ok(moved.incarnationAtSettle > moved.incarnationAtSend)
  })

  test('CE-21/CE-22: a cut Set-Cookie line is projected and stamps header_truncated', async () => {
    const h = harness(() => ({ ...ok({ 'set-cookie': 'big=1' }), setCookieLineTruncated: true }))
    const res = await h.get('/a')
    assert.equal(res.responseSetCookieHeaderTruncated, true)
    assert.deepEqual(res.jarLineage, { kind: 'unattested', reason: 'header_truncated' })
  })

  test('CE-22: a frozen_jar hop absorbs nothing but its Set-Cookie still bumps the principal epoch', async () => {
    const h = harness(() => ok({ 'set-cookie': `rot=${STRONG_A}; Path=/` }))
    const frozen = await h.get('/a', { session: 'frz-s2' })
    const lineage = attested(frozen)
    assert.equal(lineage.incarnationAtSettle, lineage.incarnationAtSend)
    assert.equal(lineage.principalEpochAtSettle, lineage.principalEpochAtSend + 1)
  })

  test('a wire failure settles the interval and bumps the epoch (unknown server effect)', async () => {
    const h = harness(() => {
      throw new Error('socket hang up')
    })
    const before = epochOf(h.runId, 'member_a')
    await assert.rejects(h.get('/a'))
    const after = principalLineage.beginHop(h.runId, 'member_a')
    assert.equal(after.inFlightAtSend, 0, 'the failed hop left the in-flight count')
    assert.equal(after.settle({ bumpEpoch: false }).principalEpochAtSettle, before + 1)
  })

  test('pre_run_vault is never minted for a jar rotation of the vault cookie', async () => {
    const h = harness((_url, n) => ok(n === 0 ? { 'set-cookie': `sid=${STRONG_B}; Path=/` } : {}))
    await h.get('/login-refresh')
    const res = await h.get('/me')
    const sid = res.wireAuth?.wireCredentialAtoms.filter(a => a.name === 'sid') ?? []
    assert.ok(sid.length > 0)
    for (const atom of sid) assert.equal(atom.vaultOrigin, 'in_run_jar')
    const source = attested(res).sentCookieSources.find(s => s.name === 'sid')
    assert.equal(source?.source, 'jar')
  })
})

describe('DJ-RCP S2 pure lineage rules', () => {
  test('CE-18: tolerated rotation is strictly the non-auth 4xx strong single-entry re-issue', () => {
    const base = {
      status: 403,
      existingEntryKey: true,
      action: 'set' as const,
      singleEntryForName: true,
      oldValue: STRONG_A,
      newValue: STRONG_B,
    }
    assert.equal(isToleratedCookieRotation(base), true)
    for (const status of [200, 302, 401, 407, 500])
      assert.equal(isToleratedCookieRotation({ ...base, status }), false)
    assert.equal(isToleratedCookieRotation({ ...base, existingEntryKey: false }), false)
    assert.equal(isToleratedCookieRotation({ ...base, action: 'delete' }), false)
    assert.equal(isToleratedCookieRotation({ ...base, singleEntryForName: false }), false)
    assert.equal(isToleratedCookieRotation({ ...base, oldValue: 'abc' }), false)
    const a = jws({ sub: 'user-1', org: 'o1', iat: 1, exp: 2, jti: 'aaaa' }, 'sigAAAA')
    const refreshed = jws({ sub: 'user-1', org: 'o1', iat: 5, exp: 9, jti: 'bbbb' }, 'sigBBBB')
    const escalated = jws({ sub: 'user-1', org: 'o2', iat: 5, exp: 9 }, 'sigCCCC')
    assert.equal(isToleratedCookieRotation({ ...base, oldValue: a, newValue: refreshed }), true)
    assert.equal(isToleratedCookieRotation({ ...base, oldValue: a, newValue: escalated }), false)
    assert.equal(isToleratedCookieRotation({ ...base, oldValue: a, newValue: STRONG_B }), false)
  })

  test('CE-12/CE-20: the context digest ignores framing / broker / CSRF headers and keeps tenancy selectors', () => {
    const digest = (
      headers: Record<string, string>,
      browserOriginated = false,
      injected?: string,
    ) =>
      computeNonCookieContextHeaderDigest({
        headers,
        requestOrigin: origin,
        browserOriginated,
        injectedCsrfHeaderName: injected,
        hmac,
      })
    const base = digest({ accept: 'application/json', 'x-org-id': 'o1' })
    assert.equal(digest({ accept: 'text/html', 'x-org-id': 'o1', 'x-kovo-trace-id': 't9' }), base)
    assert.equal(
      digest({ 'x-org-id': 'o1', 'if-none-match': '"e"', cookie: 'a=1', 'x-csrf-token': 'z' }),
      base,
    )
    assert.equal(digest({ 'x-org-id': 'o1', 'x-app-csrf': 'q' }, false, 'X-App-Csrf'), base)
    assert.notEqual(digest({ 'x-org-id': 'o2' }), base)
    assert.equal(digest({ 'x-org-id': 'o1', origin, referer: `${origin}/deep/page` }), base)
    assert.notEqual(digest({ 'x-org-id': 'o1', origin: 'https://evil.example' }), base)
    assert.equal(
      digest({ 'x-org-id': 'o1', referer: 'https://evil.example/a' }),
      digest({ 'x-org-id': 'o1', referer: 'https://evil.example/b' }),
    )
    assert.equal(digest({ 'x-org-id': 'o1', 'sec-fetch-site': 'same-origin' }, true), base)
    assert.notEqual(digest({ 'x-org-id': 'o1', 'sec-fetch-site': 'same-origin' }, false), base)
  })

  test('CE-3/CE-4/CE-23: sent sources key the jar by entry and the vault by value; ambiguity stamps a gap', () => {
    const entry = (value: string, path = '/'): JarCookieEntry => ({
      key: `host:${origin}\0${path}\0pref`,
      origin,
      domain: 'app.lineage.example',
      hostOnly: true,
      name: 'pref',
      value,
      path,
      secure: true,
      httpOnly: true,
      sameSite: null,
      setAt: 0,
      rotatedFromResponse: true,
      writeCount: 1,
    })
    const sources = (jarValue: string, vaultValue: string, eligible = [entry(jarValue)]) =>
      computeSentCookieSources({
        wireCookieHeader: `pref=${jarValue}; sid=${vaultValue}`,
        mergedCookies: new Map([
          ['pref', jarValue],
          ['sid', vaultValue],
        ]),
        jarCookieNames: ['pref'],
        eligibleJarEntries: new Map([['pref', eligible]]),
        hmac,
      })
    const one = sources('j1', 'v1')
    const jarRotated = sources('j2', 'v1')
    const vaultRotated = sources('j1', 'v2')
    assert.ok(
      one.kind === 'sources' && jarRotated.kind === 'sources' && vaultRotated.kind === 'sources',
    )
    assert.equal(
      jarRotated.sources[0]!.entryKeyHmac,
      one.sources[0]!.entryKeyHmac,
      'jar = entry key',
    )
    assert.notEqual(
      vaultRotated.sources[1]!.entryKeyHmac,
      one.sources[1]!.entryKeyHmac,
      'vault = value',
    )
    assert.deepEqual(sources('j1', 'v1', [entry('j1'), entry('j0', '/api')]), {
      kind: 'gap',
      reason: 'cookie_shadowed',
    })
    const wire = (header: string) =>
      computeSentCookieSources({
        wireCookieHeader: header,
        mergedCookies: new Map([['sid', 'v1']]),
        jarCookieNames: [],
        eligibleJarEntries: new Map(),
        hmac,
      })
    assert.deepEqual(wire('sid=v1; sid=v1'), { kind: 'gap', reason: 'duplicate_carrier' })
    assert.deepEqual(wire('sid=v1; extra=1'), { kind: 'gap', reason: 'foreign_cookie' })
    assert.deepEqual(wire('sid=v9'), { kind: 'gap', reason: 'foreign_cookie' })
  })

  test('CE-21: only a single raw Set-Cookie line past the ceiling reads as cut, never a long joined value', () => {
    const long = `big=${'x'.repeat(HEADER_VALUE_CEILING_CHARS + 1)}`
    assert.equal(
      rawHeaderCustody(['Set-Cookie', long], { 'set-cookie': [long] }).setCookieLineTruncated,
      true,
    )
    const lines = Array.from({ length: 64 }, (_, i) => `c${i}=${'y'.repeat(60)}`)
    const joined = rawHeaderCustody(
      lines.flatMap(line => ['Set-Cookie', line]),
      { 'set-cookie': lines },
    )
    assert.equal(joined.setCookieLineTruncated, false)
    assert.equal(joined.headerTruncated, true, 'the joined projection is still marked clipped')
    const other = rawHeaderCustody(['X-Big', long], { 'x-big': long })
    assert.equal(other.setCookieLineTruncated, false)
  })
})

describe('principal lineage registry surface (pmr-969682dd6542)', () => {
  test('the principal epoch moves only through a hop settle or a channel close', () => {
    const registry = createPrincipalLineageRegistry()
    assert.deepEqual(Object.keys(registry).sort(), [
      'beginExternalChannel',
      'beginHop',
      'disposeRun',
      'nextJarIncarnation',
    ])
    const hop = registry.beginHop('run', 'p')
    assert.equal(
      hop.settle({ bumpEpoch: true }).principalEpochAtSettle,
      hop.principalEpochAtSend + 1,
    )
    const channel = registry.beginExternalChannel('run', 'p')
    channel.close(true)
    assert.equal(registry.beginHop('run', 'p').principalEpochAtSend, hop.principalEpochAtSend + 2)
  })
})

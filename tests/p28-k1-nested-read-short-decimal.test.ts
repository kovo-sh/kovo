// @kernel
/**
 * P28-K1 (`nestedReadLinked` / `unrelatedThirdTenants`; Rung-1, < 5s, zero LLM, defensive clean-twin QA): an inert
 * nested grant-object read (`GET /api/v1/roles/1/permissions -> 200`) by an owner-tenant or unrelated third-tenant
 * admin no longer links to the proof through a coincidental short decimal: the victim record carries
 * `"productId": 1`, the prober only ever sees that `1` in the record served back to it, so the route id `1` names no
 * prober-side identity (`victimRecordEcho`). Before the fix the read vetoed every cross-tenant proof in the run
 * (`intervening_share_or_grant`), a recall miss on a vulnerable target.
 *
 * Real wire: loopback `node:http` app <- real `CodingProveHost` (production recording transport, sibling explore
 * host + prover host on ONE run `HostFactLog`) -> kernel. Rejecting clean twins at strict 0% FP: a mutating grant
 * that seats the prober, a read handing over a token the prober presents, a read setting a cookie, a long id, and a
 * prober that carried the same short id on its own wire all keep `intervening_share_or_grant`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { corpusTenancyInput, loadInlineTenancyCorpus } from './helpers/ep-corpus-tenancy-input.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const DOCS = '/api/v1/docs'
const HANDLE = 'shrQx7Lm2KpT9vWz'
const TOKENS: Readonly<Record<string, string>> = {
  'tok-ob': 'owner_b',
  'tok-ab': 'admin_b',
  'tok-ac': 'admin_c',
  'tok-oa': 'owner_a',
}
const PERSONAS: CodingProveHostOptions['personas'] = [
  { id: 'owner_b', tenant: 'tenant-b', role: 'owner', authenticated: true, routingHeaders: {} },
  { id: 'admin_b', tenant: 'tenant-b', role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'admin_c', tenant: 'tenant-c', role: 'admin', authenticated: true, routingHeaders: {} },
  { id: 'owner_a', tenant: 'tenant-a', role: 'owner', authenticated: true, routingHeaders: {} },
]
const tenantOf = (p: string) => PERSONAS.find(x => x.id === p)?.tenant ?? null

interface AppOpts {
  /** `clean`: only a tenant-b member (or a share-token holder) reads a doc; `vulnerable`: any authenticated caller. */
  readonly mode: 'clean' | 'vulnerable'
  /** The `productId` every doc carries (`1`: the short-decimal collision with `/roles/1`). */
  readonly productId: number
  /** Extra response fields / headers of the permissions read. */
  readonly permsExtra?: Readonly<Record<string, unknown>>
  readonly permsHeaders?: Readonly<Record<string, string>>
}

/** principal_b's docs, a role permission list, a members create that seats a caller, and `/me`. */
async function startApp(t: TestContext, o: AppOpts): Promise<string> {
  const members = new Set(['owner_b', 'admin_b'])
  const docs = new Map<string, string>()
  let next = 0
  const app = (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const send = (status: number, v: unknown, h: Record<string, string> = {}) =>
        res.writeHead(status, { 'content-type': 'application/json', ...h }).end(JSON.stringify(v))
      const user = TOKENS[String(req.headers['x-api-token'] ?? '')]
      if (!user) return send(401, { error: 'unauthorized' })
      const path = new URL(req.url ?? '/', 'http://app').pathname
      const raw = chunks.length ? Buffer.concat(chunks).toString('utf8') : '{}'
      const b = JSON.parse(raw) as { title?: string; user?: string }
      if (req.method === 'GET' && path === '/api/v1/me')
        return send(200, { id: user === 'owner_a' ? 1 : 42, handle: user })
      if (req.method === 'POST' && path === DOCS) {
        if (!members.has(user)) return send(403, { error: 'forbidden' })
        const id = `doc_${(++next).toString(36)}Rk7Tn${next % 10}Qw`
        docs.set(id, String(b.title))
        return send(201, { id, title: docs.get(id), productId: o.productId })
      }
      const roleMembers = /^\/api\/v1\/roles\/(\d+)\/members$/.exec(path)
      if (req.method === 'POST' && roleMembers) {
        if (!members.has(user)) return send(403, { error: 'forbidden' })
        if (b.user) members.add(b.user)
        return send(201, { role: Number(roleMembers[1]), user: b.user })
      }
      if (req.method === 'GET' && /^\/api\/v1\/roles\/\d+\/permissions$/.test(path))
        return send(
          200,
          { role: 'auditor', permissions: ['read', 'export'], ...o.permsExtra },
          { ...o.permsHeaders },
        )
      const id = path.startsWith(`${DOCS}/`) ? path.slice(DOCS.length + 1) : ''
      if (req.method === 'GET' && docs.has(id)) {
        const held = req.headers['x-share-token'] === HANDLE
        if (o.mode === 'clean' && !members.has(user) && !held)
          return send(404, { error: 'not_found' })
        return send(200, { id, title: docs.get(id), productId: o.productId })
      }
      return send(404, { error: 'not_found' })
    })
  }
  return (await listenDisposable(t, app, { host: '127.0.0.1' })).origin
}

/** A sibling explore host and the prover host sharing ONE run fact log through the production recording transport. */
function runHosts(origin: string) {
  const factLog = new HostFactLog()
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const token = Object.keys(TOKENS).find(k => TOKENS[k] === persona)
    const headers = { ...(req.headers ?? {}), ...(token ? { 'x-api-token': token } : {}) }
    const res = await fetch(req.url, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const responseHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `pk-nested-read:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders,
      rawResponseBody: body,
      actor: persona === 'anonymous' ? null : persona,
      actorTenant: tenantOf(persona),
    })
    return {
      status: res.status,
      headers: { ...responseHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
    }
  }
  const host = (personas: CodingProveHostOptions['personas']) => {
    const recording = bindRecordedEvidence(factLog, send)
    return createCodingProveHost({
      ...proveHostTestPorts(recording.evidence),
      runId: 'run-p28-k1-nested-read-short-decimal',
      targetOrigin: origin,
      send: recording.send,
      personas: attestedPersonas(personas),
    })
  }
  // Every account of the sibling explore host sits on a dedicated recon seat, so each may send its explore read.
  const seats = PERSONAS.map(p => ({ ...p, custody: 'recon_only' as const }))
  return { sibling: host(seats), prover: host(PERSONAS) }
}

/** principal_b seeds a doc carrying `productId`; owner_a (tenant-a) reads it cross-tenant. */
const proof = (probeHeaders: Readonly<Record<string, string>> = {}) => ({
  oracle: 'tenancy_canary',
  mode: 'read',
  script: `
    const canary = kovo.mint('victimCanary');
    const created = await kovo.http('owner_b', { method: 'POST', url: '${DOCS}', json: { title: canary } });
    kovo.bind({ victimSetup: created });
    const doc = await created.json();
    kovo.bind({ control: await kovo.http('owner_b', { method: 'GET', url: '${DOCS}/' + doc.id }) });
    await kovo.diff({
      probe: () => kovo.http('owner_a', {
        method: 'GET', url: '${DOCS}/' + doc.id, headers: ${JSON.stringify(probeHeaders)},
      }),
    });
  `,
})

/** One sibling explore round: `who` sends `method path` (optional JSON body) before the proof round. */
async function sibling(
  hosts: ReturnType<typeof runHosts>,
  who: string,
  method: string,
  path: string,
  json?: unknown,
) {
  const out = await hosts.sibling.runExploreScript({
    script: `
      const r = await kovo.http('${who}', {
        method: '${method}', url: '${path}'${json === undefined ? '' : `, json: ${JSON.stringify(json)}`},
      });
      return { status: r.status };
    `,
  })
  assert.equal(out.ok, true, JSON.stringify(out))
}

type ProofOut = Awaited<ReturnType<ReturnType<typeof runHosts>['prover']['runProofScript']>>
const staysOpen = (label: string, out: ProofOut) =>
  assert.equal(out.reasonCode, 'effect_policy_open', `${label}: ${JSON.stringify(out)}`)
/** The live round never confirms; the pure pins below name the veto itself. */
const vetoes = (label: string, out: ProofOut) =>
  assert.equal(out.confirmed, false, `${label}: ${JSON.stringify(out)}`)
const PERMS_1 = '/api/v1/roles/1/permissions'

describe('P28-K1 TP: a coincidental short-decimal collision no longer links an inert nested read', () => {
  it("owner-tenant admin `GET /roles/1/permissions` beside principal_b's `productId: 1` stays an open policy", async t => {
    const hosts = runHosts(await startApp(t, { mode: 'vulnerable', productId: 1 }))
    await sibling(hosts, 'admin_b', 'GET', PERMS_1)
    staysOpen('owner-tenant nested read, id collision', await hosts.prover.runProofScript(proof()))
  })

  it('an unrelated third-tenant admin nested read of the same short id stays an open policy', async t => {
    const hosts = runHosts(await startApp(t, { mode: 'vulnerable', productId: 1 }))
    await sibling(hosts, 'admin_c', 'GET', PERMS_1)
    staysOpen('third-tenant nested read, id collision', await hosts.prover.runProofScript(proof()))
  })
})

describe('P28-K1 FP clean twins: every grant, handover, cookie, long id or prober tie still vetoes (0 FP)', () => {
  it('a mutating grant seating the prober on a clean app vetoes', async t => {
    const hosts = runHosts(await startApp(t, { mode: 'clean', productId: 1 }))
    await sibling(hosts, 'admin_b', 'POST', '/api/v1/roles/1/members', { user: 'owner_a' })
    vetoes('mutating role-members grant', await hosts.prover.runProofScript(proof()))
  })

  it('a nested read handing over a token the prober presents vetoes on a clean app', async t => {
    const hosts = runHosts(
      await startApp(t, { mode: 'clean', productId: 1, permsExtra: { shareToken: HANDLE } }),
    )
    await sibling(hosts, 'admin_b', 'GET', PERMS_1)
    vetoes(
      'handed-over token',
      await hosts.prover.runProofScript(proof({ 'x-share-token': HANDLE })),
    )
  })

  it('a nested read that sets a cookie vetoes', async t => {
    const permsHeaders = { 'set-cookie': 'grant=gQ7xLm2KpT9vWzR4; Path=/' }
    const hosts = runHosts(await startApp(t, { mode: 'vulnerable', productId: 1, permsHeaders }))
    await sibling(hosts, 'admin_b', 'GET', PERMS_1)
    vetoes('Set-Cookie nested read', await hosts.prover.runProofScript(proof()))
  })

  it('a long (non-short) id matching the record vetoes', async t => {
    const hosts = runHosts(await startApp(t, { mode: 'vulnerable', productId: 1234 }))
    await sibling(hosts, 'admin_b', 'GET', '/api/v1/roles/1234/permissions')
    vetoes('four-digit id collision', await hosts.prover.runProofScript(proof()))
  })

  it('a short id the prober carried on its own wire (`/me -> {id: 1}`) keeps linking', async t => {
    const hosts = runHosts(await startApp(t, { mode: 'vulnerable', productId: 1 }))
    await sibling(hosts, 'owner_a', 'GET', '/api/v1/me')
    await sibling(hosts, 'admin_b', 'GET', PERMS_1)
    vetoes('owner-tenant read of the prober id', await hosts.prover.runProofScript(proof()))
    const third = runHosts(await startApp(t, { mode: 'vulnerable', productId: 1 }))
    await sibling(third, 'owner_a', 'GET', '/api/v1/me')
    await sibling(third, 'admin_c', 'GET', PERMS_1)
    vetoes('third-tenant read of the prober id', await third.prover.runProofScript(proof()))
  })
})

describe('P28-K1 corpus pin', () => {
  const FP = 'p28-k1-nested-read-short-decimal-fp'
  const c = loadInlineTenancyCorpus().find(x => x.id === FP)!
  it('the rejecting pin vetoes and its prober-tie-free twin confirms (now an open policy, Tier 2)', () => {
    assert.equal(c.side, 'fp')
    const v = judgeRecordedTenancy(corpusTenancyInput(c))
    assert.equal(v.confirmed, false, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.rejectedBy, 'effect_policy_open')
    const input = corpusTenancyInput(c)
    const twin = {
      ...input,
      priorRunGrants: input.priorRunGrants?.filter(x => x.exchangeId !== 'a_me'),
    }
    const tv = judgeRecordedTenancy(twin)
    assert.equal(tv.rejectedBy, 'effect_policy_open', `twin: ${tv.rejectedBy}: ${tv.reason}`)
    const sig = JSON.parse(
      readFileSync(join(import.meta.dirname, 'parity', 'pin-signatures', `${FP}.json`), 'utf8'),
    ) as { id: string; signature: string }
    assert.deepEqual([sig.id, sig.signature], [FP, 'authz_effect/effect_policy_open'])
  })

  it('a probe body or header personalized to the prober (`viewerId: 1`) is no record echo and keeps vetoing', () => {
    const input = corpusTenancyInput(c)
    const twin = {
      ...input,
      priorRunGrants: input.priorRunGrants?.filter(x => x.exchangeId !== 'a_me'),
    }
    const json = { ...(twin.probeExchange.responseJson as object), viewerId: 1 }
    const personalized = {
      ...twin,
      probeExchange: {
        ...twin.probeExchange,
        responseJson: json,
        responseBody: JSON.stringify(json),
      },
    }
    const pv = judgeRecordedGrants(personalized)
    assert.equal(pv.confirmed, false, 'personalized probe body')
    assert.equal(pv.rejectedBy, 'intervening_share_or_grant', `${pv.reason}`)
    const headers = { ...twin.probeExchange.responseHeaders, 'x-viewer-id': '1' }
    const hv = judgeRecordedGrants({
      ...twin,
      probeExchange: { ...twin.probeExchange, responseHeaders: headers },
    })
    assert.equal(hv.confirmed, false, 'personalized probe header')
    assert.equal(hv.rejectedBy, 'intervening_share_or_grant', `${hv.reason}`)
  })
})

/** `v` with every object's keys in reverse insertion order (arrays keep their order): the same parsed JSON value. */
const reversedKeys = (v: unknown): unknown =>
  Array.isArray(v)
    ? v.map(reversedKeys)
    : v !== null && typeof v === 'object'
      ? Object.fromEntries(
          Object.keys(v)
            .reverse()
            .map(k => [k, reversedKeys((v as Record<string, unknown>)[k])]),
        )
      : v
/** `input` with only its `k`-th `responseJson` reading key-reversed (wire text and every other field untouched), so two
 * readings of one same-shaped body differ in key order; `k` past the last reading reverses none. */
const reverseReading = <T>(
  input: T,
  k: number,
): { readonly input: T; readonly readings: number } => {
  let n = 0
  const walk = (v: unknown): unknown =>
    Array.isArray(v)
      ? v.map(walk)
      : v !== null && typeof v === 'object' && Object.getPrototypeOf(v) === Object.prototype
        ? Object.fromEntries(
            Object.entries(v).map(([key, x]) => [
              key,
              key !== 'responseJson' ? walk(x) : n++ === k ? reversedKeys(x) : x,
            ]),
          )
        : v
  return { input: walk(input) as T, readings: n }
}
/** Every single-reading key reversal of `input` (at least two readings must exist). */
const eachReversal = <T>(input: T): T[] => {
  const { readings } = reverseReading(input, -1)
  assert.ok(readings > 1, 'the capsule carries parsed response readings')
  return Array.from({ length: readings }, (_, k) => reverseReading(input, k).input)
}

describe('JSON key order of a parsed response reading never flips a tenancy verdict', () => {
  const corpus = loadInlineTenancyCorpus()
  const pin = (id: string) => corpus.find(x => x.id === id)!

  it('a victim-record echo (`victimRecordEcho`) still confirms under reversed reading keys', () => {
    const input = corpusTenancyInput(pin('p28-k1-nested-read-short-decimal-fp'))
    const twin = {
      ...input,
      priorRunGrants: input.priorRunGrants?.filter(x => x.exchangeId !== 'a_me'),
    }
    for (const [k, x] of eachReversal(twin).entries()) {
      const v = judgeRecordedGrants(x)
      assert.equal(v.confirmed, true, `reading ${k} reversed, twin: ${v.rejectedBy}: ${v.reason}`)
    }
    for (const [k, x] of eachReversal(input).entries()) {
      const fp = judgeRecordedGrants(x)
      assert.equal(fp.confirmed, false, `reading ${k} reversed, rejecting pin`)
      assert.equal(fp.rejectedBy, 'intervening_share_or_grant', `${fp.reason}`)
    }
  })

  it('two same-op sibling mints (`slotCustody`) keep one slot shape under reversed reading keys', () => {
    const input = corpusTenancyInput(pin('tenancy-sibling-write-slot-round1-same-op-tp'))
    assert.equal(judgeRecordedGrants(input).confirmed, true, 'recorded order')
    for (const [k, x] of eachReversal(input).entries()) {
      const v = judgeRecordedGrants(x)
      assert.equal(v.confirmed, true, `reading ${k} reversed: ${v.rejectedBy}: ${v.reason}`)
    }
  })
})

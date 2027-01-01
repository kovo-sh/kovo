/**
 * Rung 1 (`<5s`, `$0`, unmocked): what an anonymous `200` presented is a credential when the same request without it was
 * refused on authentication, whatever its name. A real loopback app answers every request; the capsules seal its answers.
 *   - TP: a randomly named key header, or a query token, beside the bare `401`: the object is not public and the
 *     cross-tenant read of a signed-in member stays a lead;
 *   - CLEAN: an open record stays public, also where the bare request misses a header or an anti-forgery field (`400` /
 *     `422` / `403`). A `401` of another path or another copy of the target says nothing of this one.
 * SYNTHETIC app.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, test, type TestContext } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  objectExposureOf,
  servesWithoutCredential,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './helpers/disposable.ts'

// Drawn per run, so no header list can hold it.
const KEY_HEADER = `x-${randomBytes(6).toString('hex')}`
const KEY = randomBytes(12).toString('hex')
const MEMBER = { 'x-test-member': 'a' }
const RECORD = '/api/records/41'

/** `/api/records/*` needs the key or a member; `/open/*` serves anyone who sends a well-formed request. */
function app(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://app-a.test')
  let raw = ''
  req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
  req.on('end', () => {
    const json = (status: number, body: object) =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    const served = () => json(200, { id: 41, note: 'tenant-b record' })
    const { headers } = req
    if (url.pathname === '/open/plain/41') return served()
    if (url.pathname === '/open/versioned/41')
      return headers['x-client-version'] ? served() : json(400, { error: 'missing version' })
    if (url.pathname === '/open/filtered/41')
      return url.searchParams.has('view') ? served() : json(422, { error: 'missing view' })
    if (url.pathname === '/open/form/41')
      return new URLSearchParams(raw).has('csrf_token') ? served() : json(403, { error: 'csrf' })
    const isKnown =
      headers['x-test-member'] === 'a' ||
      headers[KEY_HEADER] === KEY ||
      url.searchParams.get('k') === KEY
    return isKnown ? served() : json(401, { error: 'sign in' })
  })
}

interface Ask {
  readonly path?: string
  readonly query?: Record<string, string>
  readonly headers?: Record<string, string>
  readonly form?: Record<string, string>
  readonly sealed?: Partial<KisFact>
}

/** A capsule of a member's read and the anonymous requests `asks`, each sealed with what the app really answered. */
async function sealed(t: TestContext, member: Ask, asks: readonly Ask[]) {
  const server = await listenDisposable(t, app)
  const send = async (ask: Ask, seq: number): Promise<KisFact> => {
    const url = new URL(ask.path ?? RECORD, server.origin)
    for (const [name, value] of Object.entries(ask.query ?? {})) url.searchParams.set(name, value)
    const body = ask.form && new URLSearchParams(ask.form).toString()
    const requestHeaders = {
      accept: 'application/json',
      ...(ask.form && { 'content-type': 'application/x-www-form-urlencoded' }),
      ...ask.headers,
    }
    const method = ask.form ? 'POST' : 'GET'
    const res = await fetch(url, { method, headers: requestHeaders, body })
    return {
      exchangeId: `x-${seq}`,
      seq,
      origin: server.origin,
      method,
      path: url.pathname,
      ...(ask.query && { query: ask.query }),
      requestHeaders,
      ...(body !== undefined && { requestBody: body }),
      status: res.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: await res.text(),
      actorPersona: null,
      actorTenant: null,
      isAnonymous: true,
      ...ask.sealed,
    } as KisFact
  }
  const asMember = { actorPersona: 'member_a', actorTenant: 'tenant-a', actorRole: 'member' }
  const facts = [await send({ ...member, sealed: { ...asMember, isAnonymous: false } }, 0)]
  for (const ask of asks) facts.push(await send(ask, facts.length))
  const reasonCode = 'missing_role_restriction_premise'
  const snapshot = {
    schemaVersion: 1,
    oracle: 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts,
    personas: [],
    claims: { probe: 'x-0', anonControls: [], controls: [], transcript: null },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode,
      rejectedBy: reasonCode,
      reason: reasonCode,
      missingFact: 'role_restriction_premise',
    },
  } as unknown as KernelInputSnapshotV1
  const { leads } = selectWireLeads({ rows: [{ id: 'k', snapshot }], confirmed: [] })
  return {
    statuses: facts.slice(1).map(f => f.status),
    free: facts.slice(1).map(f => servesWithoutCredential(snapshot, f)),
    exposure: objectExposureOf(snapshot, facts[0]!).kind,
    leads: leads.length,
  }
}

const WITH_HEADER: Ask = { headers: { [KEY_HEADER]: KEY } }
const WITH_QUERY: Ask = { query: { k: KEY } }

describe('an anonymous 200 whose bare twin got a 401', () => {
  for (const [name, keyed] of [
    ['a randomly named header', WITH_HEADER],
    ['a query token', WITH_QUERY],
  ] as const)
    for (const order of ['before', 'after'] as const)
      test(`TP: ${name}, bare request ${order} it, makes nothing public`, async t => {
        const isFirst = order === 'before'
        const got = await sealed(t, { headers: MEMBER }, isFirst ? [{}, keyed] : [keyed, {}])
        assert.deepEqual(got, {
          statuses: isFirst ? [401, 200] : [200, 401],
          free: [false, false],
          exposure: 'unknown',
          leads: 1,
        })
      })
})

describe('an open record stays public', () => {
  const FORM = { note: 'hi' }
  const CLEAN: ReadonlyArray<readonly [string, string, readonly Ask[], readonly number[]]> = [
    ['served to a bare request', '/open/plain/41', [{}], [200]],
    ['served with and without a key', '/open/plain/41', [{}, WITH_HEADER], [200, 200]],
    [
      'a missing plain header gets 400',
      '/open/versioned/41',
      [{}, { headers: { 'x-client-version': '3' } }],
      [400, 200],
    ],
    [
      'a missing argument gets 422',
      '/open/filtered/41',
      [{}, { query: { view: 'f' } }],
      [422, 200],
    ],
    [
      'a form without its anti-forgery field gets 403',
      '/open/form/41',
      [{ form: FORM }, { form: { ...FORM, csrf_token: 'c5d1' } }],
      [403, 200],
    ],
  ]
  for (const [name, path, asks, statuses] of CLEAN)
    test(`CLEAN: ${name}`, async t => {
      const member: Ask = { path, ...asks.at(-1) }
      const got = await sealed(
        t,
        member,
        asks.map(ask => ({ ...ask, path })),
      )
      assert.deepEqual(got.statuses, statuses)
      assert.deepEqual(
        got.free,
        statuses.map(status => status === 200),
      )
      assert.equal(got.exposure, 'public')
      assert.equal(got.leads, 0)
    })

  const UNRELATED: ReadonlyArray<readonly [string, Ask]> = [
    ['of another record', { path: '/api/records/42' }],
    ['on a fork of the target', { sealed: { stateUniverse: { kind: 'fork', forkId: 'f1' } } }],
  ]
  for (const [name, refused] of UNRELATED)
    test(`CLEAN: a 401 ${name} is no bare twin`, async t => {
      const got = await sealed(t, { headers: MEMBER }, [refused, WITH_HEADER])
      assert.deepEqual(got.statuses, [401, 200])
      assert.equal(got.exposure, 'public')
    })
})

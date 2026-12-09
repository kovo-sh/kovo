/**
 * Captured-wire replay (`buildCapturedReplay`) and captured-template prove specs (hermetic, <5s).
 *
 * - `safeReplayHeaders`: captured protocol headers survive; cookies, credentials, CSRF and hop-by-hop headers drop.
 * - `buildCapturedReplay`: a captured frame replays with slot patches applied, the target persona's tenant header
 *   replacing the captured one, credential headers and stale CSRF dropped; an unknown patch slot fails closed.
 * - `ctx.prove.*` request specs settle a captured template by `captureId`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import { createCanaryVault } from '../src/server/verify/rpc/canary-vault.ts'
import {
  buildCapturedReplay,
  safeReplayHeaders,
  type ExploreCapturedFrame,
} from '../src/server/verify/rpc/explore-rpc-captured.ts'
import {
  handleUniversalProve,
  type UniversalProveHost,
} from '../src/server/verify/rpc/universal-prove-handlers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const SECRETS: Record<string, string> = {
  org_a_owner: `own-a-${randomBytes(12).toString('hex')}`,
}
const STALE_CSRF = `csrf-${randomBytes(10).toString('hex')}`
const COOKIE = `sid=${randomBytes(10).toString('hex')}`
const origin = 'http://127.0.0.1:8080'

/** A captured working tRPC SuperJSON query by org_a_owner (store-side: still carries credential headers). */
function capturedFrame(): ExploreCapturedFrame {
  return {
    captureId: 'cw-1',
    operationKey: 'GET /api/trpc/team.get',
    transport: 'trpc',
    origin,
    method: 'GET',
    pathAndQuery: `/api/trpc/team.get?input=${encodeURIComponent(JSON.stringify({ json: { teamId: 41, archived: false } }))}`,
    replayHeaders: {
      accept: 'application/json',
      'x-trpc-source': 'react',
      'x-team-id': 'team-a1',
      cookie: COOKIE,
      authorization: `Bearer ${SECRETS.org_a_owner}`,
      'X-User': SECRETS.org_a_owner!,
      'x-csrf-token': STALE_CSRF,
      'content-length': '0',
    },
    persona: 'org_a_owner',
    status: 200,
    diffClass: 'cross_persona_body_equal',
    anomaly: true,
    exchangeIds: ['ex-seed-1', 'ex-seed-2'],
  }
}

// ---- Captured replay ---------------------------------------------------------------------------------------------

test('buildCapturedReplay patches captured slots, swaps the tenant header, and drops credentials and stale CSRF', () => {
  const frame: ExploreCapturedFrame = {
    ...capturedFrame(),
    method: 'POST',
    pathAndQuery: '/api/trpc/team.rename',
    concreteBody: {
      json: { teamId: 41, archived: false, password: 'hunter2-pass', note: SECRETS.org_a_owner },
    },
  }
  assert.deepEqual(safeReplayHeaders(frame.replayHeaders, new Set(['x-user'])), {
    accept: 'application/json',
    'x-trpc-source': 'react',
    'x-team-id': 'team-a1',
  })
  const { request, patched } = buildCapturedReplay(
    frame,
    { patch: { teamId: 7 }, headers: { 'X-Extra': '1' } },
    {
      persona: 'org_b_owner',
      tenantHeaders: { 'x-team-id': 'team-b1' },
      credentialHeaders: new Set(['x-user']),
    },
  )
  assert.deepEqual(patched, ['body.json.teamId'])
  assert.equal(JSON.parse(String(request.body)).json.teamId, 7)
  assert.equal(JSON.parse(String(request.body)).json.archived, false)
  const headers = request.headers as Record<string, string>
  assert.equal(
    headers['x-team-id'],
    'team-b1',
    'target persona tenant header replaces the captured one',
  )
  assert.equal(headers['x-extra'], '1')
  assert.equal(headers['x-csrf-token'], undefined, 'stale CSRF never replayed')
  const headerText = JSON.stringify(headers)
  for (const leaked of [SECRETS.org_a_owner!, COOKIE, STALE_CSRF])
    assert.ok(!headerText.includes(leaked), 'no captured credential / cookie / CSRF value replayed')
  assert.throws(
    () =>
      buildCapturedReplay(
        frame,
        { patch: { nope: 1 } },
        {
          persona: null,
          tenantHeaders: {},
          credentialHeaders: new Set(),
        },
      ),
    /matches no captured slot/,
  )
})

// ---- ctx.prove.* settles captured templates ------------------------------------------------------------------

test('ctx.prove request specs accept a captureId and explicit spec fields override the template', async () => {
  const sent: Record<string, unknown>[] = []
  const host = {
    canaryVault: createCanaryVault({ hmacKey: 'k'.repeat(32), freshStateId: 'fs' }),
    legacyHost: {},
    send: async (args: Record<string, unknown>) => {
      sent.push(args)
      throw new Error('stop-after-first-send')
    },
    race: async () => ({ results: [] }),
    wire: () => undefined,
    wireRecords: () => [],
    response: () => ({ body: null, headers: null }),
    promotedArm: () => undefined,
    promote: () => {
      throw new Error('unused')
    },
    capturedTemplate: (id: string) =>
      id === 'cw-1'
        ? { origin, method: 'GET', pathAndQuery: '/go?x=1', headers: { 'x-team-id': 'team-a1' } }
        : undefined,
    bump: () => {},
    scrubRecord: <T>(v: T) => v,
  } as unknown as UniversalProveHost
  await assert.rejects(
    handleUniversalProve(
      host,
      'prove.headerContract',
      {
        mode: 'open_redirect',
        persona: 'org_a_owner',
        captureId: 'cw-1',
        headers: { 'x-extra': '1' },
      },
      'nonce',
    ),
    /stop-after-first-send/,
  )
  assert.equal(sent[0]!.origin, origin)
  assert.equal(sent[0]!.method, 'GET')
  assert.ok(String(sent[0]!.path).startsWith('/go?x=1&next='))
  assert.deepEqual(sent[0]!.headers, { 'x-team-id': 'team-a1', 'x-extra': '1' })
  await assert.rejects(
    handleUniversalProve(
      host,
      'prove.headerContract',
      { mode: 'open_redirect', captureId: 'missing' },
      'n',
    ),
    /Unknown captured template/,
  )
})

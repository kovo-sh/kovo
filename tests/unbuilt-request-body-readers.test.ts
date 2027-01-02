/**
 * Rung 1 (<5s, $0): what each host arm does when the body it must send again cannot be built (a value swapped inside
 * binary bytes changes their length). Such a request was never sent: it ends no round, stops no other control, and is
 * told apart from a request the app refused, one that got no answer, and a bug of ours.
 *
 * Loopback: the real proof host, broker and kernel over a 127.0.0.1 file app. The arm tests drive the real arm with a
 * fake only where the request would leave it.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'

import { ok } from '../src/server/core/fx/result.ts'
import type { ProveOobRoundAttestation } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  attestOobRoundWithHostArms,
  type OobHostArmPort,
} from '../src/server/verify/coding-prove/oob/host-arms.ts'
import { attestComputeExprActorBoundary } from '../src/server/verify/coding-prove/prove-compute-expr-actor-boundary.ts'
import { replayDifferentialArm } from '../src/server/verify/coding-prove/prove-control-replay.ts'
import type { ProveOobMint } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { committedRow } from './helpers/committed-row.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0xff, 0xfe, 0x80])
const binaryWith = (text: string): string =>
  Buffer.concat([PNG, Buffer.from(text, 'latin1'), PNG]).toString('base64')

const USERS: Readonly<Record<string, string>> = { 'tok-a': 'alice', 'tok-b': 'bob' }

/** A file store anyone signed in may read, overwrite and delete (the planted flaw). */
async function fileApp(t: TestContext) {
  const files = new Map<string, string>()
  const seen: { readonly method: string; readonly path: string; readonly user: string | null }[] =
    []
  const app = await listenDisposable(t, async (req, res) => {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(chunk as Buffer)
    const body = Buffer.concat(chunks).toString('latin1')
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.example')
    const user = USERS[String(req.headers['x-session'] ?? '')] ?? null
    const method = req.method ?? 'GET'
    seen.push({ method, path: pathname, user })
    const json = (status: number, value: unknown): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(value))
    if (user === null) return json(401, { error: 'unauthenticated' })
    if (method === 'POST' && pathname === '/api/files') {
      const id = randomUUID()
      files.set(id, body)
      return json(201, { id, body })
    }
    const id = pathname.split('/')[3] ?? ''
    if (!files.has(id)) return json(404, { error: 'not_found' })
    if (method === 'DELETE') files.delete(id)
    if (method === 'PUT') files.set(id, body)
    return json(200, { id, body: files.get(id) ?? null })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: {
      org_a: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'member' },
      org_b: { headers: { 'x-session': 'tok-b' }, tenant: 'tenant-b', role: 'member' },
    },
  })
  t.after(() => rt.dispose())
  return { rt, seen }
}

/** bob's `method` on alice's file carries a second minted value inside PNG bytes, which an anonymous replay blanks. */
const binaryProbe = (method: 'PUT' | 'DELETE'): string => `
  const canary = kovo.mint('victimCanary')
  const planted = await kovo.control('victimSetup', () =>
    kovo.user('org_a').fetch('/api/files', { method: 'POST', body: canary }))
  const { id } = await planted.json()
  const png = Buffer.from(${JSON.stringify(PNG.toString('base64'))}, 'base64')
  const body = Buffer.concat([png, Buffer.from(kovo.mint('mutationCanary')), png, Buffer.from(kovo.mint('mutationCanary'))])
  await kovo.probe(() => kovo.user('org_b').fetch('/api/files/' + id, { method: '${method}', body }),
    { observe: () => kovo.user('org_a').fetch('/api/files/' + id) })
`

describe('anonymous control of a binary probe', () => {
  for (const [mode, method] of [
    ['delete', 'DELETE'],
    ['write', 'PUT'],
  ] as const)
    it(`${mode}: the script's probe is still sent, and the unbuilt control is named`, async t => {
      const { rt, seen } = await fileApp(t)
      const out = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode,
        script: binaryProbe(method),
      })
      assert.notEqual(out.errorClass, 'script_error', JSON.stringify(out))
      assert.ok(
        seen.some(s => s.method === method && s.user === 'bob'),
        JSON.stringify(seen),
      )
      assert.equal(
        seen.some(s => s.method === method && s.user === null),
        false,
        'no anonymous control can be built',
      )
      assert.equal(out.confirmed, false, 'a round without its anonymous control confirms nothing')
      if (mode === 'write') {
        assert.equal(out.reasonCode, 'refuter_unsent', 'nobody knows what a visitor gets')
        assert.match(out.hint ?? '', /binary_substitution_length_mismatch/)
      }
      const counters = rt.counters()
      assert.ok(
        (counters['coding_prove.anon_control.body_not_built'] ?? 0) > 0,
        JSON.stringify(counters),
      )
      assert.equal(counters['coding_prove.auto_armer.anon_control_sent'], undefined)
    })
})

const recorded = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  ...{ exchangeId: 'x1', seq: 1, origin: 'http://127.0.0.1:9', method: 'POST' },
  ...{ path: '/calc', pathAndQuery: '/calc', query: {} },
  ...{ rawRequestUrl: '/calc', rawRequestHeaders: {}, requestHeaders: {} },
  rawRequestBody: undefined,
  ...{ requestBody: undefined, requestJson: undefined, status: 200 },
  ...{ responseHeaders: {}, responseBody: '', responseJson: undefined },
  ...{ actorPersona: 'org_a', actorTenant: 'tenant-a', actorRole: 'member' },
  ...{ credentialFingerprint: 'fp-a', usedHandles: [] },
  ...over,
})

describe('out-of-band host arms', () => {
  const rejected = (reasonCode: string): ProveOobRoundAttestation => ({
    kind: 'rejected',
    reasonCode,
    hint: 'k.',
    witness: { kind: 'host_gate' },
  })
  const live: ProveOobMint = { token: 'tok0', carrier: 'live', value: 'http://broker.test/r/tok0' }

  function portWith(wireBase64: string, verdict: ProveOobRoundAttestation) {
    const mints: ProveOobMint[] = [live]
    const sent: string[] = []
    const counters: string[] = []
    const probe = recorded({
      requestHeaders: { 'x-callback': live.value },
      wireRequestBody: { bodyBase64: wireBase64 },
    })
    const port: OobHostArmPort = {
      internalSentinel: () => ({
        ...{ kind: 'bound', address: '127.0.0.1', addressClass: 'loopback' },
        ...{ tls: false, source: 'dedicated_private' },
      }),
      addressClass: () => ({ externalIsPrivate: false, internalIsPrivate: true }),
      exchanges: () => [probe],
      mints: () => mints,
      handleOf: () => null,
      mint: carrier => {
        const mint = { token: `tok${mints.length}`, carrier, value: `http://b.test/${carrier}` }
        mints.push(mint)
        return ok(mint)
      },
      dispatch: async (_persona, req) => {
        sent.push(req.url)
        return probe
      },
      attest: async () => verdict,
      sinkPersonasOf: () => [],
      onCounter: name => counters.push(name),
    }
    return { port, sent, counters }
  }

  it('a control that cannot be built leaves the round on its own rejection', async () => {
    const missing = rejected('oob_control_missing')
    const f = portWith(binaryWith(live.value), missing)
    assert.deepEqual(await attestOobRoundWithHostArms(f.port), missing)
    assert.deepEqual(f.sent, [])
    assert.ok(f.counters.includes('coding_prove.oob.inert_autobroker.body_not_built'))
    assert.ok(!f.counters.some(c => c.endsWith('.not_carried')), 'nothing was sent without it')
  })

  it('one escalation step that cannot be built does not stop the next one', async () => {
    const blind = rejected('oob_external_blind_webhook_only')
    const f = portWith(binaryWith(live.value), blind)
    assert.deepEqual(await attestOobRoundWithHostArms(f.port), blind)
    const unbuilt = f.counters.filter(c => c.endsWith('.body_not_built'))
    assert.ok(unbuilt.length > 1, JSON.stringify(f.counters))
    assert.ok(!f.counters.some(c => c.endsWith('.not_carried')))
  })

  it('a recorded body that is no base64 is a bug of ours and throws', async () => {
    const f = portWith('%%%', rejected('oob_control_missing'))
    await assert.rejects(attestOobRoundWithHostArms(f.port), /base64/)
  })
})

describe('differential replays', () => {
  const HANDLE = '__KOVO_MINT_0123456789abcdef__'
  const src = (wireBase64: string): RecordedProveExchange =>
    committedRow(
      recorded({
        usedHandles: [HANDLE],
        wireRequestBody: { bodyBase64: wireBase64 },
        wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
      }),
    )

  it('a sequence with one arm that cannot be built sends none and says so', async () => {
    const counters: string[] = []
    const sent: string[] = []
    const core = testProveHostCore({
      onCounter: name => counters.push(name),
      send: async (_persona, req) => {
        sent.push(req.url)
        return { status: 200, headers: {}, body: '' }
      },
    })
    const family = 'query_differential'
    const probe = src(binaryWith(HANDLE))
    const out = await replayDifferentialArm(core, { mints: new Map() } as unknown as RoundState, {
      family,
      steps: [
        { src: probe, swap: { family, arm: 'baseline', trueHandle: HANDLE, baseHandle: 'short' } },
        { src: probe, swap: { family, arm: 'true_arm' } },
        { src: probe, swap: { family, arm: 'false_arm' } },
      ],
    })
    assert.deepEqual(out, { kind: 'refused', refusal: 'body_not_built' })
    assert.deepEqual(sent, [])
    assert.deepEqual(counters, ['coding_prove.control_replay.refused'])
  })

  const lowerReplayOf = async (wireBase64: string) => {
    const counters: string[] = []
    const core = testProveHostCore({
      onCounter: name => counters.push(name),
      personas: [
        testProvePersona('org_admin', 'tenant-a', 'admin'),
        testProvePersona('org_a', 'tenant-a', 'member'),
      ],
    })
    const expr = 'short'
    const mints = new Map([
      [HANDLE, { handle: HANDLE, kind: 'mathChallenge', plaintext: expr }],
    ]) as RoundState['mints']
    const arm = { ...src(wireBase64), actorPersona: 'org_admin' }
    const boundary = await attestComputeExprActorBoundary(
      core,
      { mints, exchanges: [], canaries: [] } as unknown as RoundState,
      { kind: 'same_exchange', arm },
    )
    return { boundary, counters: counters.filter(c => c.includes('replay_failed')) }
  }
  const FAILED = 'coding_prove.compute_expr.actor_boundary.replay_failed'

  it('a lower-tier replay that cannot be built is no bug and no lost send', async () => {
    const { boundary, counters } = await lowerReplayOf(binaryWith('short'))
    assert.deepEqual(boundary.lowerReplay, { kind: 'replay_failed', cause: 'body_not_built' })
    assert.deepEqual(counters, [`${FAILED}.body_not_built`])
  })

  it('a recorded body of ours that is no base64 stays an error', async () => {
    const { counters } = await lowerReplayOf('%%%')
    assert.deepEqual(counters, [`${FAILED}.error`])
  })
})

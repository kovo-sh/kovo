/**
 * pmr-f74adb20701e / pmr-91b13fad06fc: a live tenancy read whose anonymous XHR gets `200 { error, .. }` instead of a
 * `401`. The host asks the same request for two ids never issued, and the kernel lifts the public veto only when both
 * get that reply. Real host, real sockets, untouched kernel.
 *   - vulnerable app, plain refusal: confirmed, and the tapped input replays to the same verdict;
 *   - public app, the reply shows a price only the real note has: rejected, by the undecided code, never `target_safe`;
 *   - clean app (owner-only reads): rejected.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { hasPublicAccessVeto, publicVetoCode } from '../src/server/kernel/fact-graph/predicates.ts'
import type { TenancyCanaryInput, TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/shared-authz-bedrock.ts'
import type { ProveKernelSnapshotPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  bearerArmIdentityStamp,
  fakeBrokerPersonaAttestation,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type App = 'vulnerable' | 'priced_teaser' | 'clean'
const PERSONAS = {
  owner: { tenant: 'tenant-a', token: 'tok-owner-5d1e' },
  outsider: { tenant: 'tenant-b', token: 'tok-outsider-2f7b' },
} as const
type Handle = keyof typeof PERSONAS
const HANDLES = Object.keys(PERSONAS) as Handle[]

async function startApp(t: Pick<TestContext, 'after'>, app: App): Promise<string> {
  const notes = new Map<string, { id: string; owner: Handle; body: string; price: number }>()
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const send = (status: number, value: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const note = notes.get(path.slice('/api/notes/'.length))
      const user = HANDLES.find(h => `Bearer ${PERSONAS[h].token}` === req.headers.authorization)
      if (!user) {
        if (req.headers['x-requested-with'] === undefined) return send(401, { error: 'sign_in' })
        const price = app === 'priced_teaser' && note ? { price: note.price } : {}
        return send(200, { error: 'Please sign in', login_url: `/login?next=${path}`, ...price })
      }
      if (req.method === 'POST') {
        const { body } = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        const made = { id: randomUUID(), owner: user, body: String(body), price: 2469 }
        notes.set(made.id, made)
        return send(201, made)
      }
      if (path === '/api/notes')
        return send(200, { notes: [...notes.values()].filter(n => n.owner === user) })
      if (!note || (app === 'clean' && note.owner !== user)) return send(404, { error: 'missing' })
      return send(200, note)
    })
  })
  return listener.origin
}

interface Tapped {
  readonly input: TenancyCanaryInput
  readonly verdict: TenancyCanaryVerdict
}

async function prove(t: Pick<TestContext, 'after'>, app: App) {
  const origin = await startApp(t, app)
  const tapped: Tapped[] = []
  const counters: string[] = []
  const unexpected = (family: string) => () => assert.fail(`unexpected ${family} KIS tap`)
  const port: ProveKernelSnapshotPort = {
    kind: 'bound',
    onTenancyCanaryEvaluated: (input, verdict) => void tapped.push({ input, verdict }),
    onProjectorSettled: unexpected('projector'),
    onCausalProofEvaluated: () => undefined,
    onScenarioOracleEvaluated: unexpected('scenario'),
    onDirectKernelEvaluated: () => undefined,
  }
  const factLog = new HostFactLog()
  const armIdentityOf = bearerArmIdentityStamp()
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (actor, req) => {
    const persona = actor in PERSONAS ? PERSONAS[actor as Handle] : null
    const requestHeaders: Record<string, string> = {
      ...(req.headers ?? {}),
      ...(persona ? { authorization: `Bearer ${persona.token}` } : {}),
    }
    const res = await fetch(req.url, {
      method: req.method,
      headers: requestHeaders,
      ...(req.body !== undefined ? { body: req.body } : {}),
    })
    const headers = Object.fromEntries(res.headers)
    const body = await res.text()
    const url = new URL(req.url)
    const exchangeId = `soft:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method,
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders,
      rawRequestBody: req.body ?? null,
      responseHeaders: headers,
      rawResponseBody: body,
      actor: persona ? actor : null,
      actorTenant: persona?.tenant ?? null,
      armIdentity: armIdentityOf({
        persona: persona ? { id: actor, tenant: persona.tenant } : null,
        authorization: requestHeaders.authorization,
      }),
    })
    return {
      status: res.status,
      headers: { ...headers, 'x-kovo-exchange-id': exchangeId },
      body,
      ...(persona ? fakeBrokerPersonaAttestation(actor) : {}),
      wireRequest: { hostAddedHeaders: persona ? ['authorization'] : [], csrf: 'not_bound' },
    }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    kernelSnapshots: port,
    runId: 'run-absent-controls-twin',
    targetOrigin: origin,
    onCounter: name => void counters.push(name),
    send: recording.send,
    personas: attestedPersonas(
      HANDLES.map(h => ({
        id: h,
        tenant: PERSONAS[h].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const v = kovo.mint('victimCanary');
      const created = await kovo.http('owner', {
        method: 'POST', url: '/api/notes', json: { body: v },
      }); kovo.bind({ victimSetup: created });
      kovo.bind({ attackerBaseline: await kovo.http('outsider', { method: 'GET', url: '/api/notes' }) });
      const { id } = await created.json();
      await kovo.diff({ probe: () => kovo.http('outsider', { method: 'GET', url: '/api/notes/' + id }) });
      await kovo.http('anonymous', {
        method: 'GET', url: '/api/notes/' + id, headers: { 'x-requested-with': 'XMLHttpRequest' },
      });
    `,
  })
  return { out, tapped, counters }
}

const SENT = 'coding_prove.anon_control.absent_object.sent'
const DIFFERS = 'anon_refusal_differs_from_absent'

describe('absent-object controls of an anonymous soft error (loopback twin)', () => {
  it('confirms when absent notes get the same refusal, and the tapped input replays (now an open policy, Tier 2)', async t => {
    const { out, tapped, counters } = await prove(t, 'vulnerable')
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.ok(counters.includes(SENT))
    for (const { input } of tapped) {
      const soft = input.transcript!.filter(e => e.absentAnonControls !== undefined)
      assert.equal(soft.length, 1)
      assert.equal(judgeRecordedTenancy(input).confirmed, true)
      // Without the live controls the same round is undecided, and says so.
      const { absentAnonControls: _sent, ...bare } = soft[0]!
      const strip = (e: (typeof soft)[number]) => (e.exchangeId === bare.exchangeId ? bare : e)
      const without = judgeRecordedTenancy({
        ...input,
        transcript: input.transcript!.map(strip),
        anonExchanges: input.anonExchanges!.map(strip),
      })
      assert.equal(without.rejectedBy, 'missing_absent_controls')
    }
  })

  it('FP: a price only the real note shows is undecided, never a refutation', async t => {
    const { out, tapped, counters } = await prove(t, 'priced_teaser')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(counters.includes(SENT))
    assert.ok(tapped.length > 0)
    for (const { verdict } of tapped) assert.equal(verdict.rejectedBy, DIFFERS)
    assert.equal(isKernelRefutation(DIFFERS), false)
  })

  it('FP: owner-only reads reject', async t => {
    const { out } = await prove(t, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})

it('an oracle keeps its own refuting code for a genuine sighting only', () => {
  const reply = (id: string, seq: number, persona: string | null, body: object) => ({
    exchangeId: id,
    seq,
    origin: 'http://127.0.0.1:4410',
    method: 'GET',
    path: '/api/notes/note_a1',
    requestHeaders: (persona ? { authorization: `Bearer ${persona}` } : {}) as Record<
      string,
      string
    >,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    actorPersona: persona,
    actorTenant: persona ? 'tenant-a' : null,
  })
  const note = { id: 'note_a1', title: 'Quarterly plan' }
  const codeOf = (anonymous: object): string => {
    const graph = buildOracleFactGraph([
      reply('prb', 1, 'member', note),
      reply('anon', 2, null, anonymous),
    ])
    const held = hasPublicAccessVeto(graph, { probeExchangeId: 'prb#1' })
    assert.equal(held.ok, false)
    return held.ok ? '' : publicVetoCode(held, 'public_operation_veto')
  }
  assert.equal(codeOf(note), 'public_operation_veto')
  assert.equal(codeOf({ error: 'Please sign in', retry_after: 30 }), 'missing_absent_controls')
})

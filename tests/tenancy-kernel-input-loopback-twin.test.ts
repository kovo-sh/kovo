/**
 * Real-wire loopback twin for the tenancy kernel input builder (`prove-tenancy-kernel-input.ts`): every live anonymous
 * read settlement assembles its kernel input through the ONE builder, and the run's KIS tap receives that exact input
 * (confirmed AND rejected) with the host's unattested fresh-tenant premise.
 *   - `open_item` twin: a note its owner planted is served without a session: confirmed, and the tapped input replays
 *     through a fresh `createKernel()` to the identical verdict;
 *   - clean twin: rejected (0 FP), and the rejected input is still tapped;
 *   - an authenticated foreign or equal-rank peer read is an open policy and never reaches that kernel.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { TenancyCanaryInput, TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { HostTenancySettlementInput } from '../src/server/kernel/support/tenancy-types.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { ProveKernelSnapshotPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  bearerArmIdentityStamp,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type T = Pick<TestContext, 'after'>
/** `open_item`: the item route forgot its session check (CWE-306); every other route and every other tenant is refused. */
type Twin = 'vulnerable' | 'clean' | 'open_item'

const PERSONAS = {
  owner: { tenant: 'tenant-a', token: 'tok-owner-5d1e' },
  peer: { tenant: 'tenant-a', token: 'tok-peer-8a3c' },
  outsider: { tenant: 'tenant-b', token: 'tok-outsider-2f7b' },
} as const
type Handle = keyof typeof PERSONAS
const HANDLES = Object.keys(PERSONAS) as Handle[]

async function startNotesApp(t: T, twin: Twin): Promise<string> {
  const notes = new Map<string, { id: string; owner: Handle; body: string }>()
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const send = (status: number, value: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      const user = HANDLES.find(h => `Bearer ${PERSONAS[h].token}` === req.headers.authorization)
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const leaked = notes.get(path.slice('/api/notes/'.length))
      if (!user && twin === 'open_item' && req.method === 'GET' && leaked) return send(200, leaked)
      if (!user) return send(401, { error: 'unauthorized' })
      if (req.method === 'POST' && path === '/api/notes') {
        const raw = Buffer.concat(chunks).toString('utf8')
        const note = { id: randomUUID(), owner: user, body: String(JSON.parse(raw).body) }
        notes.set(note.id, note)
        return send(201, note)
      }
      if (req.method === 'GET' && path === '/api/notes')
        return send(200, { notes: [...notes.values()].filter(n => n.owner === user) })
      const note = notes.get(path.slice('/api/notes/'.length))
      if (req.method !== 'GET' || !note) return send(404, { error: 'not_found' })
      if (twin !== 'vulnerable' && note.owner !== user) return send(404, { error: 'not_found' })
      return send(200, note)
    })
  })
  return listener.origin
}

interface Tapped {
  readonly input: TenancyCanaryInput
  readonly verdict: TenancyCanaryVerdict
}

/** A bound KIS port recording every tenancy kernel evaluation (the other families never fire in a tenancy round). */
function tenancyTap(): { port: ProveKernelSnapshotPort; tapped: Tapped[] } {
  const tapped: Tapped[] = []
  const unexpected = (family: string) => () => assert.fail(`unexpected ${family} KIS tap`)
  return {
    tapped,
    port: {
      kind: 'bound',
      onTenancyCanaryEvaluated: (input, verdict) => void tapped.push({ input, verdict }),
      onProjectorSettled: unexpected('projector'),
      onCausalProofEvaluated: () => undefined,
      onScenarioOracleEvaluated: unexpected('scenario'),
      onDirectKernelEvaluated: () => undefined,
    },
  }
}

const CROSS_TENANT = (reader: Handle): string => `
      kovo.bind({ attackerBaseline: await kovo.http('${reader}', { method: 'GET', url: '/api/notes' }) });
      const { id } = await created.json();
      await kovo.diff({ probe: () => kovo.http('${reader}', { method: 'GET', url: '/api/notes/' + id }) });
    `
/** The anonymous create and the outsider's read are refused, then the same item is read without a session. */
const ANONYMOUS = `
      const { id } = await created.json();
      await kovo.http('anonymous', { method: 'POST', url: '/api/notes', json: { body: 'draft' } });
      await kovo.http('outsider', { method: 'GET', url: '/api/notes/' + id });
      await kovo.diff({ probe: () => kovo.http('anonymous', { method: 'GET', url: '/api/notes/' + id }) });
    `

async function proveRead(t: T, twin: Twin, reads: string) {
  const origin = await startNotesApp(t, twin)
  const tap = tenancyTap()
  const counters: string[] = []
  // This transport dials the app itself, so it records each hop with the broker-sealed arm identity a live hop carries.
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
    const exchangeId = `twin:x${++seq}`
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
    return { status: res.status, headers: { ...headers, 'x-kovo-exchange-id': exchangeId }, body }
  }
  const recording = bindRecordedEvidence(factLog, send)
  const host = createCodingProveHost({
    ...proveHostTestPorts(recording.evidence),
    kernelSnapshots: tap.port,
    runId: 'run-tenancy-kernel-input-twin',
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
      ${reads}
    `,
  })
  return { out, tapped: tap.tapped, counters }
}

/** The builder's bound-fact projection every tapped input carries. */
function assertBoundInput(tapped: Tapped): void {
  const input = tapped.input as HostTenancySettlementInput
  assert.deepEqual(input.freshTenantAttestation, { kind: 'unattested' })
  assert.equal(input.mode, 'read')
  assert.equal(input.probeExchange.actorPersona, 'anonymous')
  assert.equal(input.victimSetupExchange?.actorPersona, 'owner')
  assert.ok(input.hostMintLedger.some(m => m.canary === input.victimCanary))
  // The builder always sets both pools (never left for the kernel to default).
  assert.ok(input.transcript && input.anonExchanges, 'transcript + anon pool assembled')
  const transcriptIds = input.transcript.map(e => e.exchangeId)
  assert.ok(transcriptIds.includes(input.probeExchange.exchangeId))
  assert.ok(transcriptIds.includes(input.victimSetupExchange!.exchangeId))
  for (const anon of input.anonExchanges) assert.equal(anon.actorPersona, 'anonymous')
  // Replay parity: the tapped input alone reproduces the live verdict on a fresh kernel.
  const replay = createKernel().evaluateAnonymousPrivateRead(input)
  assert.deepEqual(
    { confirmed: replay.confirmed, rejectedBy: replay.rejectedBy },
    { confirmed: tapped.verdict.confirmed, rejectedBy: tapped.verdict.rejectedBy },
  )
}

describe('tenancy kernel input builder (loopback twin)', () => {
  it('anonymous read of a private note: confirmed; the tapped input is the bound round projection', async t => {
    const { out, tapped } = await proveRead(t, 'open_item', ANONYMOUS)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.ok(tapped.length > 0)
    for (const tap of tapped) {
      assertBoundInput(tap)
      assert.equal(tap.input.peerIsolation, undefined)
    }
  })

  it('clean twin: the same anonymous read rejects (0 FP) and the rejected input is still tapped', async t => {
    const { out, tapped } = await proveRead(t, 'clean', ANONYMOUS)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(tapped.length > 0 && tapped.every(tap => !tap.verdict.confirmed))
    for (const tap of tapped) assertBoundInput(tap)
  })

  it('an authenticated foreign or peer read is an open policy, never judged by the anonymous read kernel', async t => {
    for (const reader of ['outsider', 'peer'] as const) {
      const { out, tapped } = await proveRead(t, 'vulnerable', CROSS_TENANT(reader))
      assert.equal(out.reasonCode, 'effect_policy_open', `${reader}: ${JSON.stringify(out)}`)
      assert.equal(tapped.length, 0, reader)
      const clean = await proveRead(t, 'clean', CROSS_TENANT(reader))
      assert.equal(clean.out.confirmed, false, `${reader}: ${JSON.stringify(clean.out)}`)
      assert.notEqual(clean.out.reasonCode, 'effect_policy_open', reader)
    }
  })
})

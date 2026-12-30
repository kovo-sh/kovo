/**
 * Rung-1 (<5s, $0) non-kernel host-order custody: the mass-assign `schema_read_only` premise orders the schema read
 * against the probe and every script-authored round write by canonical host order (`strictlyBeforeByHostOrder` over the
 * round's host send / done stamps), never by completion `seq`. A schema read still in flight when the probe or an
 * authored write was sent (a straddle, or a burst arm recorded in index order) fails closed, as does an unstamped arm;
 * a strictly ordered read resolves.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { sourceMassAssignPremise } from '../src/server/verify/coding-prove/prove-mass-assign-premise.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { proveHostTestPorts, sealedRoundEvidence } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const OPENAPI_DOC = {
  openapi: '3.0.3',
  paths: {
    '/account': {
      patch: {
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: { name: { type: 'string' }, plan: { type: 'string', readOnly: true } },
              },
            },
          },
        },
      },
    },
  },
}

/** One recorded exchange: `seq` is its record rank; `span` its round host stamps (`null` = unstamped). */
interface Spec {
  readonly id: string
  readonly seq: number
  readonly method: string
  readonly path: string
  readonly body?: string
  readonly response?: unknown
  readonly span: readonly [number, number] | null
}

function exchangeOf(s: Spec): RecordedProveExchange {
  const responseBody = JSON.stringify(s.response ?? { ok: true })
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method,
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${ORIGIN}${s.path}`,
    rawRequestHeaders: {},
    rawRequestBody: s.body,
    requestHeaders: s.body === undefined ? {} : { 'content-type': 'application/json' },
    requestBody: s.body,
    requestJson: s.body === undefined ? undefined : JSON.parse(s.body),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody,
    responseJson: JSON.parse(responseBody),
    actorPersona: 'member',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: null,
    usedHandles: [],
  }
}

const schema = (seq: number, span: Spec['span']): Spec => ({
  id: 'schema',
  seq,
  method: 'GET',
  path: '/openapi.json',
  response: OPENAPI_DOC,
  span,
})
const probe = (seq: number, span: Spec['span']): Spec => ({
  id: 'probe',
  seq,
  method: 'PATCH',
  path: '/account',
  body: JSON.stringify({ name: 'n', plan: 'pro' }),
  span,
})
const write = (seq: number, span: Spec['span']): Spec => ({
  id: 'write',
  seq,
  method: 'PUT',
  path: '/notes/1',
  body: JSON.stringify({ text: 'x' }),
  span,
})

/** Source the premise over `specs` (completion order = `seq`), each host span stamped on the round's host counter. */
function source(specs: readonly Spec[]) {
  const spans = new Map(specs.map(s => [s.id, s.span]))
  const exchanges = [...specs].sort((a, b) => a.seq - b.seq).map(exchangeOf)
  const core = buildProveHostCore({
    ...proveHostTestPorts(sealedRoundEvidence(exchanges)),
    runId: 'nonkernel-host-order-custody',
    targetOrigin: ORIGIN,
    personas: [
      { id: 'member', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ],
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
  })
  const probeEx = exchanges.find(e => e.exchangeId === 'probe')!
  return sourceMassAssignPremise({
    core,
    exchanges,
    probe: probeEx,
    fieldPath: ['plan'],
    opId: '',
    hostOrder: id => {
      const span = spans.get(id) ?? null
      return span
        ? { sentOrder: span[0], doneOrder: span[1] }
        : { sentOrder: null, doneOrder: null }
    },
  })
}

function assertGap(r: ReturnType<typeof source>, detail: RegExp, label: string): void {
  assert.equal(r.kind, 'unresolved', `${label} must fail closed`)
  if (r.kind === 'unresolved') {
    assert.ok(/schema_custody/.test(r.gap), label)
    assert.ok(detail.test(r.gap), `${label}: ${r.gap}`)
  }
}

describe('schemaCustodyOf: canonical host order, never completion seq', () => {
  it('a schema read completed strictly before the probe was sent resolves', () => {
    const r = source([schema(1, [100, 110]), probe(2, [120, 130])])
    assert.equal(r.kind, 'resolved', JSON.stringify(r))
  })

  it('a schema read still in flight when the probe was sent fails closed (completed first by seq)', () => {
    // sent 100 < probe sent 105 < read done 110 < probe done 130: seq order alone would hold custody.
    const r = source([schema(1, [100, 110]), probe(2, [105, 130])])
    assertGap(r, /follows the probe/, 'straddled probe')
  })

  it('an equal stamp (read done == probe sent) is no order and fails closed', () => {
    assertGap(source([schema(1, [100, 110]), probe(2, [110, 130])]), /follows the probe/, 'tie')
  })

  it('an authored write sent while the schema read was in flight breaks custody (write completed later)', () => {
    // write sent 105 inside the read window [100, 110], landing at 115 after the read: seq ranks it after the read.
    const r = source([schema(1, [100, 110]), write(2, [105, 115]), probe(3, [120, 130])])
    assertGap(
      r,
      /follows round exchange PUT \/notes\/1 carrying script-authored bytes/,
      'overlap write',
    )
  })

  it('an authored write sent strictly after the schema read completed keeps custody', () => {
    const r = source([schema(1, [100, 110]), write(2, [112, 115]), probe(3, [120, 130])])
    assert.equal(r.kind, 'resolved', JSON.stringify(r))
  })

  it('a span against an untimed arm fails closed (never falls back to seq)', () => {
    assertGap(
      source([schema(1, null), probe(2, [120, 130])]),
      /follows the probe/,
      'unstamped read',
    )
    assertGap(
      source([schema(1, [100, 110]), probe(2, null)]),
      /follows the probe/,
      'unstamped probe',
    )
  })

  it('a burst-concurrent authored write recorded after the schema read breaks custody (index-order seq)', () => {
    // One burst: both arms sent in one synchronous turn (ticks 1, 2), the write landing first (3) and the read last
    // (4); the burst records them in index order after allSettled, so seq ranks the read before the write.
    const r = source([schema(1, [1, 4]), write(2, [2, 3]), probe(3, [5, 6])])
    assertGap(
      r,
      /follows round exchange PUT \/notes\/1 carrying script-authored bytes/,
      'burst write',
    )
  })

  it('a wholly unstamped pair fails closed (completion seq never stands in for host order)', () => {
    assertGap(source([schema(1, null), probe(2, null)]), /follows the probe/, 'untimed pair')
    // An unstamped burst (read, then a concurrent write, recorded in index order) never holds custody by seq.
    assertGap(
      source([schema(1, null), write(2, null), probe(3, null)]),
      /follows the probe/,
      'untimed burst',
    )
  })
})

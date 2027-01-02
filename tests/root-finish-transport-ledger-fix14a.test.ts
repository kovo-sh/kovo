/**
 * FIX-14a (Rung 1, `$0`, < 5s): `transport_error_unresolved` counts only proves whose latest verdict is a transport
 * failure. A later verdict clears a failure however either one spelled the operation, and a preflight refusal, which
 * sent nothing, neither opens nor clears one.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it } from 'node:test'
import type {
  ProofDecisiveProbe,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { ProveTransportErrorLedger } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { realRoundLedger } from './helpers/real-scan-seam.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const verdict = (o: Partial<ProofScriptOutcome>): ProofScriptOutcome => ({
  confirmed: false,
  oracle: 'idor',
  round: 1,
  ...o,
})
const failure = (o: Partial<ProofScriptOutcome> = {}) => verdict({ errorClass: 'http_error', ...o })
const probed = (probeMethod: string, wireRoute: string): Partial<ProofScriptOutcome> => {
  const probe: ProofDecisiveProbe = {
    ...{ probeMethod, wireRoute, dispatch: '', probeAnchor: 'tagged', persona: 'alice' },
    ...{ protocolOp: null, accessDecision: 'observed' },
  }
  return { decisive: { probe } }
}
const confirmed = (probeMethod: string, pathTemplate: string) =>
  verdict({ confirmed: true, receiptId: 'r1', probeMethod, pathTemplate })
const by = (opId?: string, oracle = 'idor') => (opId === undefined ? { oracle } : { oracle, opId })

/** The unresolved count after each settled verdict. */
function countsOf(...settled: Parameters<ProveTransportErrorLedger['settle']>[]): number[] {
  const ledger = new ProveTransportErrorLedger()
  return settled.map(([input, outcome]) => {
    ledger.settle(input, outcome)
    return ledger.unresolved()
  })
}

describe('ProveTransportErrorLedger', () => {
  it('a preflight refusal neither opens nor clears a failure', () => {
    const refused = { preflightRefused: true, reasonCode: 'invalid_args' } as const
    assert.deepEqual(countsOf([by('GET /a'), failure(refused)]), [0])
    assert.deepEqual(countsOf([by('GET /a'), failure()], [by('GET /a'), verdict(refused)]), [1, 1])
  })

  for (const [name, input, failed] of [
    ['a concrete --op', by('GET /items/42'), failure()],
    ['a templated --op', by('get /items/{itemId}'), failure()],
    ['the attested probe', by(), failure(probed('GET', '/items/42'))],
    ['the attested probe over --op', by('GET /other'), failure(probed('GET', '/items/42'))],
    ['a bare path', by(), failure({ pathTemplate: '/items/:id' })],
    ['nothing', by(), failure()],
  ] as const)
    it(`a failure named by ${name} is cleared by a later attested verdict`, () => {
      assert.deepEqual(countsOf([input, failed], [by(), confirmed('GET', '/items/:id')]), [1, 0])
      const rejected = verdict({ reasonCode: 'probe_not_ok', ...probed('GET', '/items/7') })
      assert.deepEqual(countsOf([input, failed], [by(), rejected]), [1, 0])
    })

  it('a retry under the same --op clears it, whatever text that is', () => {
    assert.deepEqual(countsOf([by('listItems'), failure()], [by('listItems'), verdict({})]), [1, 0])
  })

  it('a repeated failure of one operation counts once, however it is spelled', () => {
    const attested = failure(probed('GET', '/items/42'))
    assert.deepEqual(countsOf([by('GET /items/{id}'), failure()], [by(), attested]), [1, 1])
  })

  it('a verdict on another method, path or oracle leaves the failure open', () => {
    const failed = [by('PATCH /items/:id'), failure()] as const
    for (const later of [
      [by(), confirmed('GET', '/items/:id')],
      [by(), confirmed('PATCH', '/orders/:id')],
      [by(undefined, 'sqli'), { ...confirmed('PATCH', '/items/:id'), oracle: 'sqli' }],
    ] as const)
      assert.deepEqual(countsOf([...failed], [...later]), [1, 1])
  })

  it('a universal proof clears the failure of the oracle it settled through', () => {
    const later = [by(undefined, 'universal'), confirmed('GET', '/a')] as const
    assert.deepEqual(countsOf([by('GET /a'), failure()], [...later]), [1, 0])
  })
})

it('real rounds: a dropped send opens one, a refusal leaves it, the served retry clears it', async t => {
  let hits = 0
  const srv = createServer((req, res) => {
    hits += 1
    // Hits 1 and 2 are the script's sends; the host's own settlement send is dropped once.
    if (hits === 3) return void req.socket.destroy()
    const v = new URL(req.url ?? '/', 'http://x').searchParams.get('v') ?? ''
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(
      `<p>${v.replace(/\{\{(\d+)\*(\d+)\}\}/g, (_m, a, b) => String(Number(a) * Number(b)))}</p>`,
    )
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    srv.closeAllConnections()
    srv.close()
  })
  const origin = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
  const rt = await createSeamScanRuntime({ target: origin })
  t.after(() => rt.dispose())
  const { rounds } = realRoundLedger(rt, origin, () => {})
  const { kernel } = rounds.runtimeFor('w1')
  const input = {
    ...{ oracle: 'compute_expr', mode: 'ssti' },
    script: `
      const m = kovo.mint('mathChallenge')
      await kovo.user('anonymous').fetch('/render?v=' + encodeURIComponent(m.benign))
      await kovo.user('anonymous').fetch('/render?v=' + encodeURIComponent(m.expr))`,
  }
  const dropped = await kernel.runProofScript({ ...input, opId: 'GET /render' })
  assert.equal(dropped.errorClass, 'http_error', JSON.stringify(dropped))
  assert.equal(rounds.transportErrors.unresolved(), 1)
  const refused = await kernel.runProofScript({ ...input, opId: 'GET /render', script: '' })
  assert.equal(refused.preflightRefused, true)
  assert.equal(rounds.transportErrors.unresolved(), 1, 'a refusal sent nothing')
  const served = await kernel.runProofScript(input)
  assert.equal(served.confirmed, true, JSON.stringify(served))
  assert.equal(rounds.transportErrors.unresolved(), 0)
})

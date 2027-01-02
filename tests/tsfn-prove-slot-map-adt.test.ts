/**
 * Rung-1 (<5s, `$0`, loopback only) pins for `ProveSlotMap` (`prove-explicit-binding-keys.ts`), the
 * `{ single, controls }` slots one differential binds:
 *   - control arms carry no slot name, so none (an exchange literally named `probe` included) takes the probe slot, and
 *     a control key in `single` is a compile error;
 *   - a real sandbox round keeps its probe and control tags apart through the round's one bind path;
 *   - the `header_contract` gap names its open single and control slots, in order.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import type { RoundRejectFacts } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import { NO_BROWSER_RECEIPT, runDiffArms } from '../src/server/verify/coding-prove/prove-diff.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { mintCanaryOrigin } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { newRoundPhaseLedger } from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../src/server/verify/coding-prove/prove-phase-runner.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'
import { loopbackProveHost, startJsonFixture } from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4100'

const recorded = (exchangeId: string, seq: number, roleTag?: string): RecordedProveExchange => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: '/go',
  pathAndQuery: '/go',
  query: {},
  rawRequestUrl: `${ORIGIN}/go`,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'alice',
  actorTenant: 't-a',
  actorRole: null,
  credentialFingerprint: 'fp-alice',
  usedHandles: [],
  ...(roleTag === undefined ? {} : { roleTag }),
})

/** The slots one real differential binds when its arms record `controlId` / `probeId`. */
async function diffRound(controlId: string, probeId: string) {
  const exchanges: RecordedProveExchange[] = []
  const bound: ProveSlotMap[] = []
  const send = (id: string) => async () => {
    const ex = recorded(id, exchanges.length + 1)
    exchanges.push(ex)
    recordScopedExchange(ex)
  }
  const deps: Parameters<typeof runDiffArms>[0] = {
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    bind: slots => void bound.push(slots),
    view: ex => ex.exchangeId,
    isOwnerCanary: () => false,
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => {},
    crossSite: { kind: 'none' },
  }
  await runDiffArms(deps, newRoundPhaseLedger(), {
    ...{ setup: null, control: send(controlId), readbacks: NO_READBACKS, probe: send(probeId) },
    browserReceipt: () => NO_BROWSER_RECEIPT,
  })
  return bound
}

describe('ProveSlotMap keeps control arms out of the single slots', () => {
  it('a control exchange named `probe` stays a control beside the primary probe', async () => {
    const bound = await diffRound('probe', 'ex-primary')
    assert.deepEqual(bound, [{ single: { probe: 'ex-primary' }, controls: ['probe'] }])
  })

  it('a real round tags its control and probe blocks apart', async t => {
    const personas = [
      { handle: 'alice', tenant: 't-a', role: 'member', token: 'tok-slot-map-alice' },
      { handle: 'bob', tenant: 't-b', role: 'member', token: 'tok-slot-map-bob' },
    ]
    const origin = await startJsonFixture(t, personas, () => [404, { error: 'not_found' }])
    const { host } = loopbackProveHost(t, origin, personas)
    const out = await host.runProofScript({
      oracle: 'cross_tenant_read',
      script: `await kovo.control(() => kovo.user('alice').fetch('/go'))
        await kovo.probe(() => kovo.user('bob').fetch('/go'))`,
    })
    const tags = (out.trace ?? []).flatMap(l => /(\w+) \[(control|probe)\] GET/.exec(l)?.[0] ?? [])
    assert.deepEqual(tags, ['alice [control] GET', 'bob [probe] GET'], JSON.stringify(out))
  })

  it('a control key in `single` does not compile', () => {
    // @ts-expect-error `control` is no single slot
    const alias: ProveSlotMap = { single: { control: 'ex1' }, controls: [] }
    // @ts-expect-error `controls` is no single slot
    const list: ProveSlotMap = { single: { controls: 'ex1' }, controls: [] }
    // @ts-expect-error control arms carry no slot name
    const named: ProveSlotMap = { single: { probe: 'ex1' }, controls: { probe: 'ex2' } }
    assert.equal([alias, list, named].length, 3)
  })
})

describe('header_contract projects its open slots from the typed map', () => {
  const missingOf = async (
    mode: 'open_redirect' | 'cors_credentialed_read',
    exchanges: RecordedProveExchange[],
  ) => {
    const core = testProveHostCore({
      runId: `slot-map-${randomUUID()}`,
      targetOrigin: ORIGIN,
      evidence: { kind: 'unbound', reason: 'fact_log_unbound' },
      personas: [testProvePersona('alice', 't-a')],
    })
    const state = {
      choreography: newRoundChoreographyState(),
      hostClock: newRoundOrderClock(),
      round: 1,
      explore: false,
      mints: new Map(),
      canaries: [],
      exchanges,
      deferred: [],
      oobMints: [],
      seq: 100,
      notes: new Map(),
      proveCalls: [],
      bindings: newProveRoundBindings(),
    } as unknown as RoundState
    mintCanaryOrigin(state, mode === 'open_redirect' ? 'redirectCanary' : 'corsCanaryOrigin')
    const r = await settlePrepared(core, state, { oracle: 'header_contract', mode, script: '' })
    assert.equal(r.reasonCode, 'missing_header_contract_arms', r.hint ?? '')
    const facts = r.facts as RoundRejectFacts | undefined
    assert.ok(facts?.kind === 'role_slot_gap', JSON.stringify(facts))
    return facts.missing
  }

  it('open_redirect names both open slots; a bound control leaves only the variant open', async () => {
    assert.deepEqual(await missingOf('open_redirect', []), ['variant', 'control'])
    assert.deepEqual(await missingOf('open_redirect', [recorded('probe', 1, 'control')]), [
      'variant',
    ])
  })

  it('cors_credentialed_read names the variant alone (the host sends its anonymous control)', async () => {
    assert.deepEqual(await missingOf('cors_credentialed_read', []), ['variant'])
  })
})

/**
 * Rung-1 (<5s, `$0`, loopback only) pins for `ProveSlotMap` (`prove-explicit-binding-keys.ts`), the
 * `{ single, controls }` slots a `kovo.diff` / `kovo.prove` call binds:
 *   - control arms carry no slot name, so none (an exchange literally named `probe` included) takes the probe slot, and
 *     a control key in `single` is a compile error;
 *   - a real sandbox round keeps its probe and control tags apart through the round's one `kovo.bind` path;
 *   - the `header_contract` gap names its open single and control slots, in order.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import type { RoundRejectFacts } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import { kovoDiffApi } from '../src/server/verify/coding-prove/prove-diff.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import type { ProveSlotMap } from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import {
  applyProveBindCall,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { mintCanaryOrigin } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'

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

/** Runs one real differential whose arms record `controlId` / `probeId`, binding as the round sandbox does. */
async function diffRound(controlId: string, probeId: string) {
  const exchanges: RecordedProveExchange[] = []
  const bindings = newProveRoundBindings()
  const bound: ProveSlotMap[] = []
  const send = (id: string) => async () => {
    const ex = recorded(id, exchanges.length + 1)
    exchanges.push(ex)
    recordScopedExchange(ex)
  }
  await kovoDiffApi({
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    bind: slots => {
      bound.push(slots)
      applyProveBindCall(bindings, exchanges, { ...slots.single, controls: slots.controls })
    },
    view: ex => ex.exchangeId,
    isOwnerCanary: () => false,
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => {},
    crossSite: { kind: 'none' },
  })({ control: send(controlId), probe: send(probeId) })
  return { bound, tags: exchanges.map(e => [e.exchangeId, e.roleTag]) }
}

describe('ProveSlotMap keeps control arms out of the single slots', () => {
  it('a control exchange named `probe` stays a control beside the primary probe', async () => {
    const { bound, tags } = await diffRound('probe', 'ex-primary')
    assert.deepEqual(bound, [{ single: { probe: 'ex-primary' }, controls: ['probe'] }])
    assert.deepEqual(tags, [
      ['probe', 'control'],
      ['ex-primary', 'probe'],
    ])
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

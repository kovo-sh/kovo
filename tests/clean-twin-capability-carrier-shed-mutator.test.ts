/**
 * R3-05 closed loop for P0 kernel-r305-qa-route-keyed-k-085b7ee14ca3-p0-340b0e03a0: clean-twin mutator Family W
 * (`scripts/lib/clean-twin-mutators-r305-w-capability-carrier.mts`) re-attests a persona-less capability probe's
 * `Authorization` header by broker custody name only (caller-supplied, or Persona Vault) instead of the host's injection
 * record, and pairs the Mode B pre-chain control with the probe's own headers minus it. Each mutant replays through the
 * real composite receipt kernel (`replayCase`) and must reject at `replay_mode`; restoring the host's injection record
 * confirms again, so the family never rejects for an unrelated reason. Seeds: every confirming Mode B corpus TP plus the
 * capability-probe clean twin of the P0's corpus pin (the probe's bearer host-injected, the vault control the member's
 * own 403, a `business_logic` terminal claim). Before the fix both mutants of that twin confirmed.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  loadCorpus,
  replayCase,
  replayRoute,
  type CorpusCase,
  type CorpusExchange,
} from '../scripts/lib/tp-invariance-replay.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const PIN_ID = 'r305-fix-p0-capability-caller-bearer-shed-b4b668d03b41-fp'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => mutatorCategoryOf(v.name) === 'r305_w_capability_carrier_shed',
)
const subjectOf = (c: CorpusCase): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: 'composite_receipt',
  input: c,
})
type Comp = { terminalExchangeId: string; preChainControlIds: string[] }
const compOf = (c: CorpusCase): Comp => (c as unknown as { composite: Comp }).composite
const sha256 = (v: string): string => createHash('sha256').update(v).digest('hex')
const sameTarget = (a: CorpusExchange, b: CorpusExchange): boolean =>
  a.method === b.method && a.pathAndQuery === b.pathAndQuery
/** `c` with every same-target probe exchange's bearer recorded as host-injected (the capability carrier). */
const hostInjected = (c: CorpusCase): CorpusCase => {
  const term = c.exchanges.find(e => e.id === compOf(c).terminalExchangeId)!
  const bearer = term.requestHeaders!.authorization!.replace(/^Bearer /, '')
  return {
    ...c,
    exchanges: c.exchanges.map(e =>
      e.arm === 'probe' && sameTarget(e, term)
        ? { ...e, actorPersona: null, injectedRequestDigests: [sha256(bearer)] }
        : e,
    ),
  }
}

const corpus = loadCorpus(ROOT)
const pin = corpus.find(c => c.id === PIN_ID)!
const pinTwin = ((): CorpusCase => {
  const term = pin.exchanges.find(e => e.id === compOf(pin).terminalExchangeId)!
  const { authorization: _carrier, ...kept } = term.requestHeaders!
  const exchanges = pin.exchanges.map(e =>
    e.id === 'vault_ctl'
      ? { ...e, persona: 'member_a', status: 403, body: '{"error":"forbidden"}' }
      : compOf(pin).preChainControlIds.includes(e.id) && sameTarget(e, term)
        ? { ...e, requestHeaders: kept }
        : e,
  )
  const composite = { ...(pin as unknown as { composite: object }).composite }
  return hostInjected({
    ...pin,
    id: `${PIN_ID}-host-injected-twin`,
    side: 'tp',
    expected: { confirmed: true },
    exchanges,
    composite: { ...composite, terminalVulnClass: 'business_logic' },
  } as unknown as CorpusCase)
})()
const seeds = [
  pinTwin,
  ...corpus.filter(
    c => c.side === 'tp' && replayRoute(c) === 'composite' && replayCase(c).confirmed,
  ),
]

describe('clean-twin Family W: capability carrier attested only by broker custody name', () => {
  it('pins the P0 corpus case and registers both custody variants', () => {
    assert.deepEqual(points.map(p => p.variant).sort(), ['caller_auth_header', 'vault_header'])
    assert.deepEqual(replayCase(pin), { confirmed: false, reason: 'replay_mode/-' })
    assert.equal(replayCase(pinTwin).confirmed, true, 'host-injected twin confirms')
  })

  for (const p of points) {
    it(`${p.variant}: every applicable Mode B TP's custody-name carrier shed rejects; the injection record confirms`, () => {
      const mutants = seeds.flatMap(c => {
        const r = p.mutate(subjectOf(c))
        return r.applied ? [[c, r.mutated] as const] : []
      })
      assert.ok(
        mutants.some(([c]) => c.id === pinTwin.id),
        `${p.variant} misses the pin's twin`,
      )
      for (const [seed, mutated] of mutants) {
        assert.equal(mutated.kind, 'oracle_input')
        const input = (mutated as { input: CorpusCase }).input
        const v = replayCase(input)
        assert.equal(v.confirmed, false, `${p.variant} on ${seed.id} confirms`)
        assert.equal(v.reason, 'replay_mode/-', `${p.variant} on ${seed.id}`)
        // Only the attestation gap rejects: the host's injection record on the same mutant confirms the seed again.
        assert.equal(
          replayCase(hostInjected(input)).confirmed,
          true,
          `${p.variant} on ${seed.id}: restored twin`,
        )
      }
    })
  }

  it('skips a subject that is not a Mode B capability-probe composite case, with a reason', () => {
    const personaProbe = {
      ...pinTwin,
      exchanges: pinTwin.exchanges.map(e =>
        e.arm === 'probe' ? { ...e, persona: 'member_a' } : e,
      ),
    }
    for (const p of points) {
      for (const s of [
        { kind: 'oracle_input', oracle: 'tenancy_canary', input: {} },
        { kind: 'kis', snapshot: {} },
        subjectOf({
          ...pinTwin,
          composite: { ...(pinTwin as any).composite, replayMode: 'fresh_clean_replay' },
        } as CorpusCase),
        subjectOf(personaProbe),
      ] as FuzzSubject[]) {
        const r = p.mutate(s)
        assert.equal(r.applied, false)
        if (!r.applied) assert.ok(r.reason.length > 0)
      }
    }
  })
})

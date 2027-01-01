/**
 * `kovo.mint('passwordCanary', { persona })`: a host `HostSecretMint` draw clearing the 128-bit
 * `TYPED_STATE_DELTA_ENTROPY_BAR_BITS` bar, armed ONLY on a persona this round signed in as its own principal
 * (`external_flow`), or on a configured scan persona while the round rides a disposable fork. On the live target configured
 * scan personas, `persona_login` vault generations (shared vault account), another round's or
 * a still-pending sign-in, unknown ids and anonymous all stay `unarmed` and record nothing (no restore fallback).
 */
import assert from 'node:assert/strict'
import { tmpdir } from 'node:os'
import { describe, it } from 'node:test'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { TYPED_STATE_DELTA_ENTROPY_BAR_BITS } from '../src/server/run-safety-budgets.ts'
import {
  CANONICAL_DIAL,
  newRoundForkLedger,
  newSharedRoundForkLedger,
  type RoundForkLedger,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { labFsSentinelPortOf } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import {
  assertPasswordCanaryOnFork,
  mintPasswordCanary,
  nonAuthzMintLedgerOf,
} from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import type {
  HostPersonaRide,
  HostPersonaSlot,
} from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import { MINT_CONTRACT } from '../src/server/verify/coding-prove/prove-mint-contract.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'

const SHARED = 'principal_a'
const SIGNUP = 'auth-handshake:signup'
const GENERATION = 'principal_a#g1'

const newRound = (fork: RoundForkLedger = newSharedRoundForkLedger()): RoundState =>
  ({
    round: 1,
    explore: true,
    mints: new Map(),
    canaries: [],
    exchanges: [],
    secretCustody: [],
    deferred: [] as (() => void)[],
    seq: 0,
    fork,
  }) as unknown as RoundState

const CARRIER = 'auth-handshake:carrier'

function rideOf(rides: 'anonymous_jar' | 'vault_persona' | 'carrier_isolated'): HostPersonaRide {
  switch (rides) {
    case 'anonymous_jar':
      return { kind: rides }
    case 'vault_persona':
      return { kind: rides, persona: SHARED }
    case 'carrier_isolated':
      return {
        kind: rides,
        ownerPersona: CARRIER,
        issuanceExchangeId: 'ex-1',
        autoReauth: 'disabled',
      }
  }
}

function registered(
  owner: RoundState,
  rides: 'anonymous_jar' | 'vault_persona' | 'carrier_isolated',
): HostPersonaSlot {
  return {
    kind: 'registered',
    incarnation: {
      tenant: null,
      role: null,
      fingerprint: null,
      creationSeq: 0,
      previous: null,
      mintedBearer: { kind: 'none' as const },
    },
    rides: rideOf(rides),
    jarKey: `jar:${rides}`,
    headerOrigin: 'https://qa-host.invalid',
    headers: new Map(),
    secrets: new Set(),
    owner,
  }
}

function fixture(fork?: RoundForkLedger, host: Partial<CodingProveHostOptions> = {}) {
  const state = newRound(fork)
  const other = newRound()
  const counters: string[] = []
  const core = testProveHostCore({
    runId: 'run-c104a-password-canary',
    personas: [testProvePersona(SHARED, null)],
    onCounter: c => counters.push(c),
    ...host,
  })
  const slots: readonly (readonly [string, HostPersonaSlot])[] = [
    [SIGNUP, registered(state, 'anonymous_jar')],
    [GENERATION, registered(state, 'vault_persona')],
    [CARRIER, registered(state, 'carrier_isolated')],
    ['auth-handshake:peer', registered(other, 'anonymous_jar')],
    ['auth-handshake:pending', { kind: 'pending', owner: state, previous: null }],
  ]
  for (const [id, slot] of slots) core.hostPersonaSessions.set(id, slot)
  return { core, state, counters }
}

/** `floor(log2(|alphabet|^length))`, the kernel `secret_mint` entropy formula. */
const bitsOf = (alphabet: string, length: number): number =>
  (BigInt([...alphabet].length) ** BigInt(length)).toString(2).length - 1

describe('passwordCanary isolated-persona mint', () => {
  it('arms a >= 128-bit uniform draw on the round own external_flow persona', () => {
    const { core, state, counters } = fixture()
    const minted = mintPasswordCanary(core, state, { persona: SIGNUP })
    assert.equal(minted.kind, 'armed')
    if (minted.kind !== 'armed') return
    const [rec] = nonAuthzMintLedgerOf(state).passwordCanaries
    assert.ok(rec)
    assert.equal(rec.persona, SIGNUP)
    assert.equal(rec.mint.mintId, minted.value)
    const { alphabet, length, classes } = MINT_CONTRACT.passwordCanary
    assert.equal(rec.mint.alphabet, alphabet)
    assert.equal(new Set(alphabet).size, alphabet.length, 'alphabet code points are distinct')
    assert.equal([...rec.mint.value].length, length)
    assert.ok([...rec.mint.value].every(c => alphabet.includes(c)))
    for (const c of classes)
      assert.ok(
        [...c].some(ch => rec.mint.value.includes(ch)),
        c,
      )
    assert.ok(bitsOf(rec.mint.alphabet, rec.mint.length) >= TYPED_STATE_DELTA_ENTROPY_BAR_BITS)
    // The script holds only the opaque handle; the plaintext sits on the round mint ledger for substitution / scrub.
    assert.notEqual(minted.value, rec.mint.value)
    assert.equal(state.mints.get(minted.value)?.plaintext, rec.mint.value)
    assert.equal(state.mints.get(minted.value)?.kind, 'passwordCanary')
    assert.deepEqual(counters, ['coding_prove.mint.password_canary.armed'])
  })

  it('arms the round own carrier-isolated external_flow persona', () => {
    const { core, state, counters } = fixture()
    const minted = mintPasswordCanary(core, state, { persona: CARRIER })
    assert.equal(minted.kind, 'armed')
    assert.equal(nonAuthzMintLedgerOf(state).passwordCanaries[0]?.persona, CARRIER)
    assert.deepEqual(counters, ['coding_prove.mint.password_canary.armed'])
  })

  it('draws fresh values per mint', () => {
    const { core, state } = fixture()
    for (let i = 0; i < 8; i += 1) mintPasswordCanary(core, state, { persona: SIGNUP })
    const values = nonAuthzMintLedgerOf(state).passwordCanaries.map(r => r.mint.value)
    assert.equal(new Set(values).size, values.length)
  })

  const refusals: readonly (readonly [string, string])[] = [
    [SHARED, 'shared_persona'],
    [GENERATION, 'vault_account_shared'],
    ['auth-handshake:peer', 'foreign_round_persona'],
    ['auth-handshake:pending', 'pending_persona'],
    ['anonymous', 'anonymous_persona'],
    ['nobody', 'unknown_persona'],
  ]
  for (const [persona, reason] of refusals) {
    it(`fails closed unarmed on ${reason} and records nothing`, () => {
      const { core, state, counters } = fixture()
      const minted = mintPasswordCanary(core, state, { persona })
      assert.deepEqual(minted, { kind: 'unarmed', persona, reason })
      assert.equal(nonAuthzMintLedgerOf(state).passwordCanaries.length, 0)
      assert.equal(state.mints.size, 0)
      assert.equal(state.seq, 0)
      assert.deepEqual(counters, [`coding_prove.mint.password_canary.unarmed.${reason}`])
    })
  }

  it('arms a configured persona on a round that forks, and sends its password to no live target', () => {
    const forks = newRoundForkLedger({ kind: 'fork_on_first_hop', checkout: null })
    const { core, state } = fixture(forks)
    const minted = mintPasswordCanary(core, state, { persona: SHARED })
    assert.ok(minted.kind === 'armed')
    assert.equal(nonAuthzMintLedgerOf(state).passwordCanaries[0]?.target, 'fork_persona')
    assert.throws(
      () => assertPasswordCanaryOnFork(state, new Set([minted.value]), CANONICAL_DIAL),
      /fork_unavailable/,
    )
    assertPasswordCanaryOnFork(state, new Set(['another']), CANONICAL_DIAL)
    // The round's own sign-up is its own to change, on the live target too.
    const own = mintPasswordCanary(core, state, { persona: SIGNUP })
    assert.ok(own.kind === 'armed')
    assertPasswordCanaryOnFork(state, new Set([own.value]), CANONICAL_DIAL)
  })

  for (const [persona, reason] of refusals.filter(([p]) => p !== SHARED))
    it(`a round that forks still refuses ${reason}`, () => {
      const { core, state } = fixture(
        newRoundForkLedger({ kind: 'fork_on_first_hop', checkout: null }),
      )
      assert.deepEqual(mintPasswordCanary(core, state, { persona }), {
        kind: 'unarmed',
        persona,
        reason,
      })
    })

  it('rejects a missing persona as sandbox misuse', () => {
    const { core, state } = fixture()
    assert.throws(() => mintPasswordCanary(core, state, undefined), ProveSandboxApiMisuseError)
    assert.throws(
      () => mintPasswordCanary(core, state, { persona: ' ' }),
      ProveSandboxApiMisuseError,
    )
  })

  it('kovo.mint routes passwordCanary to the custody mint as a frozen record', () => {
    const { core, state } = fixture()
    const mint = roundMintApi(core, state, new Set(), 'credential_rotation')
    const armed = mint('passwordCanary', { persona: SIGNUP }) as { kind: string; value: string }
    assert.equal(armed.kind, 'armed')
    assert.ok(Object.isFrozen(armed))
    assert.ok(state.mints.has(armed.value))
    assert.deepEqual(
      { ...(mint('passwordCanary', { persona: SHARED }) as object) },
      {
        kind: 'unarmed',
        persona: SHARED,
        reason: 'shared_persona',
      },
    )
  })

  it('kovo.mint of an explore round asks for no lock on the shared sentinel mount', t => {
    const mount = mintLabFsSentinel({ baseDir: tmpdir() })
    t.after(() => removeLabFsSentinel(mount))
    const { core, state } = fixture(undefined, {
      fsSentinels: labFsSentinelPortOf(mount, 'the lab has one'),
    })
    roundMintApi(core, state, new Set(), 'out_of_root_write')
    assert.equal(core.fsSentinelHolds.size, 0)
  })
})

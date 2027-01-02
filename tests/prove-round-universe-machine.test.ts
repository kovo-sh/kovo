/** Every event in every state of a round's universe (`prove-round-universe-machine.ts`), and who may write it. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { newRoundForkLedger } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import {
  CANONICAL_FORK_PLAN,
  On,
  type RoundForkPlan,
} from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import type { ProveForkUniverse } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { proofForkLedger, settlingForkLedger } from './helpers/round-universes.ts'

const TARGET = 'http://127.0.0.1:4201'
const fork = {
  ...{ forkId: 'kovo_fork_1', origin: 'http://127.0.0.1:4202', dbSnapshots: NO_FORK_DB },
  ...{ ...FRESH_FORK_POD, ...FORK_IDLE, fsSentinel: { kind: 'not_armed' } },
  dispose: async () => undefined,
} satisfies ProveForkUniverse
const checkout = Promise.resolve({ kind: 'forked', fork, s0Epoch: null } as const)
const WAITING: RoundForkPlan = { kind: 'fork_checkout', checkout }
const { dial, roles, epochs } = (({ universe }) =>
  universe.kind === 'prove_auto_fork' ? universe : assert.fail())(proofForkLedger(fork, TARGET))
const on = { dial: { ...dial, fsSentinel: fork.fsSentinel }, peers: fork.oobPeers }

const after = (plan: RoundForkPlan, ...path: On[]) => {
  const ledger = newRoundForkLedger(plan)
  for (const event of path) ledger.send(event)
  return ledger
}
const EVENTS = {
  DialedLive: On.DialedLive(),
  Pinned: On.Pinned({ plan: CANONICAL_FORK_PLAN }),
  CheckoutStarted: On.CheckoutStarted({ checkout }),
  ProofForkInstalled: On.ProofForkInstalled({
    ...{ entry: 'auto', fork, dial, roles, epochs, installedAt: 0, peers: fork.oobPeers },
  }),
  ExploreForkInstalled: On.ExploreForkInstalled(on),
  JoinedByScript: On.JoinedByScript(),
  LiveRefused: On.LiveRefused(),
  SettlementStarted: On.SettlementStarted(),
  ForkLost: On.ForkLost(),
  ScopeOpened: On.ScopeOpened(),
  ScopeDialed: On.ScopeDialed(on),
  ScopeForkEnded: On.ScopeForkEnded(),
  TwinsOnLive: On.TwinsOnLive(),
  ScopeClosed: On.ScopeClosed(),
  RoundOver: On.RoundOver(),
} as const
type Name = keyof typeof EVENTS
const over = { RoundOver: 'plan:fork_released' } as const
const pinned = { Pinned: 'plan:shared_recon_readonly' } as const
const waits = { CheckoutStarted: 'same kind' } as const
const ASKS = 'asks:live_target'

/** What each event does where it does anything; `REFUSED` for the ones no caller may send there. */
const CASES: readonly [string, () => ReturnType<typeof after>, Partial<Record<Name, string>>][] = [
  [
    'uncommitted',
    () => after(WAITING),
    {
      ...{
        ...over,
        ...pinned,
        ...waits,
        DialedLive: 'live',
        ProofForkInstalled: 'prove_auto_fork',
      },
      ...{ ExploreForkInstalled: 'explore_fork', LiveRefused: ASKS },
      ...{ ForkLost: 'fork_spent', ScopeOpened: 'fork_scope' },
    },
  ],
  [
    'live',
    () => after(WAITING, On.DialedLive()),
    { ...over, ...pinned, ...waits, ExploreForkInstalled: 'explore_fork' },
  ],
  [
    'prove_auto_fork',
    () => proofForkLedger(fork, TARGET),
    {
      ...{ JoinedByScript: 'entry:explicit', LiveRefused: ASKS },
      ...{ SettlementStarted: 'fork_settling', RoundOver: 'fork_spent' },
    },
  ],
  [
    'fork_settling',
    () => settlingForkLedger(fork, TARGET),
    {
      ...{ JoinedByScript: 'entry:explicit', LiveRefused: ASKS },
      ...{ ForkLost: 'fork_spent', RoundOver: 'fork_spent' },
    },
  ],
  [
    'fork_scope',
    () => after(WAITING, On.ScopeOpened(), On.ScopeDialed(on)),
    {
      ...{ ...over, ...pinned, ScopeDialed: 'same kind', ScopeForkEnded: 'dial:canonical' },
      ...{ TwinsOnLive: 'twins_live', ScopeClosed: 'fork_spent' },
    },
  ],
  [
    'twins_live',
    () => after(WAITING, On.ScopeOpened(), On.TwinsOnLive()),
    { ...over, ...pinned, ScopeClosed: 'live' },
  ],
  ['explore_fork', () => after(WAITING, On.ExploreForkInstalled(on)), { RoundOver: 'fork_spent' }],
  [
    'fork_spent',
    () => after(WAITING, On.ForkLost()),
    { ...over, ...pinned, ...waits, ProofForkInstalled: 'prove_auto_fork' },
  ],
]
/** The events whose sender has looked first: anywhere else they are a bug of ours. */
const LOOKED: readonly string[] = [
  ...['CheckoutStarted', 'ProofForkInstalled', 'ExploreForkInstalled', 'JoinedByScript'],
  ...['ForkLost', 'ScopeOpened', 'ScopeDialed', 'TwinsOnLive'],
]

for (const [kind, make, moves] of CASES)
  test(`${kind}: every event`, () => {
    for (const [name, event] of Object.entries(EVENTS)) {
      const ledger = make()
      const before = ledger.universe
      assert.equal(before.kind, kind)
      const expected = Object.entries(moves).find(([of]) => of === name)?.[1]
      if (expected === undefined && LOOKED.includes(name)) {
        assert.throws(() => ledger.send(event), new RegExp(`${kind}: ${name} cannot happen`))
        assert.equal(ledger.universe, before, `${name}: a refused event changes nothing`)
        continue
      }
      ledger.send(event)
      const now = ledger.universe
      if (expected === undefined) assert.equal(now, before, `${name} is ignored`)
      else {
        assert.notEqual(now, before, name)
        const [part, word] = expected.split(':')
        const isPart = word !== undefined || expected === 'same kind'
        assert.equal(now.kind, isPart ? kind : expected, name)
        const value: unknown = Reflect.get(now, part!)
        const named =
          typeof value === 'object' && value !== null ? Reflect.get(value, 'kind') : value
        if (word !== undefined) assert.equal(named, word, name)
      }
    }
  })

test('a round that is over takes no fork any more, and a late attestation changes no newer plan', () => {
  const ended = after({ kind: 'fork_on_first_hop' }, On.RoundOver())
  assert.throws(() => ended.send(EVENTS.CheckoutStarted), /cannot happen/)
  assert.throws(() => ended.send(EVENTS.ProofForkInstalled), /cannot happen/)
  const late = after(CANONICAL_FORK_PLAN)
  const read = { ...CANONICAL_FORK_PLAN }
  late.send(On.Attested({ was: CANONICAL_FORK_PLAN, plan: read }))
  const { universe } = late
  assert.equal(universe.plan, read)
  late.send(On.Attested({ was: CANONICAL_FORK_PLAN, plan: { ...CANONICAL_FORK_PLAN } }))
  assert.equal(late.universe, universe)
})

test('nobody writes the state past its owner', () => {
  const ledger = after({ kind: 'fork_on_first_hop' })
  assert.throws(() => {
    // @ts-expect-error the ledger alone writes it
    ledger.universe = proofForkLedger(fork, TARGET).universe
  }, TypeError)
  assert.throws(() => {
    // @ts-expect-error a state never changes
    ledger.universe.plan = CANONICAL_FORK_PLAN
  }, TypeError)
  // @ts-expect-error an event is made by `On` alone
  assert.throws(() => ledger.send({ kind: 'DialedLive' }), /Not an event of this machine/)
  assert.equal(ledger.universe.kind, 'uncommitted')
})

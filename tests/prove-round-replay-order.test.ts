/**
 * Which replays one proof round runs, in which order, for what its finished attempts ask for (`prove-round-runner.ts`).
 * Real round runner, host core, sandbox and fork ledger; only the script phase and the kernel settlement are scripted.
 * A script may catch a refusal and go on, so one attempt can ask for several replays at once: every set of them is listed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { runInContext } from 'node:vm'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type {
  RoundForkLedger,
  SiblingTwins,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { On } from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import {
  runRoundInQuietWindow,
  type ProveRoundAttempt,
  type ProveRoundRunner,
} from '../src/server/verify/coding-prove/prove-round-runner.ts'
import type {
  RoundExecutionResult,
  RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:9'
const INPUT: ProofScriptInput = { oracle: 'tenant_isolation', script: '/* synthetic */' }
const CONFIRMED: RoundExecutionResult = {
  confirmed: true,
  pathTemplate: '/api/items/:id',
  reasonCode: 'kernel_confirmed:synthetic',
  receipt: { decidingExchangeId: 'x1' },
}
const rejectedAs = (reasonCode: string): RoundExecutionResult => ({
  confirmed: false,
  pathTemplate: '/api/items/:id',
  failedStage: reasonCode,
  reasonCode,
  hint: 'synthetic',
})
const TIMED_OUT: RoundExecutionResult = {
  ...rejectedAs('sandbox_timeout'),
  errorClass: 'sandbox_timeout',
}

/** What an attempt can ask for. */
const ASKS = {
  /** It was served a clone and came to need a boot of its own. */
  B: ({ fork }: RoundState) => {
    fork.served.push({ kind: 'template_clone', templateId: 't', cloneId: 'c', vmgenidUuid: 'c' })
    if (fork.boot === 'by_need') fork.boot = 'independent_only'
  },
  /** A plane only the live target serves was refused. */
  L: ({ fork }: RoundState) => {
    const failure = { kind: 'launch_failed', detail: 'not started' } as const
    fork.send(On.CheckoutStarted({ checkout: Promise.resolve({ kind: 'failed', failure }) }))
    fork.send(On.LiveRefused())
  },
  /** A race that only twins on forks can run; `r`: with its second origin live. */
  R: ({ fork }: RoundState) =>
    void (fork.raceTwins = { kind: 'demanded', secondOrigin: 'refused' }),
  r: ({ fork }: RoundState) => void (fork.raceTwins = { kind: 'demanded', secondOrigin: 'live' }),
  /** A stored execution lacked only its clean twin. */
  S: ({ fork }: RoundState) => void (fork.sibling = { kind: 'demanded' }),
  /** A parallel worker wrote into its window. */
  W: ({ choreography }: RoundState) => void (choreography.windowRace = 'parallel_worker'),
  /** Other traffic fell into its burst. */
  X: ({ choreography }: RoundState) => void (choreography.burstIntruder = 'foreign'),
} satisfies Record<string, (state: RoundState) => void>
type Ask = keyof typeof ASKS
const isAsk = (c: string): c is Ask => Object.hasOwn(ASKS, c)

interface Step {
  readonly asks?: string
  /** `throws`: a bug of ours in the settlement. */
  readonly settle?: RoundExecutionResult | 'throws'
  /** The script phase ends the attempt with this. */
  readonly script?: RoundExecutionResult
  readonly during?: (state: RoundState) => unknown
  /** Runs in the attempt's cleanup phase. */
  readonly cleanup?: () => void
}

const TWINS = { forkId: 'kovo_fork_s', s0Epoch: 'e' } as unknown as SiblingTwins
/** What an attempt ran as, in the words of {@link ORDER}. */
const planOf = ({ universe, raceTwins, sibling, boot }: RoundForkLedger): string => {
  const own = boot === 'by_need' ? '' : '*'
  if (sibling.kind !== 'none')
    return (sibling.kind === 'nonce_probe' ? 'payload' : 'harmless') + own
  if (raceTwins.kind === 'replaying')
    return (raceTwins.secondOrigin === 'live' ? 'race2' : 'race') + own
  return (universe.plan.kind === 'shared_recon_readonly' ? 'live' : 'fork') + own
}

/** Runs proof rounds whose `n`-th attempt (from 0) does `stepAt(n)`; closing attempt `breaksAt` throws. */
function rounds(
  stepAt: (n: number) => Step,
  cancel: AbortSignal | null = null,
  breaksAt: number | null = null,
) {
  let ended = 0
  const ran: string[] = []
  const opened: string[] = []
  const counted: string[] = []
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const fork = {
          ...{
            forkId: `kovo_fork_${String(++forks).padStart(16, '0')}`,
            origin: 'http://127.0.0.1:10',
          },
          ...{ dbSnapshots: NO_FORK_DB, ...FRESH_FORK_POD, ...FORK_IDLE },
          fsSentinel: { kind: 'not_armed' } as const,
          dispose: async () => undefined,
        }
        return { kind: 'forked', fork }
      },
    },
  }
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    ...{ runId: 'replay-order', targetOrigin: ORIGIN, forkUniverse },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => ({ status: 200, headers: {}, body: '{"ok":true}' }),
    endSession: () => {
      if (ended++ === breaksAt) throw new Error('the session did not end')
    },
    runHorizon: { kind: 'unbounded', reason: 'test_round_timeout_only' },
    onCounter: name => {
      if (/replay|round2_timeout_retry/.test(name)) counted.push(name.replace('coding_prove.', ''))
    },
  })
  let step: Step = {}
  const runner: ProveRoundRunner = {
    core,
    vaultAtomReads: { kind: 'whole_login' },
    scriptPhase: async (_core, _round, _input, state, vmContext) => {
      const n = ran.length
      step = stepAt(n)
      const isolation = core.roundIsolation.get(state.session)
      const held =
        isolation?.phase === 'proving' && isolation.claim.kind === 'quiet_window'
          ? `@${isolation.claim.hold.replace('exclusive_', '')}`
          : ''
      ran.push(`${planOf(state.fork)}${held}`)
      const { preProbeObserve, bracketPeer, asyncFsControlHoldMs, earlierRounds } = state
      opened.push(
        `${preProbeObserve} ${bracketPeer} ${asyncFsControlHoldMs} after ${earlierRounds.length}`,
      )
      runInContext(`afterEach(() => { throw new Error('cleanup ${n}') })`, vmContext)
      const { cleanup } = step
      if (cleanup !== undefined) state.deferred.push(cleanup)
      if (state.fork.sibling.kind === 'harmless_sibling')
        state.fork.sibling.outcome = { kind: 'captured', twins: TWINS }
      for (const ask of step.asks ?? '') {
        assert.ok(isAsk(ask))
        // A replay's own place in a race or sibling replay is never an ask.
        if ((ask === 'R' || ask === 'r') && state.fork.raceTwins.kind === 'replaying') continue
        if (ask === 'S' && state.fork.sibling.kind !== 'none') continue
        ASKS[ask](state)
      }
      await step.during?.(state)
      return step.script === undefined
        ? { kind: 'completed' }
        : { kind: 'refused', result: step.script }
    },
    settle: async () => {
      if (step.settle === 'throws') throw new Error('a bug of ours')
      return step.settle ?? rejectedAs('synthetic_reject')
    },
  }
  const used = new Set<string>()
  const run = (prior?: ProveRoundAttempt) =>
    runRoundInQuietWindow(
      runner,
      prior === undefined ? { round: 1 } : { round: 2, priorRound1: prior },
      ...([INPUT, used, 1_000, cancel] as const),
    )
  return { core, run, ran, opened, counted, ended: () => ended }
}
const warned = ({ out }: ProveRoundAttempt) =>
  out.cleanupWarnings
    .map(w => ('message' in w ? w.message : '').match(/cleanup (\d+)/)?.[1])
    .join('')

/**
 * What one attempt asks for | the replays when no later attempt asks | when each asks the same again: how many finished
 * attempts each one is told of, whose cleanup warnings the round keeps (in order), and the replays. `*`: on a boot of its
 * own; `@`: under that exclusive lease. Only `S` and then `W` or `X` are both served from one attempt; every other replay
 * is asked for anew by the attempt before it. `race` stands for both second-origin plans.
 */
const ORDER = `
  -     |                       | 0      | 0     |
  W     | fork@prove            | 01     | 01    | fork@prove
  X     | fork@burst            | 01     | 01    | fork@burst
  S     | harmless payload      | 012    | 20    | harmless payload
  SW    | harmless payload fork@prove | 0121   | 203   | harmless payload fork@prove
  SX    | harmless payload fork@burst | 0121   | 203   | harmless payload fork@burst
  R     | race                  | 01     | 01    | race
  RW    | race                  | 012    | 012   | race race@prove
  RX    | race                  | 012    | 012   | race race@burst
  RS    | race                  | 0123   | 301   | race harmless payload
  RSW   | race                  | 01232  | 3014  | race harmless payload fork@prove
  RSX   | race                  | 01232  | 3014  | race harmless payload fork@burst
  L     | live                  | 01     | 01    | live
  LW    | live                  | 012    | 012   | live live@prove
  LX    | live                  | 012    | 012   | live live@burst
  LS    | live                  | 0123   | 301   | live harmless payload
  LSW   | live                  | 01232  | 3014  | live harmless payload fork@prove
  LSX   | live                  | 01232  | 3014  | live harmless payload fork@burst
  LR    | live                  | 012    | 012   | live race
  LRW   | live                  | 0123   | 0123  | live race race@prove
  LRX   | live                  | 0123   | 0123  | live race race@burst
  LRS   | live                  | 01234  | 4012  | live race harmless payload
  LRSW  | live                  | 012343 | 40125 | live race harmless payload fork@prove
  LRSX  | live                  | 012343 | 40125 | live race harmless payload fork@burst
  B     | fork*                 | 01     | 01    | fork*
  BW    | fork*                 | 012    | 012   | fork* fork*@prove
  BX    | fork*                 | 012    | 012   | fork* fork*@burst
  BS    | fork*                 | 0123   | 301   | fork* harmless* payload*
  BSW   | fork*                 | 01232  | 3014  | fork* harmless* payload* fork*@prove
  BSX   | fork*                 | 01232  | 3014  | fork* harmless* payload* fork*@burst
  BR    | fork*                 | 012    | 012   | fork* race*
  BRW   | fork*                 | 0123   | 0123  | fork* race* race*@prove
  BRX   | fork*                 | 0123   | 0123  | fork* race* race*@burst
  BRS   | fork*                 | 01234  | 4012  | fork* race* harmless* payload*
  BRSW  | fork*                 | 012343 | 40125 | fork* race* harmless* payload* fork*@prove
  BRSX  | fork*                 | 012343 | 40125 | fork* race* harmless* payload* fork*@burst
  BL    | live*                 | 01     | 01    | live*
  BLW   | live*                 | 012    | 012   | live* live*@prove
  BLX   | live*                 | 012    | 012   | live* live*@burst
  BLS   | live*                 | 0123   | 301   | live* harmless* payload*
  BLSW  | live*                 | 01232  | 3014  | live* harmless* payload* fork*@prove
  BLSX  | live*                 | 01232  | 3014  | live* harmless* payload* fork*@burst
  BLR   | live*                 | 012    | 012   | live* race*
  BLRW  | live*                 | 0123   | 0123  | live* race* race*@prove
  BLRX  | live*                 | 0123   | 0123  | live* race* race*@burst
  BLRS  | live*                 | 01234  | 4012  | live* race* harmless* payload*
  BLRSW | live*                 | 012343 | 40125 | live* race* harmless* payload* fork*@prove
  BLRSX | live*                 | 012343 | 40125 | live* race* harmless* payload* fork*@burst
`
/** The counters of each replay, in order. */
const COUNTED: Readonly<Record<string, readonly string[]>> = {
  fork: ['fork.independent_boot_replay'],
  live: ['fork.prove_auto_canonical_replay'],
  race: ['fork.race_twin_replay'],
  race2: ['fork.race_twin_replay', 'fork.race_twin_replay.second_origin_live'],
  harmless: ['browser_exec.sibling_replay.attempted'],
  payload: ['browser_exec.sibling_replay.not_confirmed'],
}
const countersOf = (plan: string): readonly string[] => {
  if (plan.endsWith('@prove')) return ['quiesce.window_race_replay']
  if (plan.endsWith('@burst')) return ['quiesce.exclusive_burst_replay']
  return COUNTED[plan.replace('*', '')]!
}
const parsed = ORDER.trim()
  .split('\n')
  .map(line => line.split('|').map(cell => cell.trim()))
const ROWS = parsed.flatMap(([asks = '', once = '', before = '', warnings = '', always = '']) => {
  const row = { asks: asks.replace('-', ''), once, before, warnings, always }
  const live = (plans: string) => plans.replaceAll('race', 'race2')
  const second = { asks: asks.replace('R', 'r'), once: live(once), always: live(always) }
  return asks.includes('R') ? [row, { ...row, ...second }] : [row]
})
const replaysOf = (ran: readonly string[]) => ran.slice(1).join(' ')
const toldOf = (opened: readonly string[]) => opened.map(o => o.split(' ').at(-1)).join('')

describe('the replays of a rejected attempt', () => {
  for (const { asks, once, before, warnings, always } of ROWS)
    it(`asks "${asks}": ${always || 'none'}`, async () => {
      const first = rounds(n => (n === 0 ? { asks } : {}))
      await first.run()
      assert.equal(replaysOf(first.ran), once)
      const each = rounds(() => ({ asks }))
      const out = await each.run()
      assert.equal(replaysOf(each.ran), always)
      assert.equal(toldOf(each.opened), before)
      assert.equal(warned(out), warnings)
      assert.deepEqual(each.counted, each.ran.slice(1).flatMap(countersOf))
      assert.equal(out.result.reasonCode, 'synthetic_reject')
    })

  it('a script failure asks the same way', async () => {
    const r = rounds(() => ({ asks: 'BLRS', script: rejectedAs('script_error') }))
    const out = await r.run()
    assert.equal(replaysOf(r.ran), 'live* race* harmless*', 'a failed harmless pass has no twin')
    assert.equal(out.result.reasonCode, 'script_error')
  })

  it('a race window of a round that never settled asks for nothing', async () => {
    const r = rounds(() => ({ asks: 'W', script: rejectedAs('script_error') }))
    await r.run()
    assert.equal(r.ran.length, 1)
  })
})

describe('a chain of replays ends', () => {
  const chain = ['fork', 'live*', 'race*', 'harmless*', 'payload*', 'fork*@burst']
  for (const [at, plan] of chain.entries()) {
    it(`when the run is stopped while attempt ${at} (${plan}) closes`, async () => {
      const stop = new AbortController()
      const cleanup = () => stop.abort(new Error('the run was stopped'))
      const r = rounds(n => ({ asks: 'BLRSX', ...(n === at ? { cleanup } : {}) }), stop.signal)
      const out = await r.run()
      assert.deepEqual(r.ran, chain.slice(0, at + 1))
      assert.equal(out.result.confirmed, false)
    })
    if (plan !== 'harmless*')
      it(`when attempt ${at} (${plan}) confirms, whatever it asks for`, async () => {
        const r = rounds(n => ({ asks: 'BLRSX', ...(n === at ? { settle: CONFIRMED } : {}) }))
        const out = await r.run()
        assert.deepEqual(r.ran, chain.slice(0, at + 1))
        assert.equal(out.result.confirmed, true)
        // The two passes of a harmless-sibling replay that proved nothing are no attempt a later one is told of.
        assert.equal(out.out.attempts.length, at === 5 ? 4 : at + 1)
      })
  }

  for (const [at, plan] of chain.entries())
    it(`when attempt ${at} (${plan}) throws while it closes: no attempt is read, and none follows`, async () => {
      const r = rounds(() => ({ asks: 'BLRSX' }), null, at)
      await assert.rejects(r.run(), /the session did not end/)
      assert.deepEqual(r.ran, chain.slice(0, at + 1))
    })

  it('when its settlement throws: the round still closes, and the error stands', async () => {
    const closed: string[] = []
    const during = ({ deferred }: RoundState) => void deferred.push(() => closed.push('cleanup'))
    const r = rounds(() => ({ asks: 'BLRSX', during, settle: 'throws' }))
    await assert.rejects(r.run(), /a bug of ours/)
    assert.deepEqual([r.ran.length, closed, r.ended()], [1, ['cleanup'], 1])
  })
})

/** A non-read owner readback before the probe. */
const observes = async (state: RoundState, core: ReturnType<typeof rounds>['core']) => {
  if (state.preProbeObserve === 'ablated') return
  state.preProbeObserve = 'sent'
  await dispatchExchange(core, state, 'alice', { url: `${ORIGIN}/rpc`, method: 'POST', body: '{}' })
  const sent = state.exchanges.at(-1)!
  state.exchanges[state.exchanges.length - 1] = { ...sent, roleTag: 'beforeRead' }
}
const asksPeer = (state: RoundState) => {
  if (state.bracketPeer === 'deferrable') state.bracketPeer = 'deferred_creditable'
}
const INTERVENED = rejectedAs('intervening_victim_mutation')

describe('the replays around a settled round', () => {
  for (const [name, last, verdict, attempts] of [
    ['does not confirm: the standing verdict', rejectedAs('peer_reject'), 'synthetic_reject', 2],
    ['confirms: its verdict', CONFIRMED, CONFIRMED.reasonCode, 3],
  ] as const)
    it(`without its observe, then with its bracket peer, which ${name}`, async () => {
      const during = async (state: RoundState) => {
        await observes(state, r.core)
        asksPeer(state)
      }
      const settles = [INTERVENED, rejectedAs('synthetic_reject'), last]
      const r = rounds(n => ({ during, settle: settles[n] ?? last }))
      const out = await r.run()
      assert.deepEqual(r.opened, [
        'unsent deferrable 0 after 0',
        'ablated deferrable 0 after 1',
        'ablated required 0 after 2',
      ])
      assert.deepEqual(r.counted, [
        'read_observe.observe_free_replay',
        'db_row_bracket.deferred_peer_replay',
      ])
      assert.equal(out.result.reasonCode, verdict)
      assert.equal(out.out.attempts.length, attempts)
      assert.equal(warned(out), attempts === 3 ? '012' : '201')
    })

  it('with a longer control hold, which every later round of the proof keeps', async () => {
    const during = (state: RoundState) => {
      if (state.asyncFsControlHoldMs === 0) state.asyncFsControlHoldMs = 40
    }
    const r = rounds(n => ({ during, ...(n === 0 ? {} : { settle: CONFIRMED }) }))
    const first = await r.run()
    await r.run(first)
    assert.deepEqual(r.opened, [
      'unsent deferrable 0 after 0',
      'unsent deferrable 40 after 1',
      'unsent deferrable 40 after 2',
    ])
    assert.deepEqual(r.ran, ['fork', 'fork*', 'fork*'])
    assert.deepEqual(r.counted, ['file_boundary.async_control_hold.replay'])
  })

  it('each one takes the replays its own attempt asks for first', async () => {
    const r = rounds(n => ({
      during: asksPeer,
      ...(n === 0 || n === 2 ? { asks: 'L' } : {}),
    }))
    const out = await r.run()
    assert.deepEqual(r.ran, ['fork', 'live', 'fork', 'live'])
    assert.equal(warned(out), '2301')
  })

  it('a Round 2 that timed out, and its one retry, each with their own replays', async () => {
    const r = rounds(n => (n === 0 ? { settle: CONFIRMED } : { asks: 'L', settle: TIMED_OUT }))
    const first = await r.run()
    const out = await r.run(first)
    assert.deepEqual(r.ran, ['fork', 'fork', 'live*', 'fork', 'live*'])
    assert.equal(toldOf(r.opened), '01234')
    assert.equal(warned(out), '1234')
    const live = 'fork.prove_auto_canonical_replay'
    const retry = (step: string) => `round2_timeout_retry.${step}`
    assert.deepEqual(r.counted, [
      ...[live, retry('attempted'), retry('bound_by.hold_ceiling'), live, retry('exhausted')],
    ])
  })

  it('none of them runs once the run was stopped', async () => {
    const stop = new AbortController()
    const during = async (state: RoundState) => {
      await observes(state, r.core)
      asksPeer(state)
      state.asyncFsControlHoldMs = 40
    }
    const cleanup = () => stop.abort(new Error('the run was stopped'))
    const r = rounds(() => ({ during, settle: INTERVENED, cleanup }), stop.signal)
    await r.run()
    assert.deepEqual([r.ran.length, r.counted], [1, []])
  })
})

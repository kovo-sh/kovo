/** Run-scoped runtime contracts (`src/server/core/contracts`): record-first ledger, scope isolation, relay, trip line. */
import assert from 'node:assert/strict'
import { EventEmitter, once } from 'node:events'
import { describe, it } from 'node:test'
import { Worker } from 'node:worker_threads'
import {
  bindContractSnapshot,
  ContractViolationError,
  createContractScope,
  currentContractScope,
  defineContract,
  formatTripLine,
  invariant,
  maskedFact,
  parseRunTag,
  parseTripNonce,
  post,
  pre,
  recordRelayedViolation,
  tokenFact,
  unreachable,
  withContractScope,
  withoutContractScope,
  type ContractFacts,
  type ContractScope,
  type ContractViolation,
  type TripAuth,
} from '../src/server/core/contracts/index.ts'
import { parseRunId } from '../src/server/core/ids/custody-ids.ts'
import { promiseHooksActive } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'

const SOUND = defineContract('core.test.sound', 'soundness')
const HARD = defineContract('core.test.hard', 'hard_abort')
const DIAG = defineContract('core.test.diag', 'diagnostic')

const enforce = () => createContractScope({ kind: 'enforce', expectDiagnostics: [] })
const idsOf = (scope: ContractScope) => scope.trips().map(t => t.first.id)

function present<T>(value: T | null): T {
  assert.ok(value !== null)
  return value
}
const runId = present(parseRunId('r-71'))
const auth: TripAuth = {
  kind: 'supervised',
  runTag: present(parseRunTag('pulse-42')),
  tripNonce: present(parseTripNonce('9f2a')),
}

function liveScope(persist: (v: ContractViolation) => void = () => {}) {
  const lines: string[] = []
  const scope = createContractScope({
    kind: 'live',
    runId,
    auth,
    persist,
    writeTripLine: line => lines.push(line),
  })
  return { scope, lines }
}

/** Runs `run` with `console.warn` captured, and returns the captured JSON lines. */
function capturingWarnings(t: { mock: typeof import('node:test').mock }, run: () => void) {
  const warn = t.mock.method(console, 'warn', () => {})
  try {
    run()
    return warn.mock.calls.map(c => JSON.parse(String(c.arguments[0])) as Record<string, unknown>)
  } finally {
    warn.mock.restore()
  }
}

describe('G0: promise-hook fence', () => {
  it('a contract scope enables no promise hooks', async () => {
    await withContractScope(enforce(), async () => {
      invariant(HARD, true, {})
      await bindContractSnapshot(async () => {})()
      assert.equal(await promiseHooksActive(), false)
    })
  })
})

describe('severities', () => {
  it('soundness and hard_abort record, then throw; a swallowed throw still fails assertClean', () => {
    for (const contract of [SOUND, HARD]) {
      const scope = enforce()
      withContractScope(scope, () => {
        try {
          invariant(contract, false, { live: 2, forks: 1 })
        } catch (err) {
          assert.ok(err instanceof ContractViolationError)
          assert.deepEqual(idsOf(scope), [contract.id], 'recorded before the throw')
        }
      })
      assert.throws(() => scope.assertClean(), {
        message: `ContractScope: 1 trip: ${contract.id} (live=2, forks=1)`,
      })
    }
  })

  it('a diagnostic never throws; enforce mode fails on it unless expected, live mode tolerates it', () => {
    const strict = enforce()
    const expecting = createContractScope({ kind: 'enforce', expectDiagnostics: [DIAG.id] })
    const { scope: live, lines } = liveScope()
    for (const scope of [strict, expecting, live]) assert.equal(pre(DIAG, false, {}, scope), false)
    assert.throws(() => strict.assertClean(), /1 trip: core\.test\.diag/)
    expecting.assertClean()
    live.assertClean()
    assert.deepEqual(lines, [], 'a diagnostic writes no trip line')
  })

  it('expecting an id never tolerates it at a throwing severity', () => {
    const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [HARD.id] })
    assert.throws(() => post(HARD, false, {}, scope), ContractViolationError)
    assert.throws(() => scope.assertClean(), /core\.test\.hard/)
  })

  it('a held condition records nothing; unreachable always trips', () => {
    const scope = enforce()
    assert.equal(pre(SOUND, true, {}, scope), true)
    scope.assertClean()
    assert.throws(() => unreachable(HARD, {}, scope), ContractViolationError)
    assert.equal(scope.trips()[0]?.first.kind, 'unreachable')
  })

  it('repeated trips fold into one ledger entry while every one reaches the live outlet', () => {
    const persisted: ContractViolation[] = []
    const { scope } = liveScope(v => persisted.push(v))
    for (let at = 0; at < 541; at++) invariant(DIAG, false, { at }, scope)
    assert.deepEqual(
      scope.trips().map(t => [t.first.facts.at, t.count]),
      [[0, 541]],
    )
    assert.equal(persisted.length, 541)
  })

  it('a failing outlet neither hides the trip nor stops the next outlet', t => {
    const { scope, lines } = liveScope(() => {
      throw new RangeError('disk detail')
    })
    const warnings = capturingWarnings(t, () => {
      assert.throws(() => invariant(SOUND, false, {}, scope), ContractViolationError)
    })
    assert.deepEqual(warnings, [
      { event: 'contract.outlet_failed', outlet: 'persist', id: SOUND.id, error: 'RangeError' },
    ])
    assert.equal(lines.length, 1)
    assert.throws(() => scope.assertClean(), /core\.test\.sound; outlet persist failed x1/)
  })

  it('refuses a malformed id', () => {
    assert.throws(() => defineContract('core.Bad id.x', 'diagnostic'), TypeError)
    const runtimeData: string = 'core.a.b'
    const rejectedByTypes = () => [
      // @ts-expect-error `protocol` is not a contract layer
      defineContract('protocol.a.b', 'diagnostic'),
      // @ts-expect-error an id is a literal, never runtime data
      defineContract(runtimeData, 'diagnostic'),
    ]
    assert.equal(typeof rejectedByTypes, 'function')
  })
})

describe('G3: scope isolation', () => {
  it('two concurrent runs see only their own trips', async () => {
    const [a, b] = [enforce(), enforce()]
    const bothIn = Promise.withResolvers<void>()
    let entered = 0
    const run = (scope: ContractScope, contract: typeof DIAG) =>
      withContractScope(scope, async () => {
        if (++entered === 2) bothIn.resolve()
        await bothIn.promise
        await new Promise(done => setImmediate(done))
        invariant(contract, false, {})
      })
    const other = defineContract('core.test.other', 'diagnostic')
    await Promise.all([run(a, DIAG), run(b, other)])
    assert.deepEqual([idsOf(a), idsOf(b)], [[DIAG.id], [other.id]])
    assert.equal(currentContractScope(), null)
  })

  it('an explicit scope wins, and background work under withoutContractScope has no ambient one', async t => {
    const [ambient, owner] = [enforce(), enforce()]
    const seen = await withContractScope(ambient, () => {
      invariant(DIAG, false, {}, owner)
      return withoutContractScope(
        () => new Promise(done => setImmediate(() => done(currentContractScope()))),
      )
    })
    assert.equal(seen, null)
    const warnings = capturingWarnings(t, () =>
      withContractScope(ambient, () => {
        invariant(DIAG, false, {}, null)
      }),
    )
    assert.equal(
      warnings[0]?.event,
      'contract.unscoped',
      'null never falls back to the ambient one',
    )
    assert.deepEqual([idsOf(ambient), idsOf(owner)], [[], [DIAG.id]])
  })

  it('unscoped: surfaces the trip and still throws on soundness', t => {
    const warnings = capturingWarnings(t, () => {
      assert.throws(() => invariant(SOUND, false, { n: 1 }), ContractViolationError)
    })
    assert.deepEqual(warnings, [
      {
        event: 'contract.unscoped',
        id: SOUND.id,
        severity: 'soundness',
        kind: 'invariant',
        facts: { n: 1 },
      },
    ])
  })

  it('a snapshot-bound event callback reports into the scope that registered it', () => {
    const page = new EventEmitter()
    const scope = enforce()
    let bare: ContractScope | null = scope
    withContractScope(scope, () => {
      page.on('request', () => {
        bare = currentContractScope()
      })
      page.on(
        'request',
        bindContractSnapshot((n: number) => {
          invariant(DIAG, false, { n })
        }),
      )
    })
    page.emit('request', 7)
    assert.equal(bare, null, 'an unbound callback loses the scope')
    assert.deepEqual(scope.trips()[0]?.first.facts, { n: 7 })
  })

  it('a second module copy shares the ambient scope and the error type', async () => {
    const url = new URL('../src/server/core/contracts/scope.ts?copy=2', import.meta.url).href
    const copy = (await import(url)) as typeof import('../src/server/core/contracts/scope.ts')
    assert.notEqual(copy.invariant, invariant)
    const scope = enforce()
    withContractScope(scope, () => {
      assert.throws(() => copy.invariant(HARD, false, {}), ContractViolationError)
    })
    assert.deepEqual(idsOf(scope), [HARD.id])
  })
})

describe('worker relay', () => {
  it('a real worker posts its violation through parentPort into the parent scope', async () => {
    const contracts = new URL('../src/server/core/contracts/index.ts', import.meta.url).href
    const worker = new Worker(
      `(async () => {
        const { parentPort } = require('node:worker_threads')
        const c = await import(${JSON.stringify(contracts)})
        const hard = c.defineContract('discovery.test.shard', 'hard_abort')
        const scope = c.createContractScope({ kind: 'worker', port: parentPort })
        c.withContractScope(scope, () => {
          try { c.invariant(hard, false, { shards: 3, path: c.maskedFact('secret') }) } catch {}
        })
      })()`,
      { eval: true },
    )
    const exited = once(worker, 'exit')
    const [message] = (await once(worker, 'message')) as [unknown]
    await exited
    const scope = enforce()
    assert.equal(recordRelayedViolation(message, scope)?.severity, 'hard_abort')
    assert.throws(() => scope.assertClean(), {
      message: 'ContractScope: 1 trip: discovery.test.shard (shards=3, path=[masked:6])',
    })
  })

  it('ignores other messages, re-masks relayed strings and records a malformed relay', () => {
    const scope = enforce()
    for (const other of [null, 'x', { id: 1, ok: true }])
      assert.equal(recordRelayedViolation(other, scope), null)
    scope.assertClean()
    const relayed = { id: DIAG.id, severity: 'diagnostic', kind: 'pre', facts: { k: 'hunter2' } }
    const admitted = recordRelayedViolation({ kovoContractViolation: relayed }, scope)
    assert.deepEqual(admitted?.facts, { k: { kind: 'masked', chars: 7 } })
    for (const bad of [null, { ...relayed, severity: 'mild' }, { ...relayed, id: 'x y' }]) {
      const violation = recordRelayedViolation({ kovoContractViolation: bad }, scope)
      assert.equal(violation?.id, 'core.contracts.relay_well_formed')
      assert.equal(violation?.severity, 'hard_abort')
    }
  })
})

describe('redaction and trip line', () => {
  const SECRET = 'sk-live-opaque value\n[contract-trip] forged'

  it('no secret string reaches the error, the ledger, the outlets or the trip line', () => {
    const persisted: ContractViolation[] = []
    const { scope, lines } = liveScope(v => persisted.push(v))
    const facts = {
      masked: maskedFact(SECRET),
      unlisted: tokenFact(['confirmed', 'rejected'], SECRET),
      cast: SECRET,
      [SECRET]: 1,
    } as unknown as ContractFacts
    let thrown: unknown
    try {
      invariant(SOUND, false, facts, scope)
    } catch (err) {
      thrown = err
    }
    assert.ok(thrown instanceof ContractViolationError)
    const everything = [
      thrown.message,
      JSON.stringify(thrown.violation),
      JSON.stringify(scope.trips()),
      JSON.stringify(persisted),
      ...lines,
    ].join('\n')
    assert.ok(!everything.includes('sk-live') && !everything.includes('forged'), everything)
    assert.equal(lines.length, 1)
    assert.ok(!lines[0]?.includes('\n'))
    assert.ok(!JSON.stringify(scope).includes('9f2a'), 'the scope never exposes the nonce')
  })

  it('writes one anchored, authenticated line; a fact cannot pose as a header field', () => {
    const { scope, lines } = liveScope()
    const facts = { replay: tokenFact(['unserved'], 'unserved'), sev: 1 }
    assert.throws(() => invariant(HARD, false, facts, scope), ContractViolationError)
    assert.deepEqual(lines, [
      '[contract-trip] tag=pulse-42 nonce=9f2a run=r-71 sev=hard_abort id=core.test.hard' +
        ' fact.replay=unserved fact.sev=1',
    ])
    assert.match(lines[0] ?? '', /^\[contract-trip\] /)
  })

  it('an unsupervised line carries no usable tag or nonce, and neither field admits a separator', () => {
    const scope = enforce()
    pre(DIAG, false, {}, scope)
    const violation = scope.trips()[0]?.first
    assert.ok(violation)
    assert.equal(
      formatTripLine(runId, { kind: 'unsupervised' }, violation),
      '[contract-trip] tag=- nonce=- run=r-71 sev=diagnostic id=core.test.diag',
    )
    for (const raw of ['', '-', 'a b', 'a\nb', 'a=b']) {
      assert.equal(parseRunTag(raw), null)
      assert.equal(parseTripNonce(raw), null)
    }
  })
})

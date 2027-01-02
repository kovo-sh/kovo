/**
 * Stored browser executions a round used to lose (<5s, `$0`, no Chromium).
 *   1. A peer admin's stored execution that lacks only its clean twin asks for the harmless-sibling replay.
 *   2. A script that fails after its stored payload ran: the real prove host still settles that execution, as `xss_stored`
 *      alone. A round the host refused, or one whose payload never ran, keeps its own failure.
 *   3. A privileged writer's own view is rendered for the other principals before the write is replanted.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { PersonaPrivilege } from '../src/domain/persona.ts'
import {
  seamVerdictPathOf,
  type SeamVerdictPath,
} from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import {
  planStoredSinkArm,
  type StoredSinkPersona,
  type StoredSinkView,
} from '../src/server/verify/coding-prove/choreography/stored-sink.ts'
import { lacksOnlyUsableTwin } from '../src/server/verify/coding-prove/prove-browser-exec-sibling-pass.ts'
import { storedSinkViewOf } from '../src/server/verify/coding-prove/prove-browser-exec-visitor-replay.ts'
import type { SealedBrowserExecRound } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type {
  BrowserAttestationRecord,
  RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import {
  PRIVILEGED,
  provenRound,
  savedRound,
  select,
  settledRound,
  type RoundShape,
} from './helpers/stored-execution-round.ts'

const between = (writer: PersonaPrivilege, viewer: PersonaPrivilege): RoundShape => ({
  writer: { privilege: writer },
  viewer: { privilege: viewer },
})
const PEERS = between('member', 'member')
const OUTRANKED = between('admin', 'owner')

describe('lacksOnlyUsableTwin', () => {
  const page = (persona: string, callbackCount: number, status = 200) =>
    ({
      ...{ persona, callbackCount, rejectedAttempts: 0, attestationNonce: 'n'.repeat(32) },
      ...{ committedUrls: ['http://app.test/posts/2'], binding: { kind: 'attached' } },
      hydration: QUIESCED_HYDRATION,
      documentLoad: { status, finalUrl: 'http://app.test/posts/2', hops: [] },
    }) as unknown as BrowserAttestationRecord
  const onDial = (dial: object) =>
    ({ fork: { universe: { kind: 'fork_scope', dial } } }) as unknown as Pick<RoundState, 'fork'>
  const fork = onDial({ kind: 'fork' })
  const write = { exchangeId: 'w', actorPersona: 'admin-a' } as RecordedProveExchange
  const pair = { vulnClass: 'xss_stored', probe: page('admin-b', 1), twin: null, write }

  it('holds for a peer admin whose stored execution has no clean twin, or only an error page', () => {
    assert.equal(lacksOnlyUsableTwin(fork, pair), true)
    assert.equal(lacksOnlyUsableTwin(fork, { ...pair, twin: page('admin-b', 0, 404) }), true)
  })

  it('every other guard still holds', () => {
    const no = {
      'a self-render': { ...pair, probe: page('admin-a', 1) },
      'a silent probe': { ...pair, probe: page('admin-b', 0) },
      'no write': { ...pair, write: undefined },
      'another class': { ...pair, vulnClass: 'xss_dom' },
      'a twin that called the binding': { ...pair, twin: page('admin-b', 1, 404) },
      'a usable twin': { ...pair, twin: page('admin-b', 0) },
    }
    for (const [name, other] of Object.entries(no))
      assert.equal(lacksOnlyUsableTwin(fork, other), false, name)
    assert.equal(lacksOnlyUsableTwin(onDial(CANONICAL_DIAL), pair), false, 'the live target')
  })
})

describe('a script that fails around its stored write (real prove host)', () => {
  const THROWS = "throw new Error('broke')"
  const JUDGED = 'coding_prove.script_fault.stored_execution.judged'
  const KERNEL: Extract<SeamVerdictPath, { kind: 'kernel' }> = {
    ...{ kind: 'kernel', probeExchangeId: null, proofExchanges: [] },
  }
  /** No evaluation is filed for the round: its error class alone decides the path. */
  const unfiled = {
    linkOf: () => assert.fail('the path is read before any linkage'),
    isUnjudged: () => true,
  }
  const pathOf = (outcome: Parameters<typeof seamVerdictPathOf>[0]) =>
    seamVerdictPathOf(outcome, KERNEL, unfiled).kind

  it("keeps the kernel's refusal of a privileged writer, and its Tier 2 lead", async () => {
    const shape = { ...OUTRANKED, afterProbe: THROWS }
    const { outcome, counters, rounds } = await provenRound(shape)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, PRIVILEGED)
    assert.equal(outcome.errorClass, undefined)
    assert.match(outcome.hint ?? '', /the script failed after its stored write .*broke/)
    assert.equal(pathOf(outcome), 'kernel')
    assert.equal(counters.filter(c => c === JUDGED).length, 1)
    assert.equal(rounds.length, 1)
    const { leads } = select(await savedRound({ ...rounds[0]!, shape }))
    assert.deepEqual(
      leads.map(l => l.reasonCode),
      [PRIVILEGED],
    )
  })

  it('TP twin: a low writer confirms, declared or universal, as xss_stored', async () => {
    for (const oracle of ['xss_stored', 'universal']) {
      const { outcome, counters } = await provenRound({ ...PEERS, oracle, afterProbe: THROWS })
      assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
      assert.equal(outcome.oracle, 'xss_stored')
      assert.ok(counters.includes(JUDGED))
    }
  })

  it('clean twin: a payload that never ran leaves the script error, and refutes nothing', async () => {
    const silent: readonly RoundShape[] = [
      { ...PEERS, page: 'drops_script', afterProbe: THROWS },
      { ...PEERS, afterWrite: THROWS },
      { ...PEERS, oracle: 'universal', afterWrite: THROWS },
    ]
    for (const shape of silent) {
      const { outcome, counters } = await provenRound(shape)
      assert.equal(outcome.confirmed, false)
      assert.equal(outcome.reasonCode, 'script_error', JSON.stringify(shape))
      assert.equal(outcome.errorClass, 'script_error')
      assert.equal(pathOf(outcome), 'pre_kernel')
      assert.ok(!counters.includes(JUDGED))
    }
  })

  it('a refused round, a trailing write and another oracle are never settled', async () => {
    const rewrite = "await kovo.user('writer').fetch('/posts', { method: 'POST', json: {} })"
    const unsettled: readonly (readonly [RoundShape, string])[] = [
      [{ ...PEERS, afterProbe: "kovo.mint('no_such_kind')" }, 'sandbox_api_misuse'],
      [{ ...PEERS, afterProbe: `${rewrite}; ${THROWS}` }, 'script_error'],
      [{ ...PEERS, oracle: 'cross_tenant_read', afterProbe: THROWS }, 'script_error'],
    ]
    for (const [shape, code] of unsettled) {
      const { outcome, counters, rounds } = await provenRound(shape)
      assert.equal(outcome.reasonCode, code, JSON.stringify(outcome))
      assert.equal(outcome.errorClass, 'script_error')
      assert.equal(rounds.length, 0, 'no kernel judged it')
      assert.ok(!counters.some(c => c.startsWith('coding_prove.script_fault.')))
    }
  })
})

describe("planStoredSinkArm: the judged view was the writer's own", () => {
  const persona = (id: string, privilege: StoredSinkPersona['privilege']): StoredSinkPersona => ({
    ...{ id, tenant: 't-a', privilege, rank: 1, roundVisible: true, seedMarkers: [] },
    distinctFromActor: id !== 'writer',
  })
  const personas = [
    persona('writer', 'privileged'),
    persona('viewer', 'privileged'),
    persona('low', 'low'),
  ]
  const write = {
    ...{ exchangeId: 'w', method: 'POST', pathAndQuery: '/posts', requestBody: '{}' },
    ...{ actorPersona: 'writer', actorTenant: 't-a', requestHeaders: {}, rawRequestHeaders: {} },
  } as unknown as RecordedProveExchange
  const plan = (view: StoredSinkView, w: RecordedProveExchange | null = write, who = personas) => {
    const surface = { kind: 'browser', probeSource: 'script_page', view } as const
    const planned = planStoredSinkArm({
      ...{ rejectCode: PRIVILEGED, write: w, personas: who, surface },
    })
    return planned.kind === 'declined'
      ? planned.reason
      : planned.steps.map(s => `${s.kind} ${s.persona}`)
  }
  const SELF: StoredSinkView = { kind: 'writer_self' }
  const OTHER: StoredSinkView = { kind: 'credentialed_or_unattested' }

  /** The view read off a real settled round, its page load sent as `viewer`. */
  const viewSeenBy = async (viewer: string): Promise<StoredSinkView> => {
    const { request } = await settledRound(OUTRANKED)
    assert.ok(request.family === 'browser_exec')
    const ledger = request.ledger.map(r =>
      r.exchangeId === request.probe ? { ...r, actorPersona: viewer } : r,
    )
    const sealed = { kind: 'armed', request: { ...request, ledger } }
    return storedSinkViewOf(sealed as unknown as SealedBrowserExecRound)
  }

  it('renders each distinct principal first, then replants as the low one', async () => {
    const view = await viewSeenBy('writer')
    assert.deepEqual(view, SELF)
    assert.deepEqual(plan(view), ['render_as viewer', 'render_as low', 'replant_as low'])
  })

  it("another principal's view is replanted at once, as before", async () => {
    const view = await viewSeenBy('viewer')
    assert.deepEqual(view, OTHER)
    assert.deepEqual(plan(view), ['replant_as low'])
  })

  it('keeps every decline', () => {
    const [writer, viewer] = personas
    assert.equal(plan(SELF, null), 'no_host_minted_committed_write')
    assert.equal(plan(SELF, write, [writer!]), 'no_low_or_anon_writer')
    assert.deepEqual(plan(SELF, write, [writer!, viewer!]), ['render_as viewer'])
    const keyed = { ...write, rawRequestHeaders: { authorization: 'Bearer x' } }
    // The script's own credential never rides a replay; a render sends no write.
    assert.deepEqual(plan(SELF, keyed), ['render_as viewer', 'render_as low'])
    assert.equal(plan(OTHER, keyed), 'write_carries_caller_auth_headers')
    // A socket write is never replayed as HTTP either: its render alone is planned.
    const socket = { ...write, method: 'WS' }
    assert.deepEqual(plan(SELF, socket), ['render_as viewer', 'render_as low'])
    assert.equal(plan(OTHER, socket), 'write_not_http_replayable')
  })
})

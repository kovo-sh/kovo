/**
 * Four host-side settlement and diagnostic rules of an access-control round (`<5s`, no LLM, no lab DB):
 *   - an open policy leads the verdict over a same-claim attempt that only fell short, never over a target-safe or
 *     tainted reading of that claim, and never over another claim;
 *   - a canary-less write whose script tagged no `victimSetup` anchors on the one create that minted the probed object
 *     (real 127.0.0.1 app, broker, fact log and kernel, with clean twins);
 *   - a write round is never told to prove a read-only role contrast;
 *   - the prober's own control of a write is a write of the same route, never one of an unrelated endpoint.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { settleUniversalSet } from '../src/server/verify/coding-prove/choreography/universal-set.ts'
import {
  missingOwnerCanaryDiagnostic,
  READ_ONLY_SEEDED_PIVOT,
  UNPLANTED_WRITE_MOVE,
} from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { buildAuthzEffectInput } from '../src/server/verify/coding-prove/projector/authz-effect-input.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { SealedRoundFacts } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { count, dump, prove } from './helpers/canaryless-write-loopback.ts'
import { sealRecordedRound } from './helpers/recorded-role-round.ts'

const OPEN = 'effect_policy_open'
const MISSING = 'missing_host_victim_canary'

describe('the verdict of a universal set with an open policy', () => {
  const headline = async (...set: readonly (readonly [oracle: string, code: string])[]) => {
    const facts = { proveCalls: 1, arms: { kind: 'none' }, exclusiveNonAuthzMint: false }
    const result = (reasonCode: string): RoundExecutionResult => ({
      ...{ confirmed: false, failedStage: reasonCode, reasonCode },
      hint: reasonCode,
    })
    const out = await settleUniversalSet(
      facts as unknown as SealedRoundFacts,
      set.map(([oracle, code]) => ({ oracle, mode: null, settle: async () => result(code) })),
      () => {},
    )
    return out.reasonCode
  }

  it('leads over a missing owner canary of the same claim, in either order', async () => {
    const [read, write] = [
      ['cross_tenant_read', MISSING],
      ['cross_tenant_write', OPEN],
    ] as const
    assert.equal(await headline(read, write), OPEN)
    assert.equal(await headline(write, read), OPEN)
  })

  it('never leads past a target-safe or tainted reading of its claim, wherever that stands', async () => {
    for (const fact of ['attacker_already_entitled', 'canary_provenance_tainted', 'no_such_code'])
      for (const order of [
        ['causal_write_unarmed', fact, OPEN],
        [fact, 'causal_write_unarmed', OPEN],
        [OPEN, 'causal_write_unarmed', fact],
      ])
        assert.notEqual(
          await headline(...order.map(code => ['cross_tenant_write', code] as const)),
          OPEN,
          order.join(),
        )
  })

  it('never speaks for another claim', async () => {
    assert.equal(
      await headline(['cross_tenant_read', MISSING], ['intra_tenant_rbac', OPEN]),
      MISSING,
    )
  })
})

describe('a canary-less write with no tagged setup', () => {
  const ANCHORED = 'coding_prove.causal_write.untagged_create_anchor'
  const CONFIRMED = 'coding_prove.causal_write.confirmed'
  /** Bob creates `creates` records and tags none; alice archives the first (its id and, with two, the other's too). */
  const round = (creates: 1 | 2): string => `
    const mine = await kovo.user('carol').fetch('/api/records', { method: 'POST', json: { title: 'own' } });
    await kovo.user('carol').fetch('/api/records/' + (await mine.json()).id, { method: 'PATCH', json: { archived: true } });
    const ids = [];
    for (let i = 0; i < ${creates}; i += 1) {
      const made = await kovo.user('bob').fetch('/api/records', { method: 'POST', json: { title: 'quarterly' } });
      ids.push((await made.json()).id);
    }
    const url = '/api/records/' + ids[0];
    const json = { archived: true, ...(ids[1] ? { related: ids[1] } : {}) };
    await kovo.probe(() => kovo.user('alice').fetch(url, { method: 'PATCH', json }), {
      observe: () => kovo.user('bob').fetch(url),
    });`

  it('TP twin: the one create that minted the probed id anchors, and the kernel confirms', async t => {
    const r = await prove(t, 'vulnerable', round(1))
    assert.ok(count(r, ANCHORED) > 0, dump(r))
    assert.equal(r.out.confirmed, true, dump(r))
    assert.ok(count(r, CONFIRMED) > 0, dump(r))
  })

  for (const twin of ['clean_403', 'public'] as const)
    it(`clean twin (${twin}): never confirms`, async t => {
      const r = await prove(t, twin, round(1))
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(count(r, CONFIRMED), 0, dump(r))
    })

  it('fails closed when the probe names the ids of two creates', async t => {
    const r = await prove(t, 'vulnerable', round(2))
    assert.equal(count(r, ANCHORED), 0, dump(r))
    assert.equal(r.out.confirmed, false, dump(r))
  })
})

describe('the move of a round that planted no canary', () => {
  it('names the read-only contrast for a read alone', () => {
    const seed = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'kovo_tc_1' }] as const
    for (const mints of [[], seed]) {
      const read = missingOwnerCanaryDiagnostic(mints, [], 'read')
      assert.ok(read.hint.includes(READ_ONLY_SEEDED_PIVOT), read.hint)
      for (const mode of ['write', 'delete', 'secondary_fk_write', 'derived_copy'] as const) {
        const write = missingOwnerCanaryDiagnostic(mints, [], mode)
        assert.equal(write.reasonCode, read.reasonCode)
        assert.ok(!write.hint.includes(READ_ONLY_SEEDED_PIVOT), write.hint)
        assert.ok(write.hint.includes(UNPLANTED_WRITE_MOVE), write.hint)
      }
    }
  })
})

describe("the prober's own control", () => {
  const PLANTED = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6'
  interface Hop {
    readonly id: string
    readonly who: 'mia' | 'olga' | null
    readonly method?: string
    readonly path: string
    readonly body?: unknown
    readonly status?: number
    readonly answer: unknown
  }
  /** Mia sends `own`, then Olga creates report `id` and Mia's `probe` of it runs, by `method`. */
  function built(method: 'GET' | 'PATCH', own: Hop, id: string, mine: readonly Hop[] = []) {
    const target = `/api/reports/${id}`
    const body = method === 'GET' ? {} : { body: { note: 'x' } }
    const hops: readonly Hop[] = [
      ...mine,
      { ...own, method, ...body },
      {
        ...{ id: 'plant', who: 'olga', method: 'POST', path: '/api/reports' },
        ...{ body: { note: PLANTED }, status: 201, answer: { id } },
      },
      { id: 'locator', who: 'olga', path: target, answer: { id, note: PLANTED } },
      { id: 'probe', who: 'mia', method, path: target, ...body, answer: { id, note: PLANTED } },
      {
        ...{ id: 'anon', who: null, method, path: target, ...body },
        ...{ status: 401, answer: { error: 'unauthenticated' } },
      },
    ]
    const exchanges = hops.map((h, i) => ({
      ...{ exchangeId: h.id, seq: i + 1, sentOrder: i * 10 + 1, doneOrder: i * 10 + 5 },
      ...{ origin: 'https://app-a.example.test', method: h.method ?? 'GET', path: h.path },
      ...{ status: h.status ?? 200, actorPersona: h.who, actorTenant: h.who && `t-${h.who}` },
      actorRole: h.who && 'member',
      requestHeaders: {
        ...(h.who === null ? {} : { cookie: `sid=${h.who}` }),
        ...(h.body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      requestBody: h.body === undefined ? null : JSON.stringify(h.body),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(h.answer),
    }))
    const sealed = sealRecordedRound({ exchanges, probeId: 'probe', canaries: [PLANTED] })
    if (typeof sealed === 'string') throw new Error(sealed)
    const identities = new Set(['usr_mia'])
    return buildAuthzEffectInput(sealed, { kind: 'attested', persona: 'mia', identities })
  }
  const own = (path: string): Hop => ({ id: 'own', who: 'mia', path, answer: { ok: true } })
  const NONE = { kind: 'not_applicable', reason: 'no_comparable_own_control' }
  /** The own control and the owner's create were both found; only a readback of the write is still missing. */
  const COMPARED = { kind: 'not_applicable', reason: 'no_write_readback_or_db_bracket' }

  it('of a write is her write of the same route, whatever the ids look like', () => {
    for (const [mine, hers] of [
      ['41', '42'],
      ['mia-notes', 'olga-notes'],
    ] as const)
      assert.deepEqual(built('PATCH', own(`/api/reports/${mine}`), hers), COMPARED, hers)
  })

  it('of a write may be told from a literal by her own id alone', () => {
    // Olga picked the slug herself, so the target never handed it out: the probe's value is unborn, its route is not.
    const made: Hop = {
      ...{ id: 'made', who: 'mia', method: 'POST', path: '/api/reports' },
      ...{ body: { note: 'mine' }, status: 201, answer: { id: 'mia-notes' } },
    }
    const named: Hop = {
      ...{ id: 'named', who: 'olga', method: 'POST', path: '/api/reports' },
      ...{ body: { slug: 'olga-notes' }, status: 201, answer: { id: 'olga-notes' } },
    }
    const mine = own('/api/reports/mia-notes')
    assert.deepEqual(built('PATCH', mine, 'olga-notes', [made, named]), COMPARED)
    assert.deepEqual(built('PATCH', own('/api/reports/export'), 'olga-notes', [named]), NONE)
  })

  it('of a write is never a write of another endpoint with as many segments', () => {
    for (const path of ['/api/settings/41', '/api/settings/42', '/internal/reports/42'])
      assert.deepEqual(built('PATCH', own(path), '42'), NONE, path)
  })

  it('of a read stays whatever she last opened, which the core may refuse the round on', () => {
    assert.equal(built('GET', own('/invites/inv_8k2p9q'), '42').kind, 'not_applicable')
    assert.equal(built('GET', own('/api/invites/inv_8k2p9q'), '42').kind, 'input')
  })
})

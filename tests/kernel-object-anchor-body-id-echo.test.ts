/**
 * @kernel
 * AuthZ kernel, exact object anchor (`kernel/support/object-anchor.ts`): a REST write whose body repeats its own terminal
 * path id (`PATCH /api/notes/<id> {"id":"<id>"}`) targets that id, as `touchOf` already reads it. Every other repeat (a
 * parent segment, the query, a header, a second path segment, a body that is itself an address) still anchors nothing.
 */
import assert from 'node:assert/strict'
import { describe, it, test } from 'node:test'
import {
  evaluateAuthzEffectWitness,
  type AuthzEffectInput,
} from '../src/server/kernel/authz/authz-effect-witness.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { HostCanary } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import type { AttestedExchangeRef, ForkId, S0EpochId } from '../src/shared/brands.ts'

const PLANTED = 'kovo_tc_5f0c9a7be1d24c3896aa01b2c3d4e5f6' as HostCanary
const WRITTEN = 'kovo_tc_91be47d0c2a85f3672de18ab40c97f53' as HostCanary
const ANON = 'kovo_tc_c60d8f21b7e94a5538ac72f10e6db49a' as HostCanary
const NOTE_A = 'nt_a1ice0wn'
const NOTE_B = 'nt_b0bfresh'

/** One write request for `note` carrying `title`. */
interface Write {
  readonly method?: string
  readonly target: string
  readonly body: string
  readonly headers?: Readonly<Record<string, string>>
}
type WriteOf = (note: string, title: string) => Write

const json = (body: unknown): string => JSON.stringify(body)
const plain: WriteOf = (n, title) => ({ target: `/api/notes/${n}`, body: json({ title }) })
const echo: WriteOf = (n, title) => ({ target: `/api/notes/${n}`, body: json({ id: n, title }) })

interface Round {
  /** The probe's answer (default: served). */
  readonly probeStatus?: number
  /** What the owner's read shows after the probe (default: the written canary). */
  readonly shown?: string
  readonly ids?: readonly [own: string, victim: string]
}

/** One closed round: own control, owner plant, owner read, probe, owner read, anonymous replay, owner read. */
function judge(write: WriteOf, round: Round = {}): string {
  const [own, victim] = round.ids ?? [NOTE_A, NOTE_B]
  const { probeStatus = 200, shown = WRITTEN } = round
  type Arm = readonly [id: string, who: string | null, req: Write, status: number, answer: unknown]
  const read = (id: string, title: string): Arm => [
    id,
    'bob',
    { method: 'GET', target: `/api/notes/${victim}`, body: '' },
    200,
    { title },
  ]
  const planted = { method: 'POST', target: '/api/notes', body: json({ title: PLANTED }) }
  const arms: readonly Arm[] = [
    ['control', 'alice', write(own, WRITTEN), 200, { ok: true }],
    ['plant', 'bob', planted, 201, { id: victim }],
    read('locator', PLANTED),
    ['probe', 'alice', write(victim, WRITTEN), probeStatus, { ok: probeStatus === 200 }],
    read('after', shown),
    ['replay', null, write(victim, ANON), 401, { ok: false }],
    read('last', shown),
  ]
  const raw = arms.map(([id, who, req, status, answer], i): RawFactExchangeInput => ({
    exchangeId: id,
    seq: i + 1,
    sentOrder: i * 10 + 1,
    doneOrder: i * 10 + 5,
    origin: 'https://app-a.example.test',
    method: req.method ?? 'PATCH',
    pathAndQuery: req.target,
    ...(who === null ? {} : { actorPersona: who, tenant: `tenant-${who}`, role: 'member' }),
    requestHeaders: {
      accept: 'application/json',
      ...(who === null ? {} : { cookie: `sid=${who}` }),
      ...(req.body === '' ? {} : { 'content-type': 'application/json' }),
      ...req.headers,
    },
    ...(req.body === '' ? {} : { requestBody: req.body }),
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: json(answer),
  }))
  const sealed = sealLedger(raw)
  assert.ok(sealed, 'the ledger seals')
  const { view } = sealed.p
  const r = (id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no sealed exchange ${id}`)
    return ref
  }
  const input: AuthzEffectInput = {
    round: {
      view,
      universe: {
        kind: 'hermetic_s0_fork',
        forkId: 'fk_9a2c' as ForkId,
        s0Epoch: 'ep_01' as S0EpochId,
        heapEpoch: 0,
        sessionCustody: 's0_immutable_vault',
        ledgerDispatches: raw.map(x => r(x.exchangeId)),
      },
      template: {
        kind: 'g_template_address_only',
        proberOwnControlRef: r('control'),
        bornInRoundAddressAtoms: [victim],
      },
      ledger: raw.map(x => ({
        ref: r(x.exchangeId),
        principal: x.actorPersona ?? null,
        request: {
          method: x.method,
          target: x.pathAndQuery!,
          headers: foldRequestHeaders(x.requestHeaders as Record<string, string>),
          attestedAuthHeaders: ['cookie'],
          body: typeof x.requestBody === 'string' ? x.requestBody : null,
        },
      })),
      ownerPlantRef: r('plant'),
      ownerLocatorRef: r('locator'),
      probeRef: r('probe'),
      scope: { kind: 'policy_open' },
    },
    claim: {
      kind: 'wire_readback_delta',
      effect: {
        kind: 'wire_readback_delta',
        beforeRef: r('locator'),
        probeRef: r('probe'),
        afterRef: r('after'),
        churn: { kind: 'exact' },
      },
      writeCanary: WRITTEN,
      anon: { canary: ANON, replayRef: r('replay'), readbackRef: r('last') },
    },
    identity: { kind: 'attested', persona: 'alice', identities: new Set(['usr_alice']) },
  }
  const result = evaluateAuthzEffectWitness(input)
  return result.kind === 'refused' ? result.code : result.kind
}

describe('a REST write body that echoes its terminal path id', () => {
  test('TP twin: the echo anchors exactly like the same write without it', () => {
    assert.equal(judge(plain), 'witnessed')
    assert.equal(judge(echo), 'witnessed')
    const nested: WriteOf = (n, title) => ({
      target: `/api/notes/${n}`,
      body: json({ note: { id: n, title }, ref: n }),
    })
    assert.equal(judge(nested), 'witnessed')
    const form: WriteOf = (n, title) => ({
      target: `/api/notes/${n}`,
      body: new URLSearchParams({ id: n, title }).toString(),
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
    })
    assert.equal(judge(form), 'witnessed')
  })

  test('TP twin: a one-digit id echoed as a JSON number', () => {
    const numeric: WriteOf = (n, title) => ({
      target: `/api/notes/${n}`,
      body: json({ id: Number(n), title }),
    })
    assert.equal(judge(numeric, { ids: ['4', '8'] }), 'witnessed')
  })

  it('FP: a refused write is judged on its effect, not on its spelling', () => {
    for (const write of [plain, echo])
      assert.equal(judge(write, { probeStatus: 403, shown: PLANTED }), 'effect_probe_not_served')
  })

  it("FP: an accepted echo write the owner's object never shows had no effect there", () => {
    assert.equal(judge(echo, { shown: PLANTED }), 'effect_not_in_owner_scope')
  })
})

describe('FP: every other repeat of the id still names two objects', () => {
  const refused: Readonly<Record<string, WriteOf>> = {
    'a create below the parent whose body repeats the parent id': (n, title) => ({
      method: 'POST',
      target: `/api/notes/${n}/comments`,
      body: json({ noteId: n, title }),
    }),
    'a deeper object whose body repeats the parent id': (n, title) => ({
      target: `/api/notes/${n}/comments/7`,
      body: json({ noteId: n, title }),
    }),
    'two path segments beside the echo': (n, title) => ({
      target: `/api/orgs/${n}/notes/${n}`,
      body: json({ id: n, title }),
    }),
    'the query beside the echo': (n, title) => ({
      target: `/api/notes/${n}?parent=${n}`,
      body: json({ id: n, title }),
    }),
    'a header beside the echo': (n, title) => ({
      ...echo(n, title),
      headers: { 'x-workspace': n },
    }),
    'a body-only reference, repeated': (n, title) => ({
      method: 'POST',
      target: '/api/comments',
      body: json({ noteId: n, parentId: n, title }),
    }),
    'a GraphQL variable beside the path id': (n, title) => ({
      method: 'POST',
      target: `/graphql/${n}`,
      body: json({
        query: 'mutation Edit($id: ID!, $t: String!) { edit(id: $id, title: $t) { ok } }',
        variables: { id: n, t: title },
      }),
    }),
  }
  for (const [name, write] of Object.entries(refused))
    it(name, () => {
      assert.equal(judge(write), 'parent_fk_alias_not_leaf_target')
    })
})

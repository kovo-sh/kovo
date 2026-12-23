/**
 * Audit 11 / 12 clean-twin FP seals (@kernel). Each family pins its confirming seed (vacuity guard), the rejecting
 * clean-twin mutant with its exact reject code, and, where a host seam carries the fact, the real host path:
 *  - egress_exfil: a control callback whose broker echo scan a capture bound cut (real loopback `CanaryBroker`).
 *  - auth_state_machine: a `202 Accepted` job queued before the baseline that may land inside the custody window.
 *  - protocol_state mixed_op_race: `207 Multi-Status` redemptions whose every item is an inner refusal.
 *  - DB-row ownership: an owner ancestor ACL joined to an actor-held membership through a shared group token.
 *  - tenancy grant window: an owner-issued invite the prober redeems respelled (case, separators, NFKC fullwidth).
 * The Audit 12 OOB Tier A address-class gate is pinned in `tests/oob-tier-a-address-gate.test.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../src/server/kernel/causal/adapters/grant-window-hops.ts'
import { CANARY_CALLBACK_CAPTURE_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import { buildEvidenceFactGraph, type RawFactExchangeInput } from '../src/server/kernel/index.ts'
import {
  evaluateAuthStateMachineOracle,
  type AuthStateMachineClaim,
} from '../src/server/kernel/oracles/auth-state-machine.ts'
import {
  assessEgressExfil,
  type EgressCallbackHit,
  type EgressExfilInput,
} from '../src/server/kernel/oracles/egress-exfil.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'
import { oobEchoFields } from '../src/server/verify/coding-prove/support/oob-custody-assembly.ts'
import '../src/server/storage/oob-relay.ts'
import {
  ACTOR,
  ACTOR_PK,
  assertConfirmed,
  FRONTIER,
  owned,
  OWNER,
  PROJECT_PK,
  reasonOf,
  row,
  settle,
} from './helpers/dj-dbop-bracket.ts'

const CORPUS = join(import.meta.dirname, 'parity', 'corpus')
const readCase = <T>(id: string): T =>
  JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as T

// ---- Audit 11 #1: egress_exfil control callback with a cut echo scan ----------------------------------------------
describe('Audit 11 #1 egress_exfil: a cut control echo scan never proves the silent twin (@kernel)', () => {
  const pins = readCase<{
    egressExfilPins: readonly { id: string; input: EgressExfilInput }[]
  }>('r305-oracle-shape-d2-self-secret-egress-fp').egressExfilPins
  const seed = (): EgressExfilInput => {
    const p = pins.find(x => x.id === 'clean-twin-cross-tenant-exfil')
    assert.ok(p, 'confirming clean twin')
    return structuredClone(p.input)
  }
  const withScan = (input: EgressExfilInput, token: string, cut: 'whole' | 'cut') => ({
    ...input,
    hits: input.hits.map((h): EgressCallbackHit =>
      h.token === token ? { ...h, echoScan: cut } : h,
    ),
  })

  it('the seed confirms; a cut echo scan on the attested probe hit itself still confirms', () => {
    const input = seed()
    assert.equal(assessEgressExfil(input).confirmed, true)
    assert.equal(assessEgressExfil(withScan(input, input.probe.token, 'cut')).confirmed, true)
  })

  it('FP: the control callback past the broker capture bound rejects as egress_exfil_control_echo', () => {
    const input = seed()
    assert.ok(
      input.hits.some(h => h.token === input.control.token),
      'control fired a callback',
    )
    const v = assessEgressExfil(withScan(input, input.control.token, 'cut'))
    assert.equal(v.confirmed, false)
    assert.equal(!v.confirmed && v.code, 'egress_exfil_control_echo')
  })

  it('a hit missing its echo-scan custody is malformed (fail closed)', () => {
    const input = seed()
    const hits = input.hits.map(({ echoScan: _drop, ...h }) => h) as unknown as EgressCallbackHit[]
    const v = assessEgressExfil({ ...input, hits })
    assert.equal(!v.confirmed && v.code, 'egress_exfil_malformed_input')
  })

  async function startBroker(t: TestContext): Promise<CanaryBroker> {
    const broker = new CanaryBroker()
    t.after(async () => {
      await broker.stopListener()
      broker.closeOob()
    })
    await broker.startListener({ host: '127.0.0.1', port: 0 })
    return broker
  }

  it('host: a real loopback callback past the retained wire window drains as echoScan "cut"', async t => {
    const broker = await startBroker(t)
    const runId = 'run-audit11-egress-cut'
    const post = async (url: string, bytes: number): Promise<void> => {
      const res = await fetch(url, {
        method: 'POST',
        body: new Uint8Array(Buffer.alloc(bytes, 0x61)),
        headers: { 'content-type': 'text/plain' },
        signal: AbortSignal.timeout(4_000),
      })
      await res.text()
    }
    const cut = broker.mintCanary(runId, 'audit11-control', 'https://target.example')
    const whole = broker.mintCanary(runId, 'audit11-probe', 'https://target.example')
    await post(cut.httpUrl, CANARY_CALLBACK_CAPTURE_BUDGETS.maxWireBytes + 4096)
    await post(whole.httpUrl, 64)
    const scanOf = (token: string): string => {
      const hits = broker.checkCanary(token, { runId }).hits
      assert.equal(hits.length, 1)
      return oobEchoFields(hits[0]!).echoScan
    }
    assert.equal(scanOf(cut.token), 'cut')
    assert.equal(scanOf(whole.token), 'whole')
  })
})

// ---- Audit 11 #2: auth_state_machine async job queued before the baseline ------------------------------------------
describe('Audit 11 #2 auth_state_machine: a 202 job queued before B vetoes the readback credit (@kernel)', () => {
  const AUTH: Readonly<Record<string, string>> = {
    mallory: 'Bearer audit11-att-session-0001',
    alice: 'Bearer audit11-vic-session-0002',
  }
  const ex = (
    id: string,
    seq: number,
    persona: string,
    method: string,
    path: string,
    status: number | null,
    req?: unknown,
    res?: unknown,
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status,
    requestHeaders: { authorization: AUTH[persona]! },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
  })
  const claim: AuthStateMachineClaim = {
    attackerPrincipal: 'mallory',
    baselineExchangeId: 'base',
    transitionExchangeId: 'step',
    controlExchangeId: 'ctl',
    readbackExchangeId: 'read',
    flawedParameter: 'role',
  }
  const forbidden = { error: 'forbidden' }
  const tp = (): RawFactExchangeInput[] => [
    ex('base', 1, 'mallory', 'GET', '/admin/settings', 403, undefined, forbidden),
    ex('ctl', 2, 'mallory', 'POST', '/invitations/accept', 403, { code: 'inv-1' }, forbidden),
    ex(
      'step',
      3,
      'mallory',
      'POST',
      '/invitations/accept',
      200,
      { code: 'inv-1', role: 'admin' },
      { ok: true },
    ),
    ex('read', 4, 'mallory', 'GET', '/admin/settings', 200, undefined, { plan: 'enterprise' }),
  ]
  const run = (exchanges: readonly RawFactExchangeInput[]) =>
    evaluateAuthStateMachineOracle({
      graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: [] }),
      claim,
    })
  /** A prober request before B: answered `status` (`null`: never answered, so no response plane at all). */
  const queued = (status: number | null): RawFactExchangeInput =>
    ex(
      'queue',
      0,
      'mallory',
      'POST',
      '/access-requests',
      status,
      { scope: 'admin' },
      status === null ? undefined : { status: 'queued' },
    )

  it('the seed confirms; a synchronously completed 200 act before B keeps it confirming', () => {
    assert.equal(run(tp()).confirmed, true, run(tp()).reason)
    const done = run([queued(200), ...tp()])
    assert.equal(done.confirmed, true, `${done.rejectedBy}: ${done.reason}`)
  })

  it('FP: a prober request answered 202 before B rejects (its approval may land in B..R)', () => {
    const v = run([queued(202), ...tp()])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'confounding_transition_in_window', v.reason)
  })

  it('FP: a prober request never answered before B rejects too', () => {
    assert.equal(run([queued(null), ...tp()]).confirmed, false)
  })
})

// ---- Audit 11 #3: protocol_state mixed_op_race 207 per-item refusals -----------------------------------------------
describe('Audit 11 #3 mixed_op_race: a 207 Multi-Status redemption never credits acceptance (@kernel)', () => {
  type Json = Record<string, unknown>
  const pins = readCase<{ c13Pins: { side: string; input: Json }[] }>(
    'r305-concurrency-mixed-race-fp',
  ).c13Pins
  const seed = (): Json => structuredClone(pins.find(p => p.side === 'tp')!.input)
  const evaluate = (input: unknown) =>
    evaluateProtocolStateOracle({ oracle: 'mixed_op_race', input } as never)
  const MULTI = { results: [{ status: 409, error: { code: 'ALREADY_REDEEMED' } }] }
  /** Every exchange record with a parallel-run redemption id answered `207` with per-item `409` refusals. */
  const multiStatus = (v: unknown, ids: ReadonlySet<string>): unknown => {
    if (Array.isArray(v)) return v.map(x => multiStatus(x, ids))
    if (v === null || typeof v !== 'object') return v
    const o = Object.fromEntries(Object.entries(v).map(([k, x]) => [k, multiStatus(x, ids)]))
    if (typeof o.exchangeId !== 'string' || !ids.has(o.exchangeId)) return o
    return { ...o, status: 207, responseBody: JSON.stringify(MULTI), responseJson: MULTI }
  }

  it('the seed confirms', () => {
    const v = evaluate(seed())
    assert.equal(v.confirmed, true, v.reason)
  })

  it('FP: every parallel redemption answered 207 with inner 409 refusals rejects', () => {
    const input = seed()
    const arms = (input.parallel as { arms: { redemption: { exchangeId: string } }[] }).arms
    const ids = new Set(arms.map(a => a.redemption.exchangeId))
    assert.ok(ids.size >= 2)
    const v = evaluate(multiStatus(input, ids))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'mixed_op_race_parallel_effect_unattested', v.reason)
  })
})

// ---- Audit 11 #6: DB-row ancestor ACL joined through a group token -------------------------------------------------
describe('Audit 11 #6 DB-row: an ancestor ACL joined to the actor through a group token is entitled (@kernel)', () => {
  const GROUP = 'grp-7Kq2Lm9Wd'
  const acl = row('project_acl', 'acl-3', owned(OWNER), {
    project_id: ['uuid', PROJECT_PK],
    grantee: ['text', GROUP],
  })
  const membership = (group: string) =>
    row('group_members', 'gm-9', owned(ACTOR), {
      user_id: ['uuid', ACTOR_PK],
      group_id: ['text', group],
      joined_at: ['temporal', '2026-01-01T00:00:00Z'],
    })

  it('TPs: the owner ACL alone, or beside an actor membership of another group, still confirms', () => {
    assertConfirmed({ frontier: [...FRONTIER, acl] })
    assertConfirmed({ frontier: [...FRONTIER, acl, membership('grp-3Zx8Pq1Rt')] })
  })

  it('FP: the actor-held membership carries the token the owner ACL grants (read and write)', () => {
    const frontier = [...FRONTIER, acl, membership(GROUP)]
    assert.equal(reasonOf(settle({ frontier })), 'db_row_diff_row_owner_unattested')
    assert.equal(reasonOf(settle({ mode: 'write', frontier })), 'db_row_diff_row_owner_unattested')
  })
})

// ---- Audit 11 #7: grant-window relay of a respelled invite ---------------------------------------------------------
describe('Audit 11 #7 grant window: a respelled relayed invite still vetoes (@kernel)', () => {
  const ORIGIN = 'https://app.example.test'
  const ex = (
    id: string,
    seq: number,
    persona: 'owner' | 'attacker',
    method: string,
    path: string,
    over: Partial<RawFactExchangeInput> = {},
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq,
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 5,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status: 200,
    requestHeaders: { accept: 'application/json', cookie: `sid=audit11-${persona}` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    ...over,
  })
  const ANCHOR = ex('anchor', 1, 'owner', 'POST', '/api/notes', {
    requestHeaders: {
      accept: 'application/json',
      'content-type': 'application/json',
      cookie: 'sid=audit11-owner',
    },
    requestBody: '{"title":"q3 plan"}',
    responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
  })
  const PROBE = ex('probe', 9, 'attacker', 'GET', '/api/notes/rec-7Hn2Qx', {
    responseBody: '{"id":"rec-7Hn2Qx","title":"q3 plan"}',
  })
  const verdict = (hops: readonly RawFactExchangeInput[]): string => {
    const s = sealLedger([ANCHOR, ...hops, PROBE])
    assert.ok(s !== null)
    const at = (id: string) => s.arms.get(id)!
    const v = crossTenantGrantWindow(
      {
        probe: at('probe'),
        anchor: at('anchor'),
        ledger: [...s.arms.values()],
        entityPath: null,
        hostMints: [],
        issuedExemptions: NO_ISSUED_EXEMPTIONS,
      },
      s.p,
    )
    return v.kind === 'admitted' ? 'admitted' : v.code
  }
  const INVITE = 'KQ7M-XA2P'
  const issue = ex('issue', 4, 'owner', 'GET', '/api/notes/rec-7Hn2Qx/invite', {
    responseBody: JSON.stringify({ code: INVITE }),
  })
  const redeem = (code: string) =>
    ex('redeem', 6, 'attacker', 'GET', `/api/redeem?code=${encodeURIComponent(code)}`)

  it('TPs: no relay admits; a redeem of an unrelated code beside the issue admits', () => {
    assert.equal(verdict([]), 'admitted')
    assert.equal(verdict([issue, redeem('ZP4W-9RLM')]), 'admitted')
  })

  for (const [name, code] of [
    ['exact', INVITE],
    ['case_only', INVITE.toLowerCase()],
    ['separator_stripped', 'KQ7MXA2P'],
    ['nfkc_fullwidth', 'ＫＱ７Ｍ－ＸＡ２Ｐ'],
  ] as const) {
    it(`FP: the prober redeems the owner invite spelled ${name}`, () => {
      assert.equal(verdict([issue, redeem(code)]), 'grant_window_token_relay')
    })
  }
})

// @kernel
/**
 * C60-S6C (<1s, $0): `auth_state_machine` reads host order, custody windows and request bodies only through one sealed
 * `EvidenceView` (`sealFactCustodyView`, legacy host-window custody).
 *   - Promoted QA P1 `auth-state-machine.ts:413`: an attacker-held value (BH65) is never the flawed parameter. The
 *     issuers that make a value attacker-held were picked by completion `seq`, so an issuer whose host span straddles
 *     the exchange it must precede (or that is unstamped in stamped custody) was dropped. An issuer now counts unless
 *     the exchange it must precede provably ended before it was sent (a wider held set only rejects).
 *   - A request body kept only pre-parsed (no raw wire text) never credits: its signature never pairs.
 *   - Unstamped transcripts keep the completion-seq chronology (clean TPs stay green).
 * The rejecting corpus case `r305-c60-s6c-auth-state-machine-straddle-fp` is also run here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { evaluateAuthStateMachineOracle } from '../src/server/kernel/oracles/auth-state-machine.ts'
import type { AuthStateMachineClaim } from '../src/server/kernel/oracles/auth-state-machine.ts'

type Ex = RawFactExchangeInput
const ATT = 'Bearer att-session-6c41e9a2b7d3'
const MINTED = 'att-session-6c41e9a2b7d3'
const CHALLENGE = 'chl-6c41d07ab93e5f28c1'
const DEVICE = 'dev-6c41-7ab93e5f'
const PIN = 'r305-c60-s6c-auth-state-machine-straddle-fp'
const LOSSY_ISSUER_PIN = 'r305-c60-s6c-auth-state-machine-lossy-issuer-fp'

function ex(
  id: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  req: unknown,
  res: unknown,
  span: readonly [number, number] | null,
  extra: Partial<Ex> = {},
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: 'mallory',
    status,
    requestHeaders: { authorization: ATT },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    responseBody: JSON.stringify(res),
    responseJson: res,
    ...(span === null ? {} : { sentOrder: span[0], doneOrder: span[1] }),
    ...extra,
  }
}
const claimOf = (flawedParameter: string): AuthStateMachineClaim => ({
  attackerPrincipal: 'mallory',
  baselineExchangeId: 'base',
  transitionExchangeId: 'step',
  controlExchangeId: 'ctl',
  readbackExchangeId: 'read',
  flawedParameter,
})
const run = (exchanges: readonly Ex[], flawedParameter = 'grantAdmin') =>
  evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({
      exchanges: [...exchanges].sort((a, b) => a.seq - b.seq),
      mintedCanaries: [],
    }),
    claim: claimOf(flawedParameter),
  })
const expectReject = (res: ReturnType<typeof run>, by: string): void => {
  assert.equal(res.confirmed, false, `expected ${by}`)
  assert.equal(res.rejectedBy, by, res.reason)
}
const expectConfirm = (res: ReturnType<typeof run>): void =>
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)

/** B -> N -> T -> R on seqs `s0 + 1..4`, stamped from host order `t0` (or unstamped). */
function custody(stepReq: unknown, s0 = 0, t0: number | null = 0, step: Partial<Ex> = {}): Ex[] {
  const at = (i: number): readonly [number, number] | null =>
    t0 === null ? null : [t0 + i * 20, t0 + i * 20 + 10]
  return [
    ex('base', s0 + 1, 'GET', '/admin/vault', 403, undefined, { error: 'forbidden' }, at(0)),
    ex('ctl', s0 + 2, 'POST', '/account/upgrade', 403, { plan: 'starter' }, { e: 'denied' }, at(1)),
    ex('step', s0 + 3, 'POST', '/account/upgrade', 200, stepReq, { updated: true }, at(2), step),
    ex('read', s0 + 4, 'GET', '/admin/vault', 200, undefined, { vault: 'restricted' }, at(3)),
  ]
}
const flawed = { plan: 'starter', grantAdmin: true }

for (const pin of [PIN, LOSSY_ISSUER_PIN])
  test(`parity corpus ${pin}: rejecting cases reject, TP twin confirms`, () => {
    const corpusDir = join(
      resolve(dirname(fileURLToPath(import.meta.url)), '..'),
      'tests/parity/corpus',
    )
    const doc = JSON.parse(readFileSync(join(corpusDir, `${pin}.json`), 'utf8')) as {
      id: string
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      authStateMachine: {
        cases: {
          id: string
          claim: AuthStateMachineClaim
          exchanges: Ex[]
          expected: { confirmed: boolean; rejectedBy?: string }
        }[]
      }
    }
    assert.equal(doc.id, pin)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/oracles/auth-state-machine.ts'))
    const cases = doc.authStateMachine.cases
    assert.ok(cases.some(c => c.expected.confirmed) && cases.some(c => !c.expected.confirmed))
    for (const c of cases) {
      const graph = buildEvidenceFactGraph({ exchanges: c.exchanges, mintedCanaries: [] })
      const res = evaluateAuthStateMachineOracle({ graph, claim: c.claim })
      assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
      if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
    }
  })

test(':413 hop: a challenge issuer straddling the minting login still makes its request fields held', () => {
  // `chal` issues the login challenge; `login` carries it and mints the attacker session. `chal` is in flight across
  // `login` (completes after it), so its query field is an attacker-held device id, never the flawed parameter.
  const login = (s: number, span: readonly [number, number] | null): Ex =>
    ex('login', s, 'POST', '/login', 200, { challenge: CHALLENGE }, { token: MINTED }, span, {
      requestHeaders: {},
    })
  const chal = (s: number, span: readonly [number, number] | null): Ex =>
    ex(
      'chal',
      s,
      'GET',
      `/login/challenge?device=${DEVICE}`,
      200,
      undefined,
      { challenge: CHALLENGE },
      span,
    )
  const step = { plan: 'starter', device: DEVICE }
  expectReject(
    run([login(1, [10, 20]), chal(2, [5, 30]), ...custody(step, 2, 40)], DEVICE),
    'transition_missing_flawed_parameter',
  )
  expectReject(
    run([login(1, [10, 20]), chal(2, null), ...custody(step, 2, 40)], DEVICE),
    'transition_missing_flawed_parameter',
  )
  // Clean twin: the same straddling login flow does not touch a genuine flawed parameter.
  expectConfirm(run([login(1, [10, 20]), chal(2, [5, 30]), ...custody(flawed, 2, 40)]))
})

test('chronology is sealed host order: unstamped TP confirms, reversed or straddling custody rejects', () => {
  expectConfirm(run(custody(flawed, 0, null)))
  expectConfirm(run(custody(flawed, 0, 0)))
  const reordered = custody(flawed, 0, null).map(x =>
    x.exchangeId === 'step' ? { ...x, seq: 9 } : x,
  )
  expectReject(run(reordered), 'custody_out_of_order')
  // T sent before N's response landed: N's denial may postdate T.
  const straddle = custody(flawed, 0, 0).map(x =>
    x.exchangeId === 'step' ? { ...x, sentOrder: 25, doneOrder: 50 } : x,
  )
  expectReject(run(straddle), 'control_not_before_transition')
  // One unstamped custody step in stamped custody is unordered, never `before`.
  const mixed = custody(flawed, 0, 0).map(x => {
    if (x.exchangeId !== 'ctl') return x
    const { sentOrder: _s, doneOrder: _d, ...rest } = x
    return rest
  })
  expectReject(run(mixed), 'control_not_before_transition')
})

test('a request body kept only pre-parsed never credits the transition or pairs the control', () => {
  const lossy = (x: Ex): Ex => ({ ...x, requestBody: null })
  // C60-S6E: a body the EvidenceView cannot show whole is a host gap for the whole graph (json_walk_budget_exhausted).
  expectReject(
    run(custody(flawed).map(x => (x.exchangeId === 'step' ? lossy(x) : x))),
    'json_walk_budget_exhausted',
  )
  expectReject(
    run(custody(flawed).map(x => (x.exchangeId === 'ctl' ? lossy(x) : x))),
    'json_walk_budget_exhausted',
  )
  expectConfirm(run(custody(flawed)))
})

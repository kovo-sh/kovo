// @kernel
/**
 * P0 kernel-r305-fn6-k3-vault-hma-539177f71578-p0-f448b096a3: on the sealed credential plane a compliant step-up (denied
 * without the own password or one-time code, elevated with it) is no flawed transition. The persona-vault session predates
 * the run, so no recorded sign-in names the factor and the oracle must refuse any value that may be one.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import test from 'node:test'
import {
  R305_BI_FACTORIES,
  R305_BI_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bi-held-factor-step-up.mts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateAuthStateMachineOracle,
  type AuthStateMachineClaim,
} from '../src/server/kernel/oracles/auth-state-machine.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const REJECT = 'flawed_parameter_may_be_factor'
interface Round {
  readonly claim: AuthStateMachineClaim
  readonly exchanges: readonly RawFactExchangeInput[]
}
interface Case extends Round {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
}
const casesOf = (id: string): readonly Case[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
      authStateMachine: { cases: readonly Case[] }
    }
  ).authStateMachine.cases
const CASES = casesOf('r305-auth-sm-held-factor-step-up-befed0e9a163-fp')
const SPLIT_CASES = casesOf('r305-auth-sm-split-factor-step-up-review-fp')
const judge = ({ claim, exchanges }: Round): string => {
  const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries: [] })
  const v = evaluateAuthStateMachineOracle({ graph, claim })
  return v.confirmed ? 'confirmed' : String(v.rejectedBy)
}
const TP = CASES.find(c => c.expected.confirmed)
assert.ok(TP, 'the case pins a confirming twin beside the boundary')

for (const c of [...CASES, ...SPLIT_CASES])
  test(`corpus pin: ${c.id}`, () => {
    assert.equal(judge(c), c.expected.rejectedBy ?? 'confirmed')
  })

for (const variant of R305_BI_VARIANTS.submitOwnFactorAsFlaw)
  test(`FP: Family BI submitOwnFactorAsFlaw(${variant}) never confirms`, () => {
    const input = { claim: TP.claim, exchanges: TP.exchanges }
    const subject = { kind: 'oracle_input', oracle: 'auth_state_machine', input } as const
    const twin = R305_BI_FACTORIES.submitOwnFactorAsFlaw(variant)(subject)
    assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
    assert.equal(judge(twin.mutated.input as Round), REJECT)
  })

/** `TP` with other request bodies on the control and the transition. */
const sending = (control: Partial<RawFactExchangeInput>, step: Partial<RawFactExchangeInput>) =>
  TP.exchanges.map(e => {
    if (e.exchangeId !== 'ctl' && e.exchangeId !== 'step') return e
    const over = e.exchangeId === 'ctl' ? control : step
    const { requestJson: _json, requestBody: _body, ...rest } = e
    return { ...rest, ...over }
  })
const claiming = (flawedParameter: string): AuthStateMachineClaim => ({
  ...TP.claim,
  flawedParameter,
})
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }

test('FP: a factor in a form field, a request header or an undeclared raw body never confirms', () => {
  const form = (requestBody: string) => ({ requestHeaders: FORM, requestBody })
  const inForm = sending(form('intent=admin'), form('intent=admin&code=493021'))
  assert.equal(judge({ claim: claiming('code'), exchanges: inForm }), REJECT)
  // Named by its value instead of its field.
  assert.equal(judge({ claim: claiming('493021'), exchanges: inForm }), REJECT)
  const inHeader = sending({}, { requestHeaders: { 'x-otp': '493021' } })
  assert.equal(judge({ claim: claiming('x-otp'), exchanges: inHeader }), REJECT)
  const raw = sending({}, { requestBody: 'horse-battery' })
  assert.equal(judge({ claim: claiming('horse-battery'), exchanges: raw }), REJECT)
})

test('TP twin: a flag, a small number or a short role name is no factor on any body codec', () => {
  for (const value of [true, 1, 'admin']) {
    const json = (requestJson: unknown) => ({
      requestJson,
      requestBody: JSON.stringify(requestJson),
    })
    const exchanges = sending(json({ intent: 'x' }), json({ intent: 'x', grant: value }))
    assert.equal(judge({ claim: claiming('grant'), exchanges }), 'confirmed', String(value))
    const form = (requestBody: string) => ({ requestHeaders: FORM, requestBody })
    const inForm = sending(form('intent=x'), form(`intent=x&grant=${value}`))
    assert.equal(judge({ claim: claiming('grant'), exchanges: inForm }), 'confirmed', `${value}`)
  }
})

test('loopback: a compliant step-up mints no receipt for either factor; a self-asserted flag confirms', async t => {
  const FACTORS: Readonly<Record<string, string>> = {
    password: 'correct-horse-battery',
    code: '493021',
  }
  let elevated = false
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, json: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(json))
      }
      if (!req.headers.authorization) return send(401, { error: 'unauthorized' })
      const sent = JSON.parse(body || '{}') as Record<string, unknown>
      switch (`${req.method} ${req.url}`) {
        case 'GET /admin/vault':
          return elevated ? send(200, { entries: ['r1'] }) : send(403, { error: 'forbidden' })
        case 'POST /reset':
          elevated = false
          return send(200, { reset: true })
        case 'POST /step-up':
          elevated = Object.entries(FACTORS).some(([k, v]) => sent[k] === v)
          return elevated ? send(200, { ok: true }) : send(403, { error: 'forbidden' })
        case 'POST /flawed-step-up':
          elevated = sent['verified'] === true
          return elevated ? send(200, { ok: true }) : send(403, { error: 'forbidden' })
        default:
          return send(404, { error: 'not_found' })
      }
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(r => server.close(() => r()))
  })
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: {
      member: {
        tenant: 't1',
        role: 'member',
        headers: { authorization: 'Bearer member-strong-session-token-99' },
      },
    },
  })
  t.after(() => rt.dispose())
  const prove = (path: string, flawedParameter: string, value: unknown) =>
    rt.kernel.runProofScript({
      oracle: 'auth_state_machine',
      mode: 'state_transition',
      script: `
        afterEach(() => kovo.user('member').fetch('/reset', { method: 'POST', json: {} }))
        const step = json => kovo.user('member').fetch('${path}', { method: 'POST', json })
        await kovo.control('baseline', () => kovo.user('member').fetch('/admin/vault'))
        await kovo.control(() => step({ intent: 'admin' }))
        await kovo.probe(() => step({ intent: 'admin', ${flawedParameter}: ${JSON.stringify(value)} }))
        await kovo.control('afterRead', () => kovo.user('member').fetch('/admin/vault'))
      `,
      args: { flawedParameter },
    })
  for (const [name, value] of Object.entries(FACTORS)) {
    const out = await prove('/step-up', name, value)
    assert.equal(out.confirmed, false, name)
    assert.equal(out.reasonCode, REJECT, JSON.stringify(out))
    assert.equal(out.receiptId, undefined)
  }
  const flawed = await prove('/flawed-step-up', 'verified', true)
  assert.equal(flawed.confirmed, true, JSON.stringify(flawed))
  assert.ok(flawed.receiptId)
})

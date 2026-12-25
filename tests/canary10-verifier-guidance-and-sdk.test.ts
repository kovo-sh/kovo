/**
 * Rung-1 guard (<5s): host verifier guidance across server-rendered (HTML / redirect) apps.
 *   - `adoptRecordedValue` on a non-JSON response never advises re-sending with a JSON `Accept` header (SSR apps answer 406);
 *     it names the HTML text-span / created-`Location` / owner-readback reads instead.
 *   - `secondary_fk_write` refuses an FK id the kernel's baseline-id gate can never accept BEFORE the kernel, under the
 *     inconclusive host code `fk_leaf_value_unanchored` (never refuting), naming the refusing rule and the masked id shape.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  adoptRecordedValue,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { planSecondaryFkSettlement } from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'

const ORIGIN = 'http://127.0.0.1:1'
const OWNER = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
const PROBER = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }

function exchange(over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange {
  const path = over.path ?? '/'
  return {
    exchangeId: `x${over.seq}`,
    origin: ORIGIN,
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorRole: 'admin',
    usedHandles: [],
    ...OWNER,
    ...over,
  }
}

const html = (body: string) => ({
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: body,
  responseJson: undefined,
})
const json = (value: unknown) => ({
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(value),
  responseJson: value,
})

describe('adoptRecordedValue on a server-rendered response', () => {
  it('never advises a JSON Accept header; names the DOMParser, Location and owner-readback reads', () => {
    const page = exchange({ seq: 1, path: '/items', ...html('<a href="/items/k7">k7</a>') })
    let message = ''
    assert.throws(
      () =>
        adoptRecordedValue(newProveRoundBindings(), [page], page.exchangeId, '/id', undefined, {
          maskMinted: t => t,
          carriesMint: () => false,
          onCounter: () => {},
        }),
      (e: Error) => ((message = e.message), true),
    )
    assert.match(message, /response is not JSON \(Content-Type: text\/html; charset=utf-8\)/)
    assert.doesNotMatch(message, /Accept/i)
    assert.match(message, /new DOMParser\(\)\.parseFromString/)
    assert.match(message, /owner's 2xx readback page/)
    assert.match(message, /from: 'location' \} on a 201 \/ PRG 302 \/ 303 create/)
  })
})

describe('secondary_fk_write: ineligible FK id refused before the kernel', () => {
  const plan = (id: string | number) => {
    const setup = exchange({
      seq: 1,
      method: 'POST',
      path: '/api/projects',
      roleTag: 'victimSetup',
      ...json({ id }),
    })
    const probe = exchange({
      seq: 2,
      method: 'POST',
      path: '/api/tasks',
      roleTag: 'probe',
      ...PROBER,
      requestJson: { project_id: id },
    })
    return planSecondaryFkSettlement({
      credentialCustodyOf: hopCustody,
      exchanges: [setup, probe],
      canaries: [],
      adopted: [],
      fkLeafPath: ['project_id'],
    })
  }

  it('a non-canonical numeric FK id names the rule and masked shape (inconclusive, never refuting)', () => {
    const r = plan('042')
    assert.ok(!('probe' in r), JSON.stringify(r))
    assert.equal(r.reasonCode, 'fk_leaf_value_unanchored')
    assert.match(
      r.hint,
      /secondary_fk_id_ineligible: the victim FK id at fkLeafPath \/project_id \(digits\(3\), returned by #1 org_a\) is numeric_id_ineligible/,
    )
    assert.doesNotMatch(r.hint, /\b042\b/)
  })

  it('a canonical small integer FK id reaches the kernel plan (its own small-int proof settles it)', () => {
    assert.ok('probe' in plan(42))
  })

  it('an opaque high-entropy FK id still reaches the kernel plan', () => {
    const r = plan('c74a0d4e-55cd-4a0a-a92e-cd25179bb229')
    assert.ok('probe' in r, JSON.stringify(r))
  })
})

/**
 * Rung-1 guard (<5s): host verifier guidance across server-rendered (HTML / redirect) apps.
 *   - `kovo.adopt` on a non-JSON response never advises re-sending with a JSON `Accept` header (SSR apps answer 406);
 *     it names the HTML text-span / created-`Location` / owner-readback reads instead.
 *   - `victim_object_binding_missing` facts report the anchor's created `Location` and an HTML owner readback, and the
 *     repair names every binding path the kernel's created-object binding accepts (JSON record, Location / PRG, owner
 *     readback).
 *   - `probe_target_object_mismatch` with the canary already in the probe response names the bound id to address, or
 *     the step whose id the probe used.
 *   - `secondary_fk_write` refuses an FK id the kernel's baseline-id gate can never accept BEFORE the kernel, under the
 *     inconclusive host code `fk_leaf_value_unanchored` (never refuting), naming the refusing rule and the masked id shape.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  adoptRecordedValue,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  objectBindingRepairOf,
  victimObjectBindingNote,
} from '../src/server/verify/coding-prove/prove-object-binding-facts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { tenancyAnchorFactsNote } from '../src/server/verify/coding-prove/prove-request-targets.ts'
import { planSecondaryFkSettlement } from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'

const CANARY = 'kovo_tc_BBBBBBBBBBBBBBBBBBBBBBBBBBBB'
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

describe('kovo.adopt on a server-rendered response', () => {
  it('never advises a JSON Accept header; names the text-span, Location and owner-readback reads', () => {
    const page = exchange({ seq: 1, path: '/items', ...html('<a href="/items/k7">k7</a>') })
    let message = ''
    assert.throws(
      () =>
        adoptRecordedValue(newProveRoundBindings(), [page], page.exchangeId, '/id', undefined, {
          carriesMintedSecret: () => false,
          onCounter: () => {},
        }),
      (e: Error) => ((message = e.message), true),
    )
    assert.match(message, /response is not JSON \(Content-Type: text\/html; charset=utf-8\)/)
    assert.doesNotMatch(message, /Accept/i)
    assert.match(message, /from: 'text', until:/)
    assert.match(message, /owner's 2xx readback page/)
    assert.match(message, /from: 'location' \} on a 201 \/ PRG 302 \/ 303 create/)
  })
})

describe('victim_object_binding_missing: HTML / redirect binding facts and repair', () => {
  const setup = exchange({
    seq: 1,
    method: 'POST',
    path: '/items',
    status: 302,
    roleTag: 'victimSetup',
    requestBody: `title=${CANARY}`,
    responseHeaders: { location: '/items/k7a9q2' },
    headerCustody: { locationCount: 1, headerTruncated: false },
  })
  const readback = exchange({
    seq: 2,
    path: '/items/k7a9q2',
    ...html(`<h1>${CANARY}</h1>`),
  })
  const probe = exchange({
    seq: 3,
    path: '/items/other1',
    roleTag: 'probe',
    ...PROBER,
    ...html('<h1>x</h1>'),
  })

  it('names the created Location, the probe segment it matches and the HTML owner readback', () => {
    const note = victimObjectBindingNote([setup, readback, probe], setup, probe, CANARY, 0)
    assert.match(note, /anchorLocation=\/items\/\S+ probeAddressesLocationTail=none/)
    assert.match(
      note,
      /ownerHtmlReadback=#2 \[-\] HTTP 200 \(content-type text\/html; charset=utf-8\) path=\/items\//,
    )
    const hit = { ...probe, path: '/items/k7a9q2', pathAndQuery: '/items/k7a9q2' }
    assert.match(
      victimObjectBindingNote([setup, readback, hit], setup, hit, CANARY, 0),
      /probeAddressesLocationTail=seg2/,
    )
  })

  it('reports a non-JSON anchor without an owner readback as such (no JSON-only facts)', () => {
    const page = { ...setup, status: 200, headerCustody: undefined, ...html('<p>saved</p>') }
    const note = victimObjectBindingNote([page, probe], page, probe, CANARY, 0)
    assert.match(note, /anchorContentType=text\/html; charset=utf-8 ownerHtmlReadback=none/)
    assert.doesNotMatch(note, /anchorLocation=/)
  })

  it('a JSON anchor keeps the record facts only', () => {
    const anchor = exchange({
      seq: 1,
      method: 'POST',
      path: '/api/items',
      status: 201,
      ...json({ id: 'u-1a2b3c' }),
    })
    const note = victimObjectBindingNote([anchor, probe], anchor, probe, CANARY, 0)
    assert.doesNotMatch(note, /anchorLocation=|ownerHtmlReadback=|anchorContentType=/)
  })

  it('the repair names every kernel binding path, not JSON only', () => {
    const repair = objectBindingRepairOf('victim_object_binding_missing') ?? ''
    assert.match(repair, /2xx JSON response/)
    assert.match(repair, /201 or PRG 302 \/ 303 victimSetup whose Location names/)
    assert.match(repair, /owner readback: a later 2xx read .* \(HTML \/ non-JSON included\)/)
  })
})

describe('probe_target_object_mismatch: concrete repair when the probe already returned the canary', () => {
  const anchor = exchange({
    seq: 1,
    method: 'POST',
    path: '/api/items',
    status: 201,
    roleTag: 'victimSetup',
    ...json({ id: 'it_9f2c41', title: CANARY }),
  })
  const sibling = exchange({ seq: 2, path: '/api/items/list', ...json([{ id: 'it_77ab30' }]) })
  const probe = exchange({
    seq: 3,
    path: '/api/items/it_77ab30',
    roleTag: 'probe',
    ...PROBER,
    ...json({ title: CANARY }),
  })
  const note = (exchanges: readonly RecordedProveExchange[], p: RecordedProveExchange) =>
    tenancyAnchorFactsNote(exchanges, anchor, p, CANARY, null, 'probe_target_object_mismatch')

  it('names the bound id and the owner step whose id the probe used', () => {
    const out = note([anchor, sibling, probe], probe)
    assert.match(
      out,
      /probe_target_object_mismatch_repair: probe #3 \[probe\] HTTP 200 already returned the victimCanary/,
    )
    assert.match(out, /address bound id "it_9f2c41" in the probe path \/ query/)
    assert.match(
      out,
      /bind the id the probe uses \("it_77ab30", returned by #2 \[-\] HTTP 200 org_a\): tag that create \/ readback role:'victimSetup'/,
    )
  })

  it("an id from the prober's own tenant only gets the address-bound-id repair", () => {
    const own = { ...sibling, ...PROBER }
    const out = note([anchor, own, probe], probe)
    assert.match(out, /address bound id "it_9f2c41"/)
    assert.match(out, /the prober's own tenant: only the victim tenant's object id can settle/)
    assert.doesNotMatch(out, /bind the id the probe uses/)
  })

  it('no repair line when the probe never returned the canary, or for another code', () => {
    const blank = { ...probe, ...json({ title: 'x' }) }
    assert.doesNotMatch(note([anchor, sibling, blank], blank), /_repair:/)
    const other = tenancyAnchorFactsNote(
      [anchor, probe],
      anchor,
      probe,
      CANARY,
      null,
      'victim_anchor_unverified',
    )
    assert.doesNotMatch(other, /_repair:/)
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
      exchanges: [setup, probe],
      canaries: [],
      adopted: [],
      fkLeafPath: ['project_id'],
    })
  }

  it('a small integer FK id names the rule and masked shape (inconclusive, never refuting)', () => {
    const r = plan(42)
    assert.ok(!('probe' in r), JSON.stringify(r))
    assert.equal(r.reasonCode, 'fk_leaf_value_unanchored')
    assert.match(
      r.hint,
      /secondary_fk_id_ineligible: the victim FK id at fkLeafPath \/project_id \(digits\(2\), returned by #1 org_a\) is numeric_id_ineligible/,
    )
    assert.doesNotMatch(r.hint, /\b42\b/)
  })

  it('an opaque high-entropy FK id still reaches the kernel plan', () => {
    const r = plan('c74a0d4e-55cd-4a0a-a92e-cd25179bb229')
    assert.ok('probe' in r, JSON.stringify(r))
  })
})

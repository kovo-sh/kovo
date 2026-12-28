// @kernel @fixes recall-c8f4727227
/**
 * batch_partial_authz: clients mint one `Idempotency-Key` per request, so a narrowed control may carry its own. Only a
 * control key no other exchange carried binds, on a response that declares no replay, beside otherwise equal headers.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  batchControlBinds,
  controlIdempotencyKeyOf,
} from '../src/server/kernel/support/batch-control-binding.ts'
import {
  hostBefore,
  reqPlane,
  sealHost,
} from '../src/server/kernel/support/transcript-host-view.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'recall-c8f4727227-idempotency-signing-key-0123456789'
const OWN = 'rec_own_x'
const FOREIGN = 'rec_foreign_f'
const PATH = '/api/v1/records/batch'
const KEY = 'Idempotency-Key'
const ACTOR = {
  handle: 'actor_x',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}
type Headers = Record<string, string>
const JSON_TYPE: Headers = { 'content-type': 'application/json' }

const stepOf = (
  id: string,
  status: number,
  ids: readonly string[],
  headers: Headers,
  responseHeaders: Headers | null = JSON_TYPE,
  action = 'read',
): ImpactStep => ({
  id,
  arm: status === 403 ? 'control' : 'probe',
  method: 'POST',
  status,
  actor: ACTOR,
  route: PATH,
  pathAndQuery: PATH,
  requestHeaders: { ...JSON_TYPE, ...headers },
  requestBody: JSON.stringify({ action, ids }),
  ...(responseHeaders === null ? {} : { responseHeaders }),
  json:
    status === 403
      ? { error: 'forbidden' }
      : {
          items: [
            { id: OWN, tenantId: 'org-a', title: 'own record' },
            { id: FOREIGN, tenantId: 'org-b', title: 'foreign record' },
          ],
        },
})
const entryOf = (step: ImpactStep, i: number): HostTranscriptEntry => ({
  exchangeId: step.id,
  step,
  seq: i + 1,
  timestampMs: (i + 1) * 1_000,
  actorPersona: ACTOR.handle,
  cleanSession: true,
  actorRoleLabel: 'member (org-a)',
})
const batchEntry = (headers: Headers = { [KEY]: 'k-bat-2' }): HostTranscriptEntry =>
  entryOf(stepOf('b', 200, [OWN, FOREIGN], headers), 4)
/** The scan over a transcript sealed as the hydrator seals it. */
const scanKeys = (c: HostTranscriptEntry, b: HostTranscriptEntry, entries: HostTranscriptEntry[]) =>
  controlIdempotencyKeyOf(c, b, {
    entries,
    order: () => hostBefore(sealHost(entries)),
    requestText: e => reqPlane(e).text,
  })
interface Arms {
  readonly control?: Headers
  readonly batch?: Headers
  readonly controlIds?: readonly string[]
  readonly response?: Headers | null
  /** Request headers of an earlier refused delete of the foreign record. */
  readonly earlier?: Headers
}
const arms = (a: Arms) => ({
  control: stepOf(
    'ctrl',
    403,
    a.controlIds ?? [FOREIGN],
    a.control ?? { [KEY]: 'k-ctl-1' },
    a.response,
  ),
  batch: stepOf('batch', 200, [OWN, FOREIGN], a.batch ?? { [KEY]: 'k-bat-2' }),
  earlier: a.earlier ? [stepOf('earlier', 403, [FOREIGN], a.earlier, JSON_TYPE, 'delete')] : [],
})
/** Judged on the real hydrate + registry path. */
function judge(a: Arms) {
  const { control, batch, earlier } = arms(a)
  const entries = [...earlier, control, batch].map((step, i): HostTranscriptEntry => {
    const base = entryOf(step, i)
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  })
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'batch_partial_authz',
        ownRecordId: OWN,
        foreignRecordId: FOREIGN,
        requestedIds: [OWN, FOREIGN],
        singleForeignControlDenied: 'ctrl',
        batchRequest: 'batch',
        // A claimed scan result is never read: the host derives its own.
        controlIdempotencyKey: 'fresh',
      },
    },
    { signingKey: SIGNING_KEY },
  )
}
/** The pure binder, told the control key is fresh: the other guards must hold on their own. */
const bindsFresh = (a: Arms, tenants: readonly string[] = ['org-a', 'org-b']): boolean => {
  const { control, batch } = arms(a)
  const ids = { own: OWN, foreign: FOREIGN, requested: new Set([OWN, FOREIGN]) }
  return batchControlBinds(control, batch, ids, new Set(tenants), 'fresh')
}

describe('a narrowed control with its own fresh key confirms', () => {
  const cases: Record<string, Arms> = {
    'distinct keys': {},
    'other header casing': { control: { 'idempotency-key': 'k-ctl-1' } },
    'an earlier exchange under another key': { earlier: { [KEY]: 'k-old-0' } },
    'one shared key': { control: { [KEY]: 'k-same' }, batch: { [KEY]: 'k-same' } },
    'no key on either arm': { control: {}, batch: {} },
  }
  for (const [name, a] of Object.entries(cases))
    test(name, () => {
      const res = judge(a)
      assert.equal(res.confirmed, true, res.reason)
    })
})

describe('a differing key never binds past any guard', () => {
  const cases: Record<string, Arms> = {
    'control has no key': { control: {} },
    'batch has no key': { batch: {} },
    'blank control key': { control: { [KEY]: '  ' } },
    'blank batch key': { batch: { [KEY]: '' } },
    'control key repeated by casing': {
      control: { [KEY]: 'k-ctl-1', 'idempotency-key': 'k-ctl-3' },
    },
    'batch key repeated by casing': { batch: { [KEY]: 'k-bat-2', 'idempotency-key': 'k-bat-4' } },
    'the key is the only difference': { controlIds: [OWN, FOREIGN] },
    'control response declares a replay': {
      response: { ...JSON_TYPE, 'Idempotent-Replayed': 'true' },
    },
    'control response declares a prefixed replay': {
      response: { ...JSON_TYPE, 'x-idempotent-replayed': 'true' },
    },
    'control response headers were not recorded': { response: null },
    'control key names the foreign record': { control: { [KEY]: `read-${FOREIGN.toUpperCase()}` } },
    'batch key names the own record': { batch: { [KEY]: `read-${OWN}` } },
    'control key names a tenant': { control: { [KEY]: 'ORG-B:1' } },
    'another header differs too': { control: { [KEY]: 'k-ctl-1', 'x-view': 'raw' } },
    'another idempotency header differs too': {
      control: { [KEY]: 'k-ctl-1', 'x-idempotency-key': 'k-x' },
    },
  }
  for (const [name, a] of Object.entries(cases))
    test(name, () => {
      assert.equal(bindsFresh(a), false)
      assert.equal(judge(a).confirmed, false)
    })
  test('an upper-case tenant id is still found in a key', () => {
    assert.equal(bindsFresh({ control: { [KEY]: 'org-b-1' } }, ['ORG-B']), false)
    assert.equal(bindsFresh({}, ['ORG-B']), true)
  })
})

describe('a control key another exchange carried may replay a cached refusal', () => {
  const cases: Record<string, Headers> = {
    'same key': { [KEY]: 'k-ctl-1' },
    'other casing and padding': { 'idempotency-key': ' K-CTL-1 ' },
    'another idempotency header': { [KEY]: 'k-old-0', 'X-Idempotency-Key': 'k-ctl-1' },
  }
  for (const [name, earlier] of Object.entries(cases))
    test(name, () => {
      const res = judge({ earlier })
      assert.equal(res.confirmed, false)
      assert.match(res.reason, /control_and_variant_route_mismatch/)
    })
  test('the binder never assumes freshness', () => {
    const { control, batch } = arms({})
    const ids = { own: OWN, foreign: FOREIGN, requested: new Set([OWN, FOREIGN]) }
    assert.equal(batchControlBinds(control, batch, ids, new Set()), false)
    assert.equal(batchControlBinds(control, batch, ids, new Set(), 'reused'), false)
    assert.equal(batchControlBinds(control, batch, ids, new Set(), 'fresh'), true)
  })
  test('the scan answers only for two differing sole keys', () => {
    const scan = (control: Headers, batch: Headers) => {
      const [c, b] = [entryOf(stepOf('c', 403, [FOREIGN], control), 0), batchEntry(batch)]
      return scanKeys(c, b, [c, b])
    }
    assert.equal(scan({ [KEY]: 'a1' }, { [KEY]: 'b2' }), 'fresh')
    assert.equal(scan({ [KEY]: 'a1' }, { [KEY]: 'a1' }), undefined)
    assert.equal(scan({ [KEY]: 'a1' }, { [KEY]: '"A1"' }), undefined)
    assert.equal(scan({}, { [KEY]: 'b2' }), undefined)
  })
})

describe('an earlier exchange is read in every plane, and an unread plane is never "no key"', () => {
  const REUSED = 'k-ctl-1'
  const [c, b] = [entryOf(stepOf('c', 403, [FOREIGN], { [KEY]: REUSED }), 1), batchEntry()]
  const base = stepOf('e', 403, [FOREIGN], {}, JSON_TYPE, 'delete')
  const scan = (over: Partial<ImpactStep>, at = 0) =>
    scanKeys(c, b, [entryOf({ ...base, ...over }, at), c, b])
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  const may: Record<string, Partial<ImpactStep>> = {
    'null header plane': { requestHeaders: null },
    'absent header plane': { requestHeaders: undefined },
    'quoted header': { requestHeaders: { ...JSON_TYPE, [KEY]: `"${REUSED}"` } },
    'JSON body member': { requestBody: `{"idempotency_key":"${REUSED}"}` },
    'nested JSON body member': { requestBody: `{"meta":{"idempotency":{"key":"${REUSED}"}}}` },
    'query parameter': { pathAndQuery: `${PATH}?idempotency_key=${REUSED}` },
    'form body member': { requestHeaders: form, requestBody: `a=1&idempotency_key=${REUSED}` },
    'repeated JSON key': { requestBody: `{"idempotency_key":"${REUSED}","idempotency_key":"z"}` },
    'cut JSON body': { requestBody: '{"action":"delete","ids":[' },
    'JSON declared as a form': {
      requestHeaders: form,
      requestBody: `{"idempotency_key":"${REUSED}"}`,
    },
  }
  for (const [name, over] of Object.entries(may))
    test(`${name}: reused`, () => assert.equal(scan(over), 'reused'))
  const clear: Record<string, Partial<ImpactStep>> = {
    'no key at all': {},
    'another key in the body': { requestBody: '{"idempotency_key":"k-old-0"}' },
    'another key in a form': { requestHeaders: form, requestBody: 'idempotency_key=k-old-0' },
    'no body': { method: 'GET', requestBody: '' },
  }
  for (const [name, over] of Object.entries(clear))
    test(`${name}: fresh`, () => assert.equal(scan(over), 'fresh'))
  test('an exchange sent after both arms primed neither answer', () => {
    assert.equal(scan({ requestHeaders: null }, 9), 'fresh')
  })
})

describe('the batch must answer live too', () => {
  const c = entryOf(stepOf('c', 403, [FOREIGN], { [KEY]: 'k-ctl-1' }), 2)
  const primer = (key: string) => entryOf(stepOf('e', 200, [OWN, FOREIGN], { [KEY]: key }), 0)
  test('a batch key an earlier permitted batch carried: reused', () => {
    const b = batchEntry()
    assert.equal(scanKeys(c, b, [primer('k-bat-2'), c, b]), 'reused')
    assert.equal(scanKeys(c, b, [primer('k-old-0'), c, b]), 'fresh')
  })
  test('a batch response that declares a replay, or whose headers are unrecorded: reused', () => {
    const answer = (over: Partial<ImpactStep>) => {
      const e = batchEntry(),
        b = { ...e, step: { ...e.step, ...over } }
      return scanKeys(c, b, [c, b])
    }
    assert.equal(answer({ responseHeaders: { 'Idempotent-Replayed': 'true' } }), 'reused')
    assert.equal(answer({ responseHeaders: null }), 'reused')
    assert.equal(answer({ json: { items: [], idempotent_replay: true } }), 'reused')
    assert.equal(answer({ json: { items: [], idempotent_replay: false } }), 'fresh')
  })
})

describe('a key both arms share must not replay a third exchange either', () => {
  const shared = { control: { [KEY]: 'k-same' }, batch: { [KEY]: 'k-same' } }
  test('an earlier exchange carried the shared key', () => {
    const res = judge({ ...shared, earlier: { [KEY]: 'k-same' } })
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /control_and_variant_route_mismatch/)
  })
  test('an earlier exchange carried another key', () => {
    const res = judge({ ...shared, earlier: { [KEY]: 'k-old-0' } })
    assert.equal(res.confirmed, true, res.reason)
  })
  test('arms without a key are not scanned', () => {
    const res = judge({ control: {}, batch: {}, earlier: { [KEY]: 'k-old-0' } })
    assert.equal(res.confirmed, true, res.reason)
  })
  test('a shared key header is scanned beside a body custody holds in the host carrier only', () => {
    const over = { requestBody: undefined, requestJson: undefined }
    const arm = (id: string, status: number, at: number): HostTranscriptEntry => {
      const e = entryOf(stepOf(id, status, [OWN, FOREIGN], shared.control), at)
      return {
        ...e,
        carrierText: `POST ${PATH}\nx: 1\n\n{"ids":[]}`,
        step: { ...e.step, ...over },
      }
    }
    const [c, b] = [arm('c', 403, 1), arm('b', 200, 2)]
    const primer = entryOf(stepOf('e', 403, [FOREIGN], shared.control, JSON_TYPE, 'delete'), 0)
    assert.equal(scanKeys(c, b, [primer, c, b]), 'reused')
  })
  test('a shared key in another header or the body is scanned too', () => {
    const x = { 'X-Idempotency-Key': 'k-same' }
    assert.equal(judge({ control: x, batch: x }).confirmed, true)
    assert.equal(judge({ control: x, batch: x, earlier: { [KEY]: 'k-same' } }).confirmed, false)
  })
})

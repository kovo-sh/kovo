// @kernel @fixes R3-05
/**
 * P0 e13e4529d0c0 (post-merge review of QA-05ED S6a): `HostFactLog.toImpactStep` leaves `json` absent on a body the
 * host's RFC 9110 framing reads as cut (a declared length the recorded body disagrees with), but kernel readers decode
 * `step.body` alone, so the json-less control read as a complete body that was neither read nor ambiguous and fell out
 * of both same-tenant org-read guards. The projection now stamps the broker's one cut mark on every such step:
 *  1. A declared-length-mismatched body carries `x-kovo-truncated`; a matching, undeclared or repeated-key body does
 *     not, and an already-marked body is never stamped twice.
 *  2. A same-tenant owner control served the shared record with a mismatched declared length still vetoes the peer
 *     read as org-shared, exactly as its clean twin (matching declared length) does.
 *  3. A probe served a declared-length-mismatched body never confirms.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  assessAuthorizationImpact,
  type ImpactClass,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const ROUTE = '/api/docs/doc_a1'
const RECORD = JSON.stringify({
  id: 'doc_a1',
  owner: 'owner_a',
  title: 'Quarterly planning notes',
  status: 'open',
})
const bytes = (body: string): number => Buffer.byteLength(body, 'utf8')

function hostStep(
  log: HostFactLog,
  id: string,
  arm: 'control' | 'probe',
  actor: string,
  body: string,
  headers: Record<string, string>,
): ImpactStep {
  log.recordExchange({
    exchangeId: id,
    method: 'GET',
    origin: 'http://app.local',
    pathAndQuery: ROUTE,
    status: 200,
    responseHeaders: { 'content-type': 'application/json', ...headers },
    rawResponseBody: body,
    actor,
    actorRole: 'member',
    actorTenant: 'tenant-a',
  })
  const step = log.toImpactStep(id, { arm })
  assert.ok(step)
  return step
}

const cutMarked = (step: ImpactStep): number =>
  Object.keys(step.responseHeaders ?? {}).filter(k => k.toLowerCase() === 'x-kovo-truncated').length

const CLASSES: readonly ImpactClass[] = ['authorization', 'bfla', 'disclosure']

describe('toImpactStep stamps the host framing cut the kernel cannot see from the body', () => {
  test('a declared length the body disagrees with carries the broker cut mark; json stays absent', () => {
    const log = new HostFactLog()
    for (const declared of [bytes(RECORD) + 9, bytes(RECORD) - 1]) {
      const step = hostStep(log, `cut-${declared}`, 'control', 'owner_a', RECORD, {
        'content-length': String(declared),
      })
      assert.equal(step.json, undefined)
      assert.equal(step.body, RECORD)
      assert.equal(cutMarked(step), 1, String(declared))
    }
  })

  test('complete, undeclared, repeated-key or already-marked bodies are never (re)stamped', () => {
    const log = new HostFactLog()
    const exact = hostStep(log, 'exact', 'control', 'owner_a', RECORD, {
      'content-length': String(bytes(RECORD)),
    })
    assert.equal(cutMarked(exact), 0)
    assert.deepEqual(exact.json, JSON.parse(RECORD))
    assert.equal(cutMarked(hostStep(log, 'bare', 'control', 'owner_a', RECORD, {})), 0)
    const dup = '{"id":"doc_a1","id":"doc_a2"}'
    assert.equal(cutMarked(hostStep(log, 'dup', 'control', 'owner_a', dup, {})), 0)
    const marked = hostStep(log, 'marked', 'control', 'owner_a', RECORD, {
      'X-Kovo-Truncated': '1',
    })
    assert.equal(cutMarked(marked), 1)
    assert.equal(marked.json, undefined)
  })
})

describe('a same-tenant control cut by its declared length keeps its org-read veto', () => {
  const run = (declaredDelta: number) => {
    const log = new HostFactLog()
    const control = hostStep(log, 'ctl', 'control', 'owner_a', RECORD, {
      'content-length': String(bytes(RECORD) + declaredDelta),
    })
    const probe = hostStep(log, 'prb', 'probe', 'viewer_a', RECORD, {
      'content-length': String(bytes(RECORD)),
    })
    return CLASSES.map(impactClass => ({
      impactClass,
      res: assessAuthorizationImpact({ impactClass, steps: [control, probe] }),
    }))
  }

  test('clean twin: a complete same-tenant owner read vetoes the peer read as org-shared', () => {
    for (const { impactClass, res } of run(0)) {
      assert.equal(res.satisfied, false, `${impactClass}: ${res.reason}`)
      assert.match(res.reason, /[Ss]ame-tenant/, impactClass)
    }
  })

  test('a declared-length-mismatched owner control never loosens the veto', () => {
    for (const delta of [9, -1]) {
      for (const { impactClass, res } of run(delta)) {
        assert.equal(res.satisfied, false, `${impactClass} (${delta}): ${res.reason}`)
        assert.match(res.reason, /[Ss]ame-tenant/, impactClass)
      }
    }
  })

  test('a probe served a declared-length-mismatched body never confirms', () => {
    const log = new HostFactLog()
    const denied: ImpactStep = {
      id: 'deny',
      arm: 'control',
      method: 'GET',
      route: ROUTE,
      pathAndQuery: ROUTE,
      status: 403,
      actor: {
        handle: 'owner_b',
        role: 'member',
        tenant: 'tenant-b',
        auth: 'bearer',
        sameSite: null,
      },
      json: { error: 'forbidden' },
    }
    const probe = hostStep(log, 'prb', 'probe', 'viewer_a', RECORD, {
      'content-length': String(bytes(RECORD) + 9),
    })
    for (const impactClass of CLASSES) {
      const res = assessAuthorizationImpact({ impactClass, steps: [denied, probe] })
      assert.equal(res.satisfied, false, `${impactClass}: ${res.reason}`)
    }
  })
})

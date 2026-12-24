/**
 * QA-61AB3307A n10 (kernel lane): the object binding of a post-mutation readback (`isReadbackOnTerminalObject`) reads the
 * readback's response from wire text through the lossless decoder. A repeated key whose last copy carries the terminal's
 * argument hides a contradicting first copy, and a numeral the double cannot carry aliases another id: neither binds.
 * Clean twins (one unambiguous, exact reading) still bind.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { selectVerifiedPostMutationReadback } from '../src/server/kernel/invariants/state-witness.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const OBJ = '/api/v1/projects/prj_58213'
const entry = (
  exchangeId: string,
  timestampMs: number,
  body: string,
  s: Partial<HydratableEntry['step']> = {},
): HydratableEntry => ({
  exchangeId,
  timestampMs,
  origin: 'http://app.test',
  step: {
    arm: 'control',
    status: 200,
    method: 'GET',
    pathAndQuery: OBJ,
    body,
    requestHeaders: {},
    actor: { handle: 'mallory', role: 'member', tenant: 'org_a' },
    ...s,
  },
})
const select = (termBody: string, before: string, after: string): string | null => {
  const term = entry('term', 100, '{"ok":true}', {
      arm: 'probe',
      method: 'PATCH',
      requestJson: termBody,
      requestHeaders: { 'content-type': 'application/json' },
    }),
    pre = entry('pre', 50, before),
    rb = entry('rb', 200, after, { evidenceRole: 'post_chain_readback' })
  return (
    selectVerifiedPostMutationReadback(
      [rb.exchangeId],
      term,
      new Map([term, pre, rb].map(e => [e.exchangeId, e] as const)),
      false,
      () => false,
      () => true,
      () => false,
    ).postMutRb?.exchangeId ?? null
  )
}

test('@kernel QA-61AB3307A n10 a repeated response key never hides a contradicting argument value', () => {
  const write = '{"owner":"own_a1"}',
    before = '{"id":"prj_58213","owner":"own_b2"}'
  assert.equal(select(write, before, '{"id":"prj_58213","owner":"own_b2","owner":"own_a1"}'), null)
  assert.equal(select(write, before, '{"id":"prj_58213","owner":"own_a1"}'), 'rb')
})

test('@kernel QA-61AB3307A n10 a lossy response numeral never aliases the terminal argument', () => {
  const write = '{"owner":9007199254740992}',
    before = '{"id":"prj_58213","owner":null}'
  assert.equal(select(write, before, '{"id":"prj_58213","owner":9007199254740993}'), null)
  assert.equal(select(write, before, '{"id":"prj_58213","owner":9007199254740992}'), 'rb')
})

test('@kernel QA-61AB3307A n10 (R3-05 review) numeric baseline + quantityMaskFp never bypasses wireResponse on repeated keys or lossy numerals', () => {
  assert.equal(
    select('{"owner":2}', '{"id":"prj_58213","owner":1}', '{"id":"prj_58213","owner":1,"owner":2}'),
    null,
  )
  assert.equal(
    select('{"owner":2}', '{"id":"prj_58213","owner":1}', '{"id":"prj_58213","owner":2}'),
    'rb',
  )
  assert.equal(
    select(
      '{"owner":9007199254740992}',
      '{"id":"prj_58213","owner":9007199254740990}',
      '{"id":"prj_58213","owner":9007199254740993}',
    ),
    null,
  )
  assert.equal(
    select(
      '{"owner":9007199254740992}',
      '{"id":"prj_58213","owner":9007199254740990}',
      '{"id":"prj_58213","owner":9007199254740992}',
    ),
    'rb',
  )
})

test('@kernel QA-61AB3307A n10 (R3-05 review) broker-cut pre-parsed responses and empty wire bodies with stale json never bind', () => {
  const selectWithRb = (rbExtra: Partial<HydratableEntry['step']>) => {
    const term = entry('term', 100, '{"ok":true}', {
        arm: 'probe',
        method: 'PATCH',
        requestJson: '{"owner":"own_a1"}',
        requestHeaders: { 'content-type': 'application/json' },
      }),
      pre = entry('pre', 50, '{"id":"prj_58213","owner":"own_b2"}'),
      rb = entry('rb', 200, '', { evidenceRole: 'post_chain_readback', ...rbExtra })
    return (
      selectVerifiedPostMutationReadback(
        [rb.exchangeId],
        term,
        new Map([term, pre, rb].map(e => [e.exchangeId, e] as const)),
        false,
        () => false,
        () => true,
        () => false,
      ).postMutRb?.exchangeId ?? null
    )
  }
  assert.equal(
    selectWithRb({
      body: undefined,
      json: { id: 'prj_58213', owner: 'own_a1' },
      responseHeaders: { 'content-type': 'application/json', 'x-kovo-truncated': '1' },
    }),
    null,
  )
  assert.equal(
    selectWithRb({
      body: undefined,
      json: { id: 'prj_58213', owner: 'own_a1' },
      responseHeaders: { 'content-type': 'application/json' },
    }),
    'rb',
  )
  assert.equal(
    selectWithRb({
      body: '',
      json: { id: 'prj_58213', owner: 'own_a1' },
      responseHeaders: { 'content-type': 'application/json' },
    }),
    null,
  )
})

test('@kernel QA-61AB3307A n10 (R3-05 review) framed Flight, multi-frame WS, and Socket.IO responses reject repeated keys and lossy numerals', () => {
  const selectFlight = (write: string, before: string, after: string) => {
    const hdr = { 'content-type': 'text/x-component; charset=utf-8' }
    const term = entry('term', 100, '{"ok":true}', {
        arm: 'probe',
        method: 'PATCH',
        requestJson: write,
        requestHeaders: { 'content-type': 'application/json' },
      }),
      pre = entry('pre', 50, before, { responseHeaders: hdr }),
      rb = entry('rb', 200, after, {
        evidenceRole: 'post_chain_readback',
        responseHeaders: hdr,
      })
    return (
      selectVerifiedPostMutationReadback(
        [rb.exchangeId],
        term,
        new Map([term, pre, rb].map(e => [e.exchangeId, e] as const)),
        false,
        () => false,
        () => true,
        () => false,
      ).postMutRb?.exchangeId ?? null
    )
  }
  assert.equal(
    selectFlight(
      '{"owner":"own_a1"}',
      '1:{"id":"prj_58213","owner":"own_b2"}\n0:["$@1"]',
      '1:{"id":"prj_58213","owner":"own_b2","owner":"own_a1"}\n0:["$@1"]',
    ),
    null,
  )
  assert.equal(
    selectFlight(
      '{"owner":9007199254740992}',
      '1:{"id":"prj_58213","owner":null}\n0:["$@1"]',
      '1:{"id":"prj_58213","owner":9007199254740993}\n0:["$@1"]',
    ),
    null,
  )
  assert.equal(
    selectFlight(
      '{"owner":"own_a1"}',
      '1:{"id":"prj_58213","owner":"own_b2"}\n0:["$@1"]',
      '1:{"id":"prj_58213","owner":"own_a1"}\n0:["$@1"]',
    ),
    'rb',
  )

  const wsTerm: HydratableEntry = {
    ...entry('term', 100, '{"type":"ok","id":"prj_58213"}', {
      arm: 'probe',
      method: 'WS',
      pathAndQuery: '/ws',
      requestJson: '{"type":"update","id":"prj_58213","owner":"own_a1"}',
    }),
    entityId: 'prj_58213',
  }
  const selectWs = (after: string) => {
    const rb: HydratableEntry = {
      ...entry('rb', 200, after, {
        method: 'WS',
        pathAndQuery: '/ws',
        evidenceRole: 'post_chain_readback',
      }),
      entityId: 'prj_58213',
    }
    return (
      selectVerifiedPostMutationReadback(
        [rb.exchangeId],
        wsTerm,
        new Map([wsTerm, rb].map(e => [e.exchangeId, e] as const)),
        false,
        () => false,
        () => true,
        () => false,
      ).postMutRb?.exchangeId ?? null
    )
  }
  assert.equal(
    selectWs(
      '{"type":"data","payload":{"id":"prj_58213","owner":"own_b2","own\\u0065r":"own_a1"}}\n{"type":"ack"}',
    ),
    null,
  )
  assert.equal(
    selectWs('{"type":"data","payload":{"id":"prj_58213","owner":"own_a1"}}\n{"type":"ack"}'),
    'rb',
  )

  const sioTerm: HydratableEntry = {
    ...entry('term', 100, 'ok', {
      arm: 'probe',
      method: 'POST',
      pathAndQuery: '/socket.io/?EIO=4&transport=polling&sid=abc',
      requestJson: '42["update",{"id":"prj_58213","owner":"own_a1"}]',
    }),
    entityId: 'prj_58213',
  }
  const selectSio = (after: string) => {
    const rb: HydratableEntry = {
      ...entry('rb', 200, after, {
        method: 'GET',
        pathAndQuery: '/socket.io/?EIO=4&transport=polling&sid=abc',
        evidenceRole: 'post_chain_readback',
      }),
      entityId: 'prj_58213',
    }
    return (
      selectVerifiedPostMutationReadback(
        [rb.exchangeId],
        sioTerm,
        new Map([sioTerm, rb].map(e => [e.exchangeId, e] as const)),
        false,
        () => false,
        () => true,
        () => false,
      ).postMutRb?.exchangeId ?? null
    )
  }
  assert.equal(
    selectSio('42["updated",{"id":"prj_58213","owner":"own_b2","owner":"own_a1"}]'),
    null,
  )
  assert.equal(
    selectSio('42\n["updated",{"id":"prj_58213","owner":"own_b2","owner":"own_a1"}]'),
    null,
  )
  assert.equal(
    selectSio('42/admin,\n["updated",{"id":"prj_58213","owner":"own_b2","owner":"own_a1"}]'),
    null,
  )
  assert.equal(selectSio('42\n["updated",{"id":"prj_58213","owner":"own_a1"}]'), 'rb')
  assert.equal(selectSio('42["updated",{"id":"prj_58213","owner":"own_a1"}]'), 'rb')
})

test('@kernel QA-61AB3307A n10 (R3-05 review 2) WS textFrames envelopes and zero-arg framed readbacks fail closed on lossy JSON', () => {
  const wsTerm: HydratableEntry = {
    ...entry('term', 100, '{"type":"ok","id":"prj_58213"}', {
      arm: 'probe',
      method: 'WS',
      pathAndQuery: '/ws',
      requestJson: '{"type":"update","id":"prj_58213","owner":"own_a1"}',
    }),
    entityId: 'prj_58213',
  }
  const selectWsStep = (rbExtra: Partial<HydratableEntry['step']>) => {
    const rb: HydratableEntry = {
      ...entry('rb', 200, '', {
        method: 'WS',
        pathAndQuery: '/ws',
        evidenceRole: 'post_chain_readback',
        ...rbExtra,
      }),
      entityId: 'prj_58213',
    }
    return (
      selectVerifiedPostMutationReadback(
        [rb.exchangeId],
        wsTerm,
        new Map([wsTerm, rb].map(e => [e.exchangeId, e] as const)),
        false,
        () => false,
        () => true,
        () => false,
      ).postMutRb?.exchangeId ?? null
    )
  }
  assert.equal(
    selectWsStep({
      body: JSON.stringify({
        textFrames: [
          '{"type":"data","payload":{"id":"prj_58213","owner":"own_b2","owner":"own_a1"}}',
        ],
      }),
    }),
    null,
  )
  assert.equal(
    selectWsStep({
      body: undefined,
      json: {
        textFrames: [
          '{"type":"data","payload":{"id":"prj_58213","owner":"own_b2","owner":"own_a1"}}',
        ],
      },
    }),
    null,
  )
  assert.equal(
    selectWsStep({
      body: JSON.stringify({
        textFrames: ['{"type":"data","payload":{"id":"prj_58213","owner":"own_a1"}}'],
      }),
    }),
    'rb',
  )
  assert.equal(
    selectWsStep({
      body: undefined,
      json: {
        textFrames: ['{"type":"data","payload":{"id":"prj_58213","owner":"own_a1"}}'],
      },
    }),
    'rb',
  )

  const sioZeroArgTerm: HydratableEntry = {
    ...entry('term', 100, 'ok', {
      arm: 'probe',
      method: 'POST',
      pathAndQuery: '/socket.io/?EIO=4&transport=polling&sid=abc',
      requestJson: '42["publish"]',
    }),
    entityId: 'prj_58213',
  }
  const selectSioZeroArg = (after: string) => {
    const pre: HydratableEntry = {
        ...entry('pre', 50, '42["state",{"id":"prj_58213","owner":"own_b2"}]', {
          method: 'GET',
          pathAndQuery: '/socket.io/?EIO=4&transport=polling&sid=abc',
        }),
        entityId: 'prj_58213',
      },
      rb: HydratableEntry = {
        ...entry('rb', 200, after, {
          method: 'GET',
          pathAndQuery: '/socket.io/?EIO=4&transport=polling&sid=abc',
          evidenceRole: 'post_chain_readback',
        }),
        entityId: 'prj_58213',
      }
    return (
      selectVerifiedPostMutationReadback(
        [rb.exchangeId],
        sioZeroArgTerm,
        new Map([sioZeroArgTerm, pre, rb].map(e => [e.exchangeId, e] as const)),
        false,
        () => false,
        () => true,
        () => false,
      ).postMutRb?.exchangeId ?? null
    )
  }
  assert.equal(
    selectSioZeroArg('42["state",{"id":"prj_58213","owner":"own_b2","owner":"own_a1"}]'),
    null,
  )
  assert.equal(selectSioZeroArg('42["state",{"id":"prj_58213","owner":"own_a1"}]'), 'rb')
})

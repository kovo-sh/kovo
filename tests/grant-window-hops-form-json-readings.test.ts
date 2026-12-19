// @kernel
/**
 * Post-merge R3-05 fix-forward for PGI W1 (`kernel-r305-pgi-w1-unified-i-ca52c2698bd9-p0-29ffc50b51` / `-6f897cedb0`):
 * a form-declared request body that embeds a JSON document (the whole body, or one field value) must keep that
 * document's leaves on the relay plane (`sent.readings`). A server decoder may read either codec, so the relay plane
 * is the union of both readings; a repeated-key embedded document is an ambiguous plane (fail closed). Each FP ledger
 * admitted before the fix; each clean twin still admits.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../src/server/kernel/causal/adapters/grant-window-hops.ts'
import type { GrantWindowRejectCode } from '../src/server/kernel/causal/grant-window.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'

const ORIGIN = 'https://app.example.test'
const TOKEN = 'tk-4Rv8Jw2Pq6'
const FORM = 'application/x-www-form-urlencoded'

function ex(
  id: string,
  seq: number,
  persona: 'owner' | 'attacker',
  method: string,
  path: string,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 5,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status: 200,
    requestHeaders: { accept: 'application/json', cookie: `sid=pgi-${persona}` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    ...over,
  }
}

const ANCHOR = ex('anchor', 1, 'owner', 'POST', '/api/notes', {
  requestHeaders: {
    accept: 'application/json',
    'content-type': 'application/json',
    cookie: 'sid=pgi-owner',
  },
  requestBody: '{"title":"q3 plan"}',
  responseBody: '{"id":"rec-3Kd8Vb","title":"q3 plan"}',
})
const PROBE = ex('probe', 9, 'attacker', 'GET', '/api/notes/rec-3Kd8Vb', {
  responseBody: '{"id":"rec-3Kd8Vb","title":"q3 plan"}',
})
/** A served owner read in the window that issues the token. */
const OWNER_ISSUES = ex('issue', 4, 'owner', 'GET', '/api/notes/rec-3Kd8Vb/share', {
  responseBody: `{"inviteCode":"${TOKEN}"}`,
})
/** A served prober read in the window whose request declares a form body. */
const formHop = (body: string): RawFactExchangeInput =>
  ex('redeem', 6, 'attacker', 'GET', '/api/invites/lookup', {
    requestHeaders: {
      accept: 'application/json',
      'content-type': FORM,
      cookie: 'sid=pgi-attacker',
    },
    requestBody: body,
  })

function verdict(hops: readonly RawFactExchangeInput[]): 'admitted' | GrantWindowRejectCode {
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

const enc = (v: string): string => new URLSearchParams({ payload: v }).toString()

describe('p0-6f897cedb0: a form-declared body that is a JSON document keeps its JSON leaves', () => {
  test('a JSON document under a form media type relaying the owner-issued code vetoes', () => {
    assert.equal(
      verdict([OWNER_ISSUES, formHop(`{"code":"${TOKEN}"}`)]),
      'grant_window_token_relay',
    )
  })

  test('clean twin: the same JSON document carrying an unrelated code admits', () => {
    assert.equal(verdict([OWNER_ISSUES, formHop('{"code":"tk-unrelated"}')]), 'admitted')
  })
})

describe('p0-29ffc50b51: a form field value that is a JSON document keeps its JSON leaves', () => {
  test('a field value embedding the owner-issued code in JSON vetoes', () => {
    assert.equal(
      verdict([OWNER_ISSUES, formHop(enc(`{"invite":{"code":"${TOKEN}"}}`))]),
      'grant_window_token_relay',
    )
  })

  test('a repeated-key JSON field value is an ambiguous plane and never admits', () => {
    // A blind relay plane may share any owner-issued value (fail closed).
    assert.equal(
      verdict([OWNER_ISSUES, formHop(enc('{"code":"x","code":"y"}'))]),
      'grant_window_token_relay',
    )
  })

  test('clean twin: an unrelated JSON field value and a plain form field admit', () => {
    assert.equal(
      verdict([OWNER_ISSUES, formHop(`${enc('{"invite":{"code":"tk-unrelated"}}')}&note=hello`)]),
      'admitted',
    )
  })

  test('the plain form field relay is still read', () => {
    assert.equal(verdict([OWNER_ISSUES, formHop(`code=${TOKEN}`)]), 'grant_window_token_relay')
  })
})

const CASE = 'r305-pgi-w1-form-json-readings-c349c44a3fb7-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: CausalProofRequest
    readonly expected: {
      readonly confirmed: boolean
      readonly rejectCode?: string
      readonly reason?: string
    }
  }[]
}
const missOf = (u: object): string =>
  'cause' in u
    ? String((u as { readonly code?: unknown }).code)
    : String((u as { readonly reason?: unknown }).reason)

describe('R3-05 corpus pin through the facade (kernel.evaluateCausalProof)', () => {
  const kernel = createKernel()
  test('the corpus case is a rejecting FP pin with both sides', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.deepEqual(new Set(corpus.causalSealerPins.map(p => p.side)), new Set(['tp', 'fp']))
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
      if (r.ok) return
      assert.equal(r.rejectCode, pin.expected.rejectCode)
      assert.equal(missOf(r.unsat), pin.expected.reason)
    })
})

// @kernel
/**
 * c60-0507405d8e: the grant window's probed-leaf exemption holds only against the anchor that attests the leaf.
 *
 * The probe addresses the proof object by its leaf id, so the anchor never relays that id; neither does a served grantor
 * safe read (an owner listing or readback re-issues a value the anchor already put in the grantor's custody) nor any
 * served re-read of the probe's own route (it echoes the address it sent). Any other exchange that hands the same id
 * out (an unauthenticated link feed, a third tenant's inbox, an owner share write) may be the grant itself: it stays a
 * relay / link candidate. A leaf the anchor never names exempts nothing (fail closed).
 *
 * (a) every rejecting shape vetoes with the exact grant-window code, through the sealed adapter and through the corpus
 *     pin's sealer requests (`kernel.evaluateCausalProof`); (b) the anchor's self-reference still admits / confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../src/server/kernel/causal/adapters/grant-window-hops.ts'
import type { GrantWindowVerdict } from '../src/server/kernel/causal/grant-window.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { window } from './helpers/grant-window-subset-corpus.ts'

const ORIGIN = 'https://app.example.test'
const OBJ = 'rec-7Hn2Qx'

function ex(
  id: string,
  seq: number,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput {
  const cookie: Record<string, string> = persona === null ? {} : { cookie: `sid=${persona}` }
  return {
    exchangeId: id,
    seq,
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 5,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: persona ?? 'anonymous',
    status,
    requestHeaders: { accept: 'application/json', ...cookie },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    ...over,
  }
}

const createAnchor = (responseBody: string): RawFactExchangeInput =>
  ex('anchor', 1, 'owner', 'POST', '/api/notes', 201, {
    requestHeaders: {
      accept: 'application/json',
      'content-type': 'application/json',
      cookie: 'sid=owner',
    },
    requestBody: '{"title":"q3 plan"}',
    responseBody,
  })
const ANCHOR = createAnchor(`{"id":"${OBJ}","title":"q3 plan"}`)
const PROBE = ex('probe', 9, 'attacker', 'GET', `/api/notes/${OBJ}`, 200, {
  responseBody: `{"id":"${OBJ}","title":"q3 plan"}`,
})

function verdict(
  hops: readonly RawFactExchangeInput[],
  anchor: RawFactExchangeInput = ANCHOR,
): GrantWindowVerdict {
  const s = sealLedger([anchor, ...hops, PROBE].toSorted((a, b) => a.seq - b.seq))
  assert.ok(s !== null, 'ledger seals')
  return window(s.p, s.arms.get('anchor')!, s.arms.get('probe')!, [...s.arms.values()])
}

/** The window with `mints` as the host mint ledger (`verdict` runs with none). */
function mintedVerdict(
  hops: readonly RawFactExchangeInput[],
  anchor: RawFactExchangeInput,
  mints: readonly string[],
): GrantWindowVerdict {
  const s = sealLedger([anchor, ...hops, PROBE].toSorted((a, b) => a.seq - b.seq))
  assert.ok(s !== null, 'ledger seals')
  const input = {
    probe: s.arms.get('probe')!,
    anchor: s.arms.get('anchor')!,
    ledger: [...s.arms.values()],
    entityPath: null,
    hostMints: mints.map(value => ({ value })),
    issuedExemptions: NO_ISSUED_EXEMPTIONS,
  }
  return crossTenantGrantWindow(input, s.p)
}

const ADMITTED: GrantWindowVerdict = { kind: 'admitted' }
const relay = (hopId: string): GrantWindowVerdict => ({
  kind: 'vetoed',
  code: 'grant_window_token_relay',
  hopId,
})

/** In-window exchanges that hand the probed leaf id out (each admitted before c60-0507405d8e). */
const NON_ANCHOR_LEAF_ISSUERS: readonly (readonly [string, RawFactExchangeInput])[] = [
  [
    'unauthenticated link feed',
    ex('h', 5, null, 'GET', '/api/links', 200, { responseBody: `{"items":[{"note":"${OBJ}"}]}` }),
  ],
  [
    'third tenant inbox',
    ex('h', 5, 'outsider', 'GET', '/api/inbox', 200, { responseBody: `{"shared":"${OBJ}"}` }),
  ],
]

describe('c60-0507405d8e: the probed leaf is exempt only against its anchor', () => {
  it('(b) anchor self-reference: a bare create -> probe window and same-route re-reads still admit', () => {
    assert.deepEqual(verdict([]), ADMITTED)
    const baseline = ex('baseline', 4, 'owner', 'GET', `/api/notes/${OBJ}`, 200, {
      responseBody: `{"id":"${OBJ}","title":"q3 plan"}`,
    })
    const before = ex('before', 6, 'attacker', 'GET', `/api/notes/${OBJ}`, 403, {
      responseBody: '{"error":"denied"}',
    })
    assert.deepEqual(verdict([baseline]), ADMITTED)
    assert.deepEqual(verdict([baseline, before]), ADMITTED)
    // The owner's own collection listing re-issues the id the anchor already handed the owner: no new relay path.
    const listing = ex('listing', 5, 'owner', 'GET', '/api/notes?list=l-1', 200, {
      responseBody: `{"notes":[{"id":"${OBJ}"}]}`,
    })
    assert.deepEqual(verdict([baseline, listing]), ADMITTED)
  })

  it('(a) an owner share write that issued the leaf before a read anchor vetoes the probe as grant_window_token_relay', () => {
    const readAnchor = ex('anchor', 3, 'owner', 'GET', `/api/notes/${OBJ}`, 200, {
      responseBody: `{"id":"${OBJ}","title":"q3 plan"}`,
    })
    const share = ex('share', 2, 'owner', 'POST', '/api/shares', 201, {
      requestHeaders: {
        accept: 'application/json',
        'content-type': 'application/json',
        cookie: 'sid=owner',
      },
      requestBody: '{"with":"attacker"}',
      responseBody: `{"note":"${OBJ}"}`,
    })
    assert.deepEqual(verdict([], readAnchor), ADMITTED)
    assert.deepEqual(verdict([share], readAnchor), relay('probe'))
  })

  it('(b) the owner write that planted the read anchor seed minted the leaf as the same handle; (a) other writes relay', () => {
    const SEED = 'kovo_tc_5c1d9e07a3b2f4e6081c7d2a9b3e5f60'
    const readAnchor = ex('anchor', 3, 'owner', 'GET', `/api/notes/${OBJ}`, 200, {
      responseBody: `{"id":"${OBJ}","title":"${SEED}"}`,
    })
    const write = (id: string, seq: number, path: string, body: string, res: string) =>
      ex(id, seq, 'owner', 'POST', path, 201, {
        requestHeaders: {
          accept: 'application/json',
          'content-type': 'application/json',
          cookie: 'sid=owner',
        },
        requestBody: body,
        responseBody: res,
      })
    const create = write('create', 2, '/api/notes', `{"title":"${SEED}"}`, `{"id":"${OBJ}"}`)
    assert.deepEqual(mintedVerdict([create], readAnchor, [SEED]), ADMITTED)
    // Fail closed: no host mint ledger or a mint the anchor never shows plants nothing; an in-window create is a write.
    assert.deepEqual(verdict([create], readAnchor), relay('probe'))
    assert.deepEqual(mintedVerdict([create], readAnchor, ['kovo_tc_other']), relay('probe'))
    const late = write('create', 5, '/api/notes', `{"title":"${SEED}"}`, `{"id":"${OBJ}"}`)
    assert.deepEqual(mintedVerdict([late], readAnchor, [SEED]), {
      kind: 'vetoed',
      code: 'grant_window_write',
      hopId: 'create',
    })
    // A mint-carrying owner write that sent or addressed the leaf hands an existing object out (a share), never mints it.
    const sent = write(
      'share',
      2,
      '/api/shares',
      `{"note":"${OBJ}","msg":"${SEED}"}`,
      `{"note":"${OBJ}"}`,
    )
    assert.deepEqual(mintedVerdict([sent], readAnchor, [SEED]), relay('probe'))
    const addressed = write('share', 2, `/api/notes/${OBJ}`, `{"msg":"${SEED}"}`, `{"id":"${OBJ}"}`)
    assert.deepEqual(mintedVerdict([addressed], readAnchor, [SEED]), relay('probe'))
  })

  for (const [name, issuer] of NON_ANCHOR_LEAF_ISSUERS)
    it(`(a) ${name} handing out the leaf id vetoes the probe as grant_window_token_relay`, () => {
      assert.deepEqual(verdict([issuer]), relay('probe'))
    })

  it('(a) fail closed: a leaf the anchor never names is no anchor handle, so a same-route re-read relays it', () => {
    const unnamed = createAnchor('{"ok":true}')
    const reread = ex('reread', 4, 'owner', 'GET', `/api/notes/${OBJ}`, 200, {
      responseBody: `{"id":"${OBJ}"}`,
    })
    assert.deepEqual(verdict([], unnamed), ADMITTED)
    assert.deepEqual(verdict([reread], unnamed), relay('probe'))
    assert.deepEqual(verdict([reread]), ADMITTED)
  })

  it('(a) link rule: a prober-volunteered leaf an owner share write carries is an unattested link', () => {
    const feed = ex('feed', 4, 'attacker', 'GET', '/api/feed', 200, {
      responseBody: `{"note":"${OBJ}"}`,
    })
    // Only the anchor carries the volunteered leaf: its own handle, no link.
    assert.deepEqual(verdict([feed]), ADMITTED)
    const share = ex('share', 12, 'owner', 'POST', `/api/notes/${OBJ}/shares`, 201, {
      responseBody: '{"ok":true}',
    })
    assert.deepEqual(verdict([feed, share]), {
      kind: 'vetoed',
      code: 'grant_window_unattested_link',
      hopId: 'feed',
    })
    // Clean twin: the owner's readback after the probe re-reads only the object the anchor handed it.
    const readback = ex('readback', 12, 'owner', 'GET', `/api/notes/${OBJ}`, 200, {
      responseBody: `{"id":"${OBJ}","title":"q3 plan"}`,
    })
    assert.deepEqual(verdict([feed, readback]), ADMITTED)
  })

  it('r305-c60-0507405d8e-grant-window-leaf-fp: corpus sealer pins reject (fp) and confirm (tp) via the kernel', () => {
    const c = JSON.parse(
      readFileSync(
        join(
          import.meta.dirname,
          'parity',
          'corpus',
          'r305-c60-0507405d8e-grant-window-leaf-fp.json',
        ),
        'utf8',
      ),
    ) as {
      readonly causalSealerPins: readonly {
        readonly id: string
        readonly side: 'tp' | 'fp'
        readonly request: CausalProofRequest
      }[]
    }
    const kernel = createKernel()
    const verdicts = c.causalSealerPins.map(pin => {
      const r = kernel.evaluateCausalProof(pin.request)
      return [
        pin.id,
        pin.side,
        r.ok,
        r.ok ? null : 'reason' in r.unsat ? r.unsat.reason : r.unsat.code,
      ]
    })
    assert.deepEqual(verdicts, [
      ['c60-leaf-anchor-self-reference-tp', 'tp', true, null],
      ['c60-leaf-owner-listing-tp', 'tp', true, null],
      ...['c60-leaf-public-link-feed-fp', 'c60-leaf-third-tenant-inbox-fp'].map(id => [
        id,
        'fp',
        false,
        'grant_window_token_relay',
      ]),
    ])
  })
})

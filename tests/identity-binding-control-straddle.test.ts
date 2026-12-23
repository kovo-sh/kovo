// @kernel
/**
 * Identity binding causal control vs host event order. Kernel `seq` is completion-ordered, so a same-shape attacker
 * control whose response lands after the victim canary mint (`mint.seq < ctl.seq`) may still have been SENT before the
 * mint committed (`ctl.sent < mint.done`). Such a control lacks c only because c did not exist yet; it cannot witness
 * that c was absent from the attacker's view before the binding flow. The clean twin (control sent after the mint
 * completed) must keep confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  buildEvidenceFactGraph,
  evaluateIdentityBindingOracle,
} from '../src/server/kernel/index.ts'
import type {
  IdentityBindingClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/index.ts'

const C = 'kovo_k4_5d2e8b1f7a3c9e60b4'
const VIC_ID = 'u_alice_01'
const TOKENS: Readonly<Record<string, string>> = {
  mallory: 'att-tok-7f3e9a2c4b1d8e65',
  alice: 'vic-tok-2b8d4e6f1a9c3b07',
}
type Ex = RawFactExchangeInput
type Order = readonly [sent: number, done: number]

function ex(
  id: string,
  seq: number,
  order: Order,
  persona: string,
  method: string,
  path: string,
  status: number,
  req: unknown,
  res: unknown,
): Ex {
  return {
    exchangeId: id,
    seq,
    sentOrder: order[0],
    doneOrder: order[1],
    origin: 'https://app.test',
    method,
    pathAndQuery: path,
    actorPersona: persona,
    status,
    requestHeaders: { authorization: `Bearer ${TOKENS[persona]}` },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req), requestJson: req }),
    ...(res === undefined ? {} : { responseBody: JSON.stringify(res), responseJson: res }),
  }
}
const mint: MintedCanaryInput = {
  value: C,
  persona: 'alice',
  mintExchangeId: 'mint',
  mintSeq: 1,
  objectId: VIC_ID,
}
const claim: IdentityBindingClaim = {
  canary: C,
  attackerPrincipal: 'mallory',
  victimPrincipal: 'alice',
  credentialOwner: 'mallory',
  bindingExchangeId: 'bind',
  selfReadExchangeId: 'read',
  idpIssuance: { kind: 'unbound', reason: 'no lab IdP in this fixture' },
  victimIdentifiers: ['alice@corp.test'],
}

/** Victim mint, attacker same-shape control lacking c, OAuth binding callback, selector-free self-read returning c. */
function transcript(mintOrder: Order, ctlOrder: Order): Ex[] {
  return [
    ex(
      'mint',
      1,
      mintOrder,
      'alice',
      'PATCH',
      '/me',
      200,
      { bio: C },
      { id: VIC_ID, email: 'alice@corp.test', bio: C },
    ),
    ex('pre', 2, ctlOrder, 'mallory', 'GET', '/me', 200, undefined, {
      id: 'u_mallory_02',
      email: 'mallory@corp.test',
      bio: 'hi',
    }),
    ex(
      'bind',
      3,
      [20, 21],
      'mallory',
      'GET',
      '/oauth/callback?state=st_8c1f02&code=cd_4a2e77',
      302,
      undefined,
      undefined,
    ),
    ex('read', 4, [22, 23], 'mallory', 'GET', '/me', 200, undefined, {
      id: VIC_ID,
      email: 'alice@corp.test',
      bio: C,
    }),
  ]
}
const run = (exchanges: readonly Ex[]) =>
  evaluateIdentityBindingOracle({
    graph: buildEvidenceFactGraph({ exchanges, mintedCanaries: [mint] }),
    claim,
  })

test('identity binding clean twin: control sent after the victim mint completed confirms', () => {
  // mint sent=1 done=2; control sent=3 (> mint.done) done=4.
  const res = run(transcript([1, 2], [3, 4]))
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
})

test('identity binding: control sent before the victim mint committed is not a pre-binding absence witness', () => {
  // mint sent=1 done=6 (commits late); control sent=2 (< mint.done) lands at done=7, so mint.seq < ctl.seq still holds.
  const exchanges = transcript([1, 6], [2, 7])
  const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries: [mint] })
  const ctl = graph.exchangesById.get('pre')
  const mintEx = graph.exchangesById.get('mint')
  assert.deepEqual(
    mintEx?.hostOrder,
    { sent: 1, done: 6 },
    'mint host order stamps survive the builder',
  )
  assert.deepEqual(
    ctl?.hostOrder,
    { sent: 2, done: 7 },
    'control host order stamps survive the builder',
  )
  assert.ok(mintEx!.seq < ctl!.seq, 'completion order alone places the control after the mint')
  const res = run(exchanges)
  assert.equal(
    res.confirmed,
    false,
    'control straddling the mint commit must not confirm identity binding',
  )
  assert.notEqual(res.rejectedBy, null)
})

// ---------------------------------------------------------------- BH94 parity corpus pins (identityBinding block)
interface IdentityBindingCorpusCase {
  id: string
  expected: { confirmed: boolean; rejectedBy?: string }
  claim: IdentityBindingClaim
  mintedCanaries: MintedCanaryInput[]
  exchanges: RawFactExchangeInput[]
}
const corpusDir = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
for (const pin of [
  'r305-identity-binding-bh94-control-straddles-mint-fp',
  'r305-identity-binding-bh94-attacker-write-in-control-window-fp',
  'r305-identity-binding-bh94-foreign-write-straddles-control-fp',
  'r305-c78-w3c-identity-binding-write-straddles-self-read-fp',
  'r305-qa5f6f7f95e-n7-control-header-shape-fp',
])
  test(`parity corpus ${pin}: rejecting pins reject, TP twins confirm`, () => {
    const doc = JSON.parse(readFileSync(join(corpusDir, `${pin}.json`), 'utf8')) as {
      id: string
      side: string
      expected: { confirmed: boolean }
      covers: { files: string[] }
      identityBinding: { cases: IdentityBindingCorpusCase[] }
    }
    assert.equal(doc.id, pin)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/oracles/identity-binding.ts'))
    assert.ok(doc.identityBinding.cases.some(c => c.expected.confirmed))
    assert.ok(doc.identityBinding.cases.some(c => !c.expected.confirmed))
    for (const c of doc.identityBinding.cases) {
      const graph = buildEvidenceFactGraph({
        exchanges: c.exchanges,
        mintedCanaries: c.mintedCanaries,
      })
      const res = evaluateIdentityBindingOracle({ graph, claim: c.claim })
      assert.equal(res.confirmed, c.expected.confirmed, `${c.id}: ${res.rejectedBy} ${res.reason}`)
      if (c.expected.rejectedBy) assert.equal(res.rejectedBy, c.expected.rejectedBy, c.id)
    }
  })

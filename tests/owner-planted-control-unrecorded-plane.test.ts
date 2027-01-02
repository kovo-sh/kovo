/**
 * P0 pmr-4fd13ef73f11: the owner-planted core rebuilt a control's unrecorded request headers as an empty plane, so a 403
 * the host cannot place (another workspace's selector, a junk token) bound as the terminal's own refused control.
 * An unrecorded plane binds to nothing; a recorded one, empty or with content negotiation in it, still does.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { compositeEntries, REPLAY_ORIGIN } from '../scripts/lib/corpus-entry-builder.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
} from '../src/server/composite-receipt.ts'
import { refusedAnonymous, refusedProber } from './helpers/composite-owner-planted.ts'
import { controlScope } from '../src/server/kernel/authz/owner-planted-control.ts'

const KEY = 'owner-planted-control-test-key'
const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
type Pin = CorpusCase & { readonly unrecordedHeaderPlanes?: readonly string[] }
const caseOf = (id: string): Pin => corpus.find(c => c.id === id)!
const PIN = caseOf('r305-pmr-unrecorded-control-plane-4fd13ef73f11-fp')
const SIBLING = caseOf('aks-w1d-composite-authz-terminal-tp')
const ANONYMOUS = refusedAnonymous(SIBLING)
type Headers = Record<string, string>

const withControlHeaders = (c: CorpusCase, requestHeaders: Headers): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e => (e.id === 'hop2_ctl' ? { ...e, requestHeaders } : e)),
})
/** The signed transcript of `c`, the request headers of `unrecorded` left out as `HostFactLog` projects a null plane. */
const entriesOf = (c: CorpusCase, unrecorded: readonly string[]) =>
  compositeEntries(c, false, null, KEY).map(({ hostSignature: _old, ...e }) => {
    const step = { ...e.step }
    if (unrecorded.includes(e.exchangeId)) delete step.requestHeaders
    const entry = { ...e, step }
    return { ...entry, hostSignature: signHostRecord(entry, KEY) }
  })

function confirms(c: CorpusCase, unrecorded: readonly string[]): boolean {
  const comp = c.composite!
  const hop = (hopId: string, id: string, exchangeIds: string[]) => {
    const { method, pathAndQuery } = c.exchanges.find(e => e.id === id)!
    return {
      ...{ hopId, surface: 'http' as const, exchangeIds, oobEventIds: [], browserTraceIds: [] },
      ...{ claimedDelta: comp.claimedDelta, producedCapabilities: [], consumedCapabilities: [] },
      target: { origin: REPLAY_ORIGIN, method, pathAndQuery },
    }
  }
  const receipt: CompositeProofReceipt = {
    chainId: comp.chainId,
    terminalVulnClass: comp.terminalVulnClass,
    replayMode: 'fresh_clean_replay',
    hops: [
      hop('hop_1', 'hop1_ex', ['hop1_ex']),
      hop('hop_2', 'hop2_prb', ['hop2_ctl', 'hop2_prb']),
    ],
    causalEdges: comp.causalEdges ?? [],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'hop2_prb',
      claimedImpact: comp.claimedDelta,
      summary: comp.claimedDelta,
      preChainControlExchangeIds: ['hop2_ctl'],
      postChainReadbackExchangeIds: [],
    },
  }
  const entries = entriesOf(c, unrecorded)
  const options = { signingKey: KEY, attackerPersonas: ['user_b'] }
  return verifyCompositeReceipt(receipt, { entries }, options).confirmed
}

describe('an owner-planted control whose request headers the host never recorded', () => {
  it('rejects the pinned 403: the selector it was refused for may be what is missing', () => {
    assert.deepEqual(PIN.unrecordedHeaderPlanes, ['hop2_ctl'])
    assert.equal(replayCase(PIN).confirmed, false, 'the recorded selector differs')
    assert.equal(confirms(PIN, PIN.unrecordedHeaderPlanes!), false)
  })

  it('rejects an anonymous control, and a chain with neither or only the terminal plane recorded', () => {
    for (const c of [PIN, SIBLING, ANONYMOUS])
      for (const ids of [['hop2_ctl'], ['hop2_prb'], ['hop2_ctl', 'hop2_prb']])
        assert.equal(confirms(c, ids), false, `${c.id} ${ids.join()}`)
  })

  it('TP twins: a recorded plane still binds, empty or beside content negotiation', () => {
    const noise = { accept: 'application/json', 'user-agent': 'qa/1.0' }
    for (const c of [PIN, SIBLING])
      for (const headers of [{}, noise])
        assert.equal(confirms(withControlHeaders(c, headers), []), true, c.id)
  })

  it('reads no request from an unrecorded plane', () => {
    const read = (ids: readonly string[]) => {
      const entries = entriesOf(ANONYMOUS, ids)
      const at = (id: string) => entries.find(e => e.exchangeId === id)!
      const [control, term] = [at('hop2_ctl'), at('hop2_prb')]
      const scope = controlScope(control, term, ['inv_7Kq2Lm5x'], () => true)
      return scope?.kind ?? null
    }
    assert.deepEqual(read([]), 'same')
    assert.deepEqual(read(['hop2_ctl']), null)
  })
})

describe("an owner-planted control on another credential plane than the terminal's", () => {
  const COOKIE = caseOf('r305-owner-planted-control-selector-cookie-4fd13ef73f11-fp')
  const cookie = 'current_workspace=ws_own'

  it('rejects a selector cookie swapped, added or dropped, and a junk credential', () => {
    assert.equal(replayCase(COOKIE).confirmed, false)
    const others: readonly Headers[] = [
      { cookie: `${cookie}; team=t_other` },
      {},
      { cookie, authorization: 'Bearer junk' },
      { cookie: '[redacted]' },
    ]
    for (const headers of others)
      assert.equal(
        confirms(withControlHeaders(COOKIE, headers), []),
        false,
        JSON.stringify(headers),
      )
  })

  it('TP twin: the same jar binds beside content negotiation', () => {
    const noise = { cookie, accept: 'application/json', 'user-agent': 'qa/1.0' }
    assert.equal(confirms(withControlHeaders(COOKIE, noise), []), true)
  })

  it('an anonymous control may shed the jar and still asks for the same object, but proves no claim', () => {
    const exchanges = ANONYMOUS.exchanges.map(e =>
      e.id === 'hop2_prb' ? { ...e, requestHeaders: { cookie } } : e,
    )
    const entries = entriesOf({ ...ANONYMOUS, exchanges }, [])
    const at = (id: string) => entries.find(e => e.exchangeId === id)!
    const scope = controlScope(at('hop2_ctl'), at('hop2_prb'), ['inv_7Kq2Lm5x'], () => true)
    assert.equal(scope?.kind, 'same')
    assert.equal(confirms({ ...ANONYMOUS, exchanges }, []), false)
  })
})

describe('a shared feed that refuses only an anonymous caller (FP-18)', () => {
  const FEED = caseOf('r305-ka-w2a2-fp18-owner-planted-fp')

  it('FP pin: an anonymous 401 beside two served members proves no bypass', () => {
    assert.equal(replayCase(FEED).confirmed, false)
  })

  it('TP twin: the same chain confirms once the prober is refused a sibling', () => {
    const r = replayCase(refusedProber(FEED))
    assert.equal(r.confirmed, true, r.reason)
  })
})

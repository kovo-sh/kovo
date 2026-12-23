/**
 * `browser_cswsh` Wave-0 red spec (@kernel): the corpus pins (`tests/parity/corpus/*.json` `browserCswshPins`) replay
 * through the untouched `evaluateBrowserCswsh`, every clean-twin red-team class (C1-C7) and forgery has a rejecting
 * pin, and each confirming twin fails closed under single-field forgery. A new matrix case is one new corpus file,
 * never an edit here.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateBrowserCswsh,
  type BrowserCswshInput,
} from '../src/server/kernel/oracles/browser-cswsh.ts'
import { wsHttpOrigin } from '../src/server/kernel/support/browser-stack-custody.ts'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  fuzzCleanTwins,
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_CSWSH_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-cswsh.mts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: string
  readonly input: BrowserCswshInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface MatrixCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly browserCswshPins?: readonly Pin[]
}

const CORPUS = new URL('./parity/corpus/', import.meta.url)
const CASES: MatrixCase[] = readdirSync(CORPUS)
  .filter(f => f.endsWith('.json'))
  .sort()
  .map(f => JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as MatrixCase)
  .filter(c => c.browserCswshPins !== undefined)

const FILE = 'src/server/kernel/oracles/browser-cswsh.ts'
const pins = CASES.flatMap(c => c.browserCswshPins ?? [])
const clone = (v: BrowserCswshInput): Record<string, any> => JSON.parse(JSON.stringify(v))

describe('browser_cswsh corpus pins (@kernel)', () => {
  it('has corpus cases', () => assert.ok(CASES.length > 0))
  for (const c of CASES) {
    it(`${c.id} is a rejecting FP case with a confirming twin`, () => {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.covers.files.includes(FILE))
      const own = c.browserCswshPins ?? []
      assert.ok(own.some(p => p.side === 'tp'))
      assert.ok(own.some(p => p.side === 'fp'))
    })
  }
  for (const p of pins) {
    it(`browser cswsh ${p.side.toUpperCase()} ${p.id}`, () => {
      assert.equal(p.oracle, 'browser_cswsh')
      assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
      const v = evaluateBrowserCswsh(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
      assert.ok(v.reason.trim().length > 0)
    })
  }

  it('covers every clean-twin red-team class and forgery rejection', () => {
    const rejected = new Set(pins.filter(p => p.side === 'fp').map(p => p.expected.reasonCode))
    for (const code of [
      'cswsh_no_disclosure', // C1 public ticker digests, C2 101 + error greeting
      'cswsh_no_state_change', // C2 101 + close, no readback delta
      'cswsh_not_upgraded', // C3 Origin-enforced 403, browser-blocked, unverified accept
      'cswsh_unauth_twin_disclosed', // C1 / C4 the cookie-less twin also receives the canary
      'cswsh_canary_echo', // C5 client frame / URL / handshake line carries the canary
      'cswsh_canary_not_cross_site', // C6 same-site sibling port
      'cswsh_unauth_twin_changed_state', // public mutation
      'cswsh_unauth_twin_invalid',
      'cswsh_missing_unauth_twin',
      'cswsh_ambient_cookie_unattested',
      'cswsh_samesite_blocks',
      'cswsh_initiator_unbound',
      'cswsh_session_unsealed',
      'cswsh_custody_unsealed',
      'cswsh_frames_truncated',
      'cswsh_host_order_broken',
      'cswsh_weak_canary',
      'cswsh_traffic_interleaved', // P0 78ab731fb5c4: a broadcast write / owner-page write beside the socket
      'cswsh_traffic_unplaced',
      'cswsh_idle_socket',
    ]) {
      assert.ok(rejected.has(code), `no rejecting pin for ${code}`)
    }
  })
})

describe('browser_cswsh confirming twins fail closed under single-field forgery (@kernel)', () => {
  const twinOf = (x: Record<string, any>) =>
    x.evidence.kind === 'frame_disclosure' ? x.evidence.twin : x.evidence.twin.session
  const mutations: Array<readonly [string, (x: Record<string, any>) => void]> = [
    ['custody unsealed', x => void (x.custody.sealed = false)],
    ['session HMAC unset', x => void (x.custody.sessionCookie.valueHmac = '')],
    ['session SameSite omitted', x => void (x.custody.sessionCookie.sameSite = 'omitted')],
    ['canary equals target', x => void (x.canaryOrigin = x.targetOrigin)],
    ['session kind forged', x => void (x.principalB.kind = 'ws_session')],
    ['session handle unset', x => void (x.principalB.handle = '')],
    [
      'handshake headers truncated',
      x => void (x.principalB.handshakeHeaders = { kind: 'truncated' }),
    ],
    ['Origin line missing', x => void (x.principalB.handshakeHeaders.lines = [])],
    [
      'handshake refused 401',
      x => void (x.principalB.handshake = { kind: 'refused', status: 401 }),
    ],
    ['handshake status forged', x => void (x.principalB.handshake.status = '101')],
    ['handshake span unstamped', x => void delete x.principalB.handshakeSpan.sent],
    ['frame canary unknown kind', x => void (x.principalB.frames.frames[0].canary.kind = 'maybe')],
    ['frame digest unset', x => void (x.principalB.frames.frames[0].digest = '')],
    [
      'socket URL is http',
      x => void (x.principalB.wsUrl = x.principalB.wsUrl.replace('wss:', 'https:')),
    ],
    [
      'socket URL carries credentials',
      x => void (x.principalB.wsUrl = 'wss://u:p@app-a.example/live'),
    ],
    ['twin URL differs', x => void (twinOf(x).wsUrl += '?other=1')],
    ['twin frames truncated', x => void (twinOf(x).frames = { kind: 'truncated', omitted: 1 })],
    ['twin initiator foreign', x => void (twinOf(x).initiatorOrigin = 'https://other-b.example')],
    [
      'twin extra sent frame',
      x => void twinOf(x).frames.frames.unshift({ ...twinOf(x).frames.frames[0] }),
    ],
    ['evidence kind unknown', x => void (x.evidence.kind = 'connected')],
    ['round traffic unplaced', x => void (x.roundTraffic = { kind: 'unplaced', count: 1 })],
    ['round traffic absent', x => void delete x.roundTraffic],
    [
      'round request span unstamped',
      x => void x.roundTraffic.requests.push({ hostSpan: { sent: Number.NaN, done: 1 } }),
    ],
    [
      'duplicate session cookie attached',
      x => void x.principalB.attachedCookies.cookies.push({ name: 'sid', valueHmac: 'other' }),
    ],
  ]
  for (const p of pins.filter(pp => pp.side === 'tp')) {
    for (const [label, mutate] of mutations) {
      it(`${p.id}: ${label} never confirms`, () => {
        const x = clone(p.input)
        mutate(x)
        assert.equal(evaluateBrowserCswsh(x as BrowserCswshInput).confirmed, false)
      })
    }
  }

  it('malformed top-level input fails closed without throwing', () => {
    for (const bad of [null, undefined, 7, 'x', [], {}]) {
      const v = evaluateBrowserCswsh(bad as unknown as BrowserCswshInput)
      assert.deepEqual([v.confirmed, v.reasonCode], [false, 'cswsh_malformed_input'])
    }
  })

  it('is deterministic over repeated evaluation', () => {
    for (const p of pins)
      assert.deepEqual(evaluateBrowserCswsh(p.input), evaluateBrowserCswsh(p.input))
  })

  it('wsHttpOrigin maps only credential-free ws(s) URLs to their http(s) origin', () => {
    assert.equal(wsHttpOrigin('wss://app-a.example:8443/live?x=1'), 'https://app-a.example:8443')
    assert.equal(wsHttpOrigin('ws://127.0.0.1:9/x'), 'http://127.0.0.1:9')
    for (const bad of ['https://app-a.example/', 'wss://u:p@app-a.example/', 'not a url', 7, null])
      assert.equal(wsHttpOrigin(bad), null)
  })
})

/** Family Q variant -> the exact kernel rejection on a [frame_disclosure, state_mutation] seed. */
const FAMILY_Q_REJECTIONS: Readonly<Record<string, readonly [string, string]>> = {
  twin_shares_effect: ['cswsh_unauth_twin_disclosed', 'cswsh_unauth_twin_changed_state'],
  no_authority_effect: ['cswsh_no_disclosure', 'cswsh_no_state_change'],
  cookie_unattested: ['cswsh_ambient_cookie_unattested', 'cswsh_ambient_cookie_unattested'],
  handshake_refused: ['cswsh_not_upgraded', 'cswsh_not_upgraded'],
  same_site_canary: ['cswsh_canary_not_cross_site', 'cswsh_canary_not_cross_site'],
  client_frame_echo: ['cswsh_canary_echo', 'cswsh_canary_echo'],
  twin_ticket_url: ['cswsh_unauth_twin_invalid', 'cswsh_unauth_twin_invalid'],
  interleaved_request: ['cswsh_traffic_interleaved', 'cswsh_traffic_interleaved'],
  idle_socket: ['cswsh_no_disclosure', 'cswsh_idle_socket'],
}

describe('clean-twin Family Q: browser_cswsh negative-control forgeries (@kernel)', () => {
  const seeds = loadAllCorpusSeeds().cswsh
  const familyQ = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_q_cswsh_negative_control',
  )

  it('seeds every confirming corpus TP and registers every C1-C7 variant', () => {
    assert.equal(seeds.length, pins.filter(p => p.side === 'tp').length)
    assert.deepEqual(
      familyQ.map(v => v.variant),
      [...R305_CSWSH_VARIANTS.forgeCswshNegativeControlBinding],
    )
  })

  for (const v of familyQ) {
    it(`${v.variant}: applies to >= 1 seed and every mutant rejects`, () => {
      let applied = 0
      for (const seed of seeds) {
        const r = v.mutate(seed.subject)
        if (!r.applied) continue
        applied += 1
        const verdict = evaluateFuzzSubject(r.mutated)
        const kind = (seed.subject as { input: { evidence: { kind: string } } }).input.evidence.kind
        const want = FAMILY_Q_REJECTIONS[v.variant][kind === 'frame_disclosure' ? 0 : 1]
        assert.equal(verdict.confirmed, false, `${seed.fixture} ${v.variant}`)
        assert.equal(verdict.rejectedBy, want, `${seed.fixture} ${v.variant}`)
      }
      assert.ok(applied > 0, `${v.variant} applies to no seed`)
    })
  }

  it('the single-mutator clean-twin fuzz finds 0 counterexamples on the cswsh seeds', () => {
    const report = fuzzCleanTwins(seeds, evaluateFuzzSubject)
    assert.equal(report.skippedBaselines.length, 0)
    assert.ok(report.appliedCount > 0)
    assert.deepEqual(report.counterexamples, [])
  })
})

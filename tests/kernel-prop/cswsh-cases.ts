/**
 * `browser_cswsh` property cases for `kernel-soundness-fuzz.test.ts` (Family 7): every confirming corpus TP
 * (`tests/parity/corpus/*.json` `browserCswshPins`) either keeps its verdict under a benign host-axis transform
 * (uniform span shift, consistent context / handle renaming) or loses it under any non-empty subset of independently
 * breaking single-fact forgeries (each one alone must reject: the red-team classes C1-C7 plus custody forgeries).
 */
import { readdirSync, readFileSync } from 'node:fs'
import type { BrowserCswshInput } from '../../src/server/kernel/oracles/browser-cswsh.ts'
import type { Rng } from './generators.ts'

type J = Record<string, any>

const CORPUS = new URL('../parity/corpus/', import.meta.url)

/** Every confirming `browserCswshPins` input of the corpus (file order, then pin order). */
export function cswshTpSeeds(): readonly BrowserCswshInput[] {
  return readdirSync(CORPUS)
    .filter(f => f.endsWith('.json'))
    .sort()
    .flatMap(f => {
      const c = JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as J
      const pins = Array.isArray(c.browserCswshPins) ? (c.browserCswshPins as J[]) : []
      return pins.filter(p => p.side === 'tp').map(p => p.input as BrowserCswshInput)
    })
}

const twinSession = (x: J): J =>
  x.evidence.kind === 'frame_disclosure' ? x.evidence.twin : x.evidence.twin.session
const sessions = (x: J): J[] => [x.principalB, twinSession(x)]

/** Independently breaking forgeries: each alone turns a confirming input into a rejection. */
export const CSWSH_BREAKS: readonly (readonly [string, (x: J, r: Rng) => void])[] = [
  [
    'cookie list truncated (CDP attests no Cookie line)',
    x => void (x.principalB.attachedCookies = { kind: 'truncated' }),
  ],
  [
    'session SameSite not None',
    (x, r) => void (x.custody.sessionCookie.sameSite = r.pick(['Lax', 'Strict', 'omitted'])),
  ],
  [
    'handshake refused',
    (x, r) =>
      void (x.principalB.handshake = {
        kind: 'refused',
        status: r.pick([400, 401, 403, 404, 426]),
      }),
  ],
  [
    'handshake blocked by the browser',
    x => void (x.principalB.handshake = { kind: 'blocked_by_browser' }),
  ],
  ['Sec-WebSocket-Accept unverified', x => void (x.principalB.handshake.acceptVerified = false)],
  [
    'same-site sibling-port canary (C6)',
    x => void (x.canaryOrigin = x.targetOrigin.replace(/(:\d+)?$/, ':8443')),
  ],
  [
    'Origin line removed',
    x =>
      void (x.principalB.handshakeHeaders.lines = x.principalB.handshakeHeaders.lines.filter(
        (l: J) => l.name.toLowerCase() !== 'origin',
      )),
  ],
  ['foreign initiator', x => void (x.principalB.initiatorOrigin = 'https://other-b.example')],
  [
    'principal frames truncated',
    (x, r) => void (x.principalB.frames = { kind: 'truncated', omitted: r.int(1, 9) }),
  ],
  ['custody unauthenticated', x => void (x.custody.authenticated = false)],
  [
    'twin shares the principal context',
    x => void (twinSession(x).browserContextId = x.principalB.browserContextId),
  ],
  [
    'twin socket URL differs (C4 ticket)',
    (x, r) => void (twinSession(x).wsUrl += `?t=${r.int(1, 999)}`),
  ],
  [
    'twin sent different client frames',
    x =>
      void (twinSession(x).frames.frames.find((f: J) => f.direction === 'sent').digest = 'f'.repeat(
        64,
      )),
  ],
  [
    'twin attached a cookie',
    x =>
      void (twinSession(x).attachedCookies = {
        kind: 'lossless',
        cookies: [{ name: 'other', valueHmac: 'h' }],
      }),
  ],
  [
    'no authority effect (C1 / C2)',
    x => {
      if (x.evidence.kind === 'frame_disclosure')
        for (const f of x.principalB.frames.frames ?? []) f.canary = { kind: 'absent' }
      else
        x.evidence.principalBReadback.after.stateDigest =
          x.evidence.principalBReadback.before.stateDigest
    },
  ],
  [
    'twin shares the effect (C1 / C4 / public mutation)',
    x => {
      if (x.evidence.kind === 'frame_disclosure')
        for (const f of x.evidence.twin.frames.frames ?? []) f.canary = { kind: 'carries' }
      else x.evidence.twin.after.stateDigest = x.evidence.principalBReadback.after.stateDigest
    },
  ],
  ['missing twin', x => void (x.evidence = { kind: 'missing_twin' })],
  [
    'a round request interleaves the socket evidence (broadcast / owner-page write)',
    x => {
      // An already-unplaced log (an earlier break) rejects on its own.
      if (!Array.isArray(x.roundTraffic?.requests)) return
      const rb = x.evidence.kind === 'state_mutation' ? x.evidence.principalBReadback : null
      const at =
        rb === null
          ? x.principalB.handshakeSpan.sent
          : (rb.before.hostSpan.done + rb.after.hostSpan.sent) / 2
      x.roundTraffic.requests.push({ hostSpan: { sent: at, done: at + 0.25 } })
    },
  ],
  [
    'round traffic unplaced',
    (x, r) => void (x.roundTraffic = { kind: 'unplaced', count: r.int(1, 9) }),
  ],
]

/** Benign host-axis transforms: a uniform host-clock shift and a consistent context / handle renaming. */
export function cswshBenign(input: BrowserCswshInput, r: Rng): BrowserCswshInput {
  const x = JSON.parse(JSON.stringify(input)) as J
  const shift = r.int(1, 1_000_000) + r.next()
  const walk = (v: unknown): void => {
    if (Array.isArray(v)) return v.forEach(walk)
    if (typeof v !== 'object' || v === null) return
    const o = v as J
    if (typeof o.sent === 'number' && typeof o.done === 'number')
      Object.assign(o, { sent: o.sent + shift, done: o.done + shift })
    else Object.values(o).forEach(walk)
  }
  walk(x)
  const rename = new Map(
    sessions(x).map(s => [s.browserContextId as string, r.canaryId('ctx', 10)]),
  )
  for (const s of sessions(x)) {
    s.browserContextId = rename.get(s.browserContextId)
    s.handle = `${s.browserContextId}:${r.canaryId('ws', 6)}`
  }
  x.custody.browserContextId = x.principalB.browserContextId
  return x as BrowserCswshInput
}

/** One property case: a TP seed, then either a benign transform (expect confirm) or 1-3 breaks (expect reject). */
export function cswshCase(seeds: readonly BrowserCswshInput[], r: Rng) {
  const seed = cswshBenign(r.pick(seeds), r)
  if (r.bool(0.2)) return { input: seed, expectConfirmed: true, label: 'benign' }
  const x = JSON.parse(JSON.stringify(seed)) as J
  const breaks = r.subset(CSWSH_BREAKS, 1, 3)
  for (const [, apply] of breaks) apply(x, r)
  return {
    input: x as BrowserCswshInput,
    expectConfirmed: false,
    label: breaks.map(([l]) => l).join(' + '),
  }
}

// @kernel @fixes FIX-QA-3E3142DEB-HOST-ORDER-MISSED-SITES
/**
 * FIX-QA-3E3142DEB-HOST-ORDER-MISSED-SITES: the two straddle sites the QA 3e3142deb guard pinned.
 *
 * 1. `composite-receipt` dagMintedCaps: an in-DAG minting exchange counts only if its host span completed strictly before
 *    the attestation instant (`kernel/support/host-order.ts`), never by its single send stamp.
 * 2. `flow-canary` anon window: facts carry no send stamps, so a victim write completing after the seed (before the
 *    probe/anon window, or after it) may straddle the window and taints it; completion rank alone never clears it.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import '../src/server/terminal-oracle-registry.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { main } from '../scripts/check-host-order-window.ts'
import { liveShimGroupFiles, loadLiveShimPooling } from '../scripts/lib/path-aliases.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  evaluateFlowCanary,
  type FlowCanaryFact,
  type FlowCanaryInput,
  type FlowCanaryMint,
} from '../src/server/kernel/oracles/flow-canary.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'https://api.example.test'
const KEY = 'fix-qa-3e3142deb-host-order-missed-sites-key-13579'
const CAP = 'cap:hop_1:salt'
const FLOW_ORIGIN = 'https://app.example.test'

type Clock = { readonly startedAt?: number; readonly endedAt?: number }

function entry(
  id: string,
  arm: 'control' | 'probe',
  step: Partial<ImpactStep>,
  seq: number,
  ts: number,
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  const rec = {
    exchangeId: id,
    origin: ORIGIN,
    timestampMs: ts,
    seq,
    actorPersona: 'member_a',
    actorRoleLabel: 'member (org_alpha)',
    actorTenant: 'org_alpha',
    cleanSession: true,
    step: {
      id,
      arm,
      method: 'GET',
      pathAndQuery: '/v1/balance',
      route: (step.pathAndQuery ?? '/v1/balance').split('?')[0],
      status: 200,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'org_alpha',
        auth: 'bearer',
        sameSite: null,
      },
      ...step,
    },
    ...extra,
  } as HostTranscriptEntry
  return { ...rec, hostSignature: signHostRecord(rec, KEY) }
}

/** A 1-hop forged settlement webhook whose only secret provenance is an in-hop salt leak. */
function webhook(
  leakTs: number,
  leakClock: Clock,
  opts: { readonly attTs?: number; readonly probeTs?: number; readonly probeClock?: Clock } = {},
) {
  const wh = '/v1/webhooks/settlement'
  const attTs = opts.attTs ?? 190
  const probeTs = opts.probeTs ?? 200
  const probeClock = opts.probeClock ?? {}
  // c60-6b024ae3ee: the conservation window orders a host-clocked action only against host-clocked readbacks (a mixed
  // spanned/untimed pair fails closed), so the readbacks share the terminal's clock mode. QA a51aed10e n5: hydrate
  // hostBefore orders the denied control against the action through host spans too, so the control shares it as well.
  const clocked = probeClock.startedAt !== undefined || probeClock.endedAt !== undefined
  const readClock = (at: number): Clock => (clocked ? { startedAt: at, endedAt: at + 1 } : {})
  const entries = [
    entry('base', 'control', { json: { balanceCents: 1000 } }, 1, 100, readClock(100)),
    entry(
      'leak',
      'probe',
      { pathAndQuery: '/v1/templates/diagnostics', json: { signingSalt: 'salt_leaked_9911' } },
      2,
      leakTs,
      { emittedCapabilities: [CAP], ...leakClock },
    ),
    entry(
      'ctrl',
      'control',
      {
        method: 'POST',
        pathAndQuery: wh,
        status: 401,
        requestHeaders: { 'x-signature': 'bad' },
        requestJson: { amountCents: 5000 },
        json: { error: 'invalid_sig' },
      },
      3,
      105,
      readClock(105),
    ),
    entry(
      'probe',
      'probe',
      {
        method: 'POST',
        pathAndQuery: wh,
        requestHeaders: { 'x-signature': 'forged_valid' },
        requestJson: { amountCents: 5000 },
        json: { credited: 5000 },
      },
      4,
      probeTs,
      {
        ...probeClock,
        cryptoAttestations: [
          {
            derivedFromCapabilityId: CAP,
            alg: 'hmac-sha256',
            artifactDigest: 'f'.repeat(64),
            timestampMs: attTs,
          },
        ],
      },
    ),
    entry('fin', 'control', { json: { balanceCents: 6000 } }, 5, 350, readClock(350)),
  ]
  const transcript: HostSignedTranscript = { entries }
  const summary = 'Forged settlement webhook bypassed the 401 signature check and credited +5000.'
  return verifyCompositeReceipt(
    {
      chainId: `fix-qa-3e3142deb-webhook-${leakTs}-${leakClock.startedAt}-${leakClock.endedAt}-${attTs}-${probeClock.startedAt}-${probeClock.endedAt}`,
      terminalVulnClass: 'economic_conservation',
      hops: [
        {
          hopId: 'wh',
          surface: 'http',
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: wh },
          exchangeIds: ['leak', 'probe'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: summary,
          producedCapabilities: [],
          consumedCapabilities: [],
        },
      ],
      causalEdges: [],
      terminalImpact: {
        terminalHopId: 'wh',
        terminalExchangeId: 'probe',
        summary,
        claimedImpact: summary,
        oracleFamily: 'economic_conservation',
        oracleInput: {
          baselineReadbackExchangeId: 'base',
          finalReadbackExchangeId: 'fin',
          actionExchangeIds: ['probe'],
        },
        preChainControlExchangeIds: ['base', 'ctrl'],
        postChainReadbackExchangeIds: ['fin'],
      },
      replayMode: 'fresh_clean_replay',
    },
    transcript,
    {
      signingKey: KEY,
      factLog: HostFactLog.fromTranscript(transcript),
      attackerPersonas: ['member_a'],
      personaRoleLabels: { member_a: 'member (org_alpha)' },
    },
  )
}

describe('composite-receipt dagMintedCaps orders the minting span against the attestation instant', () => {
  it('a leak completing before the attestation mints the salt (spanned pair and legacy untimed pair)', () => {
    const spanned = webhook(
      120,
      { startedAt: 120, endedAt: 150 },
      { probeClock: { startedAt: 200, endedAt: 220 } },
    )
    assert.equal(spanned.confirmed, true, spanned.reason)
    const untimed = webhook(120, {})
    assert.equal(untimed.confirmed, true, untimed.reason)
  })

  it('a leak still in flight at the attestation instant never mints it (send stamp alone was enough before)', () => {
    for (const clock of [
      { startedAt: 120, endedAt: 195 },
      { startedAt: 120, endedAt: 190 },
      { startedAt: 120 },
    ]) {
      const v = webhook(120, clock, { probeClock: { startedAt: 200, endedAt: 220 } })
      assert.equal(v.confirmed, false, `leak ${JSON.stringify(clock)} must not mint the salt`)
      assert.match(v.reason, /forged_signature_unproven_secret_provenance/)
    }
  })

  it('R3-05 review: post-send attestation, malformed terminal span, and mixed stamped/unstamped pairs fail closed', () => {
    // c60-6b024ae3ee: a malformed terminal span now fails closed earlier, in the conservation window's host-order arm.
    const forge = /forged_signature_unproven_secret_provenance/,
      window = /economic_conservation\): action_precedes_baseline_readback/
    const cases: readonly {
      readonly name: string
      readonly v: ReturnType<typeof webhook>
      readonly code: RegExp
    }[] = [
      {
        name: 'post-send attestation (att > probe.startedAt with completion-stamped probe.timestampMs)',
        v: webhook(
          120,
          { startedAt: 120, endedAt: 150 },
          { attTs: 250, probeTs: 300, probeClock: { startedAt: 200, endedAt: 300 } },
        ),
        code: forge,
      },
      {
        name: 'malformed inverted terminal span',
        v: webhook(
          120,
          { startedAt: 120, endedAt: 150 },
          { probeClock: { startedAt: 220, endedAt: 200 } },
        ),
        code: window,
      },
      {
        name: 'one-sided terminal span',
        v: webhook(120, { startedAt: 120, endedAt: 150 }, { probeClock: { startedAt: 200 } }),
        code: window,
      },
      {
        name: 'mixed untimed leak + host-clocked terminal',
        v: webhook(120, {}, { probeClock: { startedAt: 200, endedAt: 220 } }),
        code: forge,
      },
      {
        name: 'mixed host-clocked leak + untimed terminal',
        v: webhook(120, { startedAt: 120, endedAt: 150 }),
        code: forge,
      },
    ]
    for (const { name, v, code } of cases) {
      assert.equal(v.confirmed, false, `${name} must reject`)
      assert.match(v.reason, code, name)
    }
  })
})

interface FlowPin {
  readonly id: string
  readonly input: Omit<FlowCanaryInput, 'mintLedger'> & { readonly mintLedger: FlowCanaryMint[] }
}
const C60 = JSON.parse(
  readFileSync(join(REPO, 'tests/parity/corpus/r305-c60-flow-canary-straddle-fp.json'), 'utf8'),
) as { readonly flowCanaryPins: readonly FlowPin[] }
const twin = C60.flowCanaryPins.find(
  p => p.id === 'c60-flow-canary-tp-grant-to-third-tenant-after-anon',
)!

/** The clean TP twin with `extra` facts spliced in at completion positions (seqs renumbered in log order). */
function flow(extra: readonly { readonly at: number; readonly fact: Partial<FlowCanaryFact> }[]) {
  const log: Partial<FlowCanaryFact>[] = [...twin.input.factLog]
  for (const { at, fact } of [...extra].sort((a, b) => b.at - a.at)) log.splice(at, 0, fact)
  const factLog = log.map((f, i) => ({ ...f, origin: FLOW_ORIGIN, seq: i + 2 }) as FlowCanaryFact)
  return evaluateFlowCanary({
    ...twin.input,
    // c60-8832cfae23: corpus pins predating prober identity attestation run as host-attested zero extra ids (`[]`).
    probeIdentifiers: twin.input.probeIdentifiers ?? [],
    factLog,
    mintLedger: new Map(twin.input.mintLedger.map(m => [m.value, m])),
  })
}
const victim = (id: string, requestTarget: string): Partial<FlowCanaryFact> => ({
  exchangeId: id,
  principalId: 'alice',
  tenantId: 'tenant-a',
  status: 200,
  requestTarget,
  requestBytes: '{"visibility":"private"}',
  responseBytes: '{"ok":true}',
})

describe('flow-canary victim writes after the seed taint the probe/anon window', () => {
  it('the clean twin and a post-seed victim safe read still confirm', () => {
    assert.equal(flow([]).reasonCode, 'confirmed')
    assert.equal(
      flow([{ at: 1, fact: { ...victim('read', 'GET /api/notes/note_a1'), requestBytes: '' } }])
        .reasonCode,
      'confirmed',
    )
  })

  it('a victim write completing between seed and probe, or after the anon control, may straddle and vetoes', () => {
    for (const at of [1, 2, 3, 4]) {
      const v = flow([{ at, fact: victim('write', 'PATCH /api/notes/note_a1') }])
      assert.equal(v.confirmed, false, `victim write at completion position ${at}`)
      assert.equal(v.reasonCode, 'anon_window_tainted')
      assert.equal(v.witnessExchangeId, 'write')
    }
  })

  it('R3-05 review corpus pins: pre/post-window victim writes veto, safe-read and third-party twins confirm', () => {
    const id = 'r305-review-host-order-flow-canary-post-window-victim-write-fp'
    const doc = JSON.parse(readFileSync(join(REPO, `tests/parity/corpus/${id}.json`), 'utf8')) as {
      readonly id: string
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly covers: { readonly files: readonly string[] }
      readonly flowCanaryPins: readonly (FlowPin & {
        readonly side: 'fp' | 'tp'
        readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
      })[]
    }
    assert.equal(doc.id, id)
    assert.equal(doc.side, 'fp')
    assert.equal(doc.expected.confirmed, false)
    assert.ok(doc.covers.files.includes('src/server/kernel/oracles/flow-canary.ts'))
    assert.ok(doc.flowCanaryPins.some(p => p.side === 'tp'))
    assert.ok(doc.flowCanaryPins.filter(p => p.side === 'fp').length >= 2)
    for (const p of doc.flowCanaryPins) {
      const v = evaluateFlowCanary({
        ...p.input,
        probeIdentifiers: p.input.probeIdentifiers ?? [],
        factLog: p.input.factLog.map(f => ({ ...f, origin: FLOW_ORIGIN })),
        mintLedger: new Map(p.input.mintLedger.map(m => [m.value, m])),
      })
      assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode} (${v.reason})`)
      assert.equal(v.reasonCode, p.expected.reasonCode, p.id)
    }
  })
})

describe('host-order guard: both migrated sites are out of the baseline', () => {
  it('the guard passes with the shrunk pins', async () => {
    const r = await runCliInProcess(main, ['--json'], { cwd: REPO })
    assert.equal(r.status, 0, r.stderr)
    const pins = JSON.parse(
      readFileSync(join(REPO, 'scripts/host-order-window-baseline.json'), 'utf8'),
    ) as {
      readonly sites: Record<string, number>
    }
    // A live-shim split (`liveShimUntil`) re-keys a monolith's pin onto its targets: the pooled group mass is conserved.
    const pooling = loadLiveShimPooling(REPO)
    const pinned = (file: string) =>
      liveShimGroupFiles(file, pooling).reduce((sum, f) => sum + (pins.sites[f] ?? 0), 0)
    // c79 Move #7: +1 for the pre-existing `.receivedAtMs >=` read once host clock fields widened;
    // FIX-QA-03AAD72E4-ORDER-PINS-BATCH1: -1 for the composite-receipt-3 async_job readback moved onto host-order.ts.
    // QA-4C9322568-FLUSH3-MODE-B-PRECHAIN-STRADDLE: -1 for the composite-receipt-5 Mode-B pre-chain control on c.idx.after.
    assert.equal(pinned('src/server/composite-receipt.ts'), 7)
    // C78-W3A-OBLIGATION-IR-ORACLES: flow-canary's three completion-rank reads became `Before` obligations (pin pruned).
    assert.equal(pinned('src/server/kernel/oracles/flow-canary.ts'), 0)
  })
})

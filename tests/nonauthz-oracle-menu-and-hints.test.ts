/**
 * Rung-1 guard (<5s, no network): the explicit `--prove` oracle catalog is rendered from the ONE host oracle manifest,
 * non-AuthZ settlement rejections lead with an actionable script repair, and a rejected `protocol_state` round keys
 * its lead by the actual sub-oracle (never collapsed onto a sibling alias).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { kovoRunHelpOf } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { settle as settleFileBoundary } from '../src/server/verify/coding-prove/projector/builders/file-boundary.ts'
import { KOVO_SDK_ORACLE_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { settleProtocolState } from '../src/server/verify/coding-prove/projector/builders/protocol-state.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testCredentialFingerprint } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4100'

const core = {
  runId: 'run-menu-hints',
  evidence: { kind: 'unbound', reason: 'fact_log_unbound' },
  fsSentinels: { kind: 'host_local_tmp', reason: 'test_loopback_colocated_target' },
  personaMap: new Map([
    ['alice', { id: 'alice', authenticated: true, tenant: 't1', role: 'member' }],
  ]),
  // The persona's run-observed broker attestation (the host never synthesizes a credential fingerprint).
  attestedCredentials: new Map([['alice', testCredentialFingerprint('alice')]]),
} as unknown as ProveHostCore

let seq = 0
function exchange(roleTag: string, extra: Record<string, unknown> = {}) {
  seq += 1
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method: 'POST',
    path: '/api/items',
    pathAndQuery: '/api/items',
    query: {},
    rawRequestUrl: `${ORIGIN}/api/items`,
    rawRequestHeaders: {},
    rawRequestBody: '{}',
    requestHeaders: {},
    requestBody: '{}',
    requestJson: {},
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    responseJson: { ok: true },
    actorPersona: 'alice',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: null,
    roleTag,
    usedHandles: [] as string[],
    ...extra,
  }
}

function roundState(exchanges: unknown[], canaries: unknown[] = []): RoundState {
  return {
    round: 1,
    explore: false,
    mints: new Map(),
    canaries,
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges,
    deferred: [],
    oobMints: [],
    seq: 100,
    notes: new Map(),
    proveCalls: [],
  } as unknown as RoundState
}

describe('the explicit --prove oracle catalog is rendered on demand from the host oracle manifest', () => {
  // DJ-PROVE S1: the prompt carries the universal `kovo.prove` marker, never an oracle menu; `kovo-run --help` lists
  // every route + alias and each route's `/kovo-sdk/oracles/<oracle>.md` carries its dialect modes and notes.
  const prompt = CODING_SWARM_PROOF_API_PREAMBLE
  const help = kovoRunHelpOf(['--help'])!.text
  test('every routable name and dialect mode is advertised; route notes live in the generated oracles/<oracle>.md', () => {
    for (const r of describeOracles()) {
      assert.match(help, new RegExp(`^  ${r.canonical}\\b`, 'm'), r.canonical)
      assert.equal(
        new RegExp(`^  ${r.canonical}\\b`, 'm').test(prompt),
        false,
        `${r.canonical} menu line`,
      )
      for (const alias of r.aliases)
        assert.ok(help.includes(alias), `${r.canonical} alias ${alias}`)
      const doc = KOVO_SDK_ORACLE_DOCS[`oracles/${r.canonical}.md`]!()
      for (const d of r.dialects) assert.ok(doc.includes(d.mode), `${r.canonical} mode ${d.mode}`)
      if (r.note) {
        assert.equal(prompt.includes(r.note), false, `${r.canonical} note stays out of the prompt`)
        assert.ok(
          doc.includes(r.note.slice(0, 60)),
          `${r.canonical} note in oracles/${r.canonical}.md`,
        )
      }
    }
  })

  test('the preamble is run-constant (KV-prefix stable)', () => {
    assert.equal(CODING_SWARM_PROOF_API_PREAMBLE, prompt)
  })
})

describe('protocol_state rejections lead with the concrete arm / canary gap', () => {
  test('serial_twin_race with only a parallel burst names every missing slot as its tag-free fill', () => {
    const out = settleProtocolState(core, roundState([exchange('parallel')]), {
      oracle: 'protocol_state',
      mode: 'serial_twin_race',
      script: '',
    })
    assert.equal(out.confirmed, false)
    assert.ok(out.hint?.startsWith('Fix first (serial_twin_race): missing '), String(out.hint))
    const fixFirst = out.hint!.split('. ')[0]!
    for (const role of ['freshState', 'beforeRead', 'afterRead']) {
      assert.ok(fixFirst.includes(`kovo.bind({ ${role}: await user.fetch(url, init) })`), role)
    }
    // `serial` is an array slot: a bare exchange there throws `kovo.bind serial: expected an array`.
    const serial =
      'kovo.bind({ serial: [await user.fetch(url, init), await user.fetch(url, init)] })'
    assert.ok(fixFirst.includes(serial), fixFirst)
    assert.ok(!fixFirst.includes('parallel'), String(out.hint))
  })

  test('csrf_bypass probe without its minted canary handle is told to carry kovo.mint(mutationCanary)', () => {
    const canaries = [
      { handle: 'h-canary-1', kind: 'mutationCanary', plaintext: 'kovo_tc_0123456789abcdef' },
    ]
    const bare = settleProtocolState(core, roundState([exchange('probe')], canaries), {
      oracle: 'csrf_bypass',
      script: '',
    })
    assert.equal(bare.confirmed, false)
    assert.ok(
      (bare.hint ?? '').startsWith(
        'Fix first (csrf_bypass): missing kovo.diff({ control: () => user.fetch(url, init), ... })',
      ),
      String(bare.hint),
    )
    assert.ok(
      bare.hint!.includes(
        "each `probe` slot request body must carry its own kovo.mint('mutationCanary')",
      ),
    )

    const carried = settleProtocolState(
      core,
      roundState([exchange('probe', { usedHandles: ['h-canary-1'] })], canaries),
      { oracle: 'csrf_bypass', script: '' },
    )
    assert.equal(carried.confirmed, false)
    assert.ok(!carried.hint!.includes('must carry its own'), String(carried.hint))
  })
})

describe('file_boundary rejections carry the fsSentinel repair', () => {
  test('missing sentinel names the kovo.mint(fsSentinel) call and the out-of-root target', () => {
    const out = settleFileBoundary({
      core,
      state: roundState([]),
      input: { oracle: 'file_boundary', script: '' },
      prepared: { kind: 'transcript' },
    })
    assert.equal(out.reasonCode, 'missing_fs_sentinel')
    assert.match(out.hint ?? '', /kovo\.mint\('fsSentinel', \{ webRoot: '\/abs\/served\/root' \}\)/)
    assert.match(out.hint ?? '', /s\.path/)
  })

  test('a webRoot enclosing the host sentinel dir fails AT MINT TIME with an actionable webRoot fix', () => {
    const state = roundState([])
    const mint = roundMintApi(core, state, new Set(), 'out_of_root_read')
    try {
      assert.throws(
        () => mint('fsSentinel', { webRoot: '/' }),
        (err: unknown) =>
          err instanceof Error &&
          (err as { reasonCode?: string }).reasonCode === 'sentinel_inside_web_root' &&
          /pass the narrowest directory the target actually serves/.test(err.message),
      )
      // Nothing was planted: settlement sees no sentinel at all.
      const out = settleFileBoundary({
        core,
        state,
        input: { oracle: 'file_boundary', script: '' },
        prepared: { kind: 'transcript' },
      })
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'missing_fs_sentinel')
    } finally {
      for (const cleanup of state.deferred) cleanup()
    }
  })
})

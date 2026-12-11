/**
 * Rung-1 guard (<5s, no network): the worker's `--prove` oracle menu is rendered from the ONE host oracle manifest,
 * non-AuthZ settlement rejections lead with an actionable script repair, and a rejected `protocol_state` round keys
 * its lead by the actual sub-oracle (never collapsed onto a sibling alias).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { codingSwarmProofApiPreamble } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { rejectionFamilyOf } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { settleFileBoundary } from '../src/server/verify/coding-prove/prove-nonauthz-extra-settlement.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import { describeOracles } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { settleProtocolState } from '../src/server/verify/coding-prove/prove-protocol-state-settlement.ts'
import type { CodingProveRejection } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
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
  } as unknown as RoundState
}

describe('worker --prove oracle menu is rendered from the host oracle manifest', () => {
  const prompt = codingSwarmProofApiPreamble('bash')
  const menu = prompt.slice(
    prompt.indexOf('Oracles, name (aliases'),
    prompt.indexOf('Each script runs TWICE'),
  )
  const dts = renderKovoSdkDts()

  test('every routable name and dialect mode is advertised; route notes live in the generated kovo.d.ts', () => {
    for (const r of describeOracles()) {
      assert.match(menu, new RegExp(`^  ${r.canonical}\\b`, 'm'), r.canonical)
      for (const alias of r.aliases)
        assert.ok(menu.includes(alias), `${r.canonical} alias ${alias}`)
      for (const d of r.dialects) assert.ok(menu.includes(d.mode), `${r.canonical} mode ${d.mode}`)
      if (r.note) {
        assert.equal(menu.includes(r.note), false, `${r.canonical} note stays out of the prompt`)
        assert.ok(dts.includes(r.note.slice(0, 60)), `${r.canonical} note in kovo.d.ts`)
      }
    }
    for (const sub of ['serial_twin_race', 'csrf_bypass', 'jwt_oauth_bypass', 'step_up_bypass']) {
      assert.ok(menu.includes(`${sub}*`), `${sub} marked as both alias and mode`)
    }
    for (const name of [
      'signed_url_upload_policy',
      'cross_tenant_write',
      'missing_authentication',
    ]) {
      assert.match(menu, new RegExp(`^  ${name}\\b`, 'm'), name)
    }
  })

  test('the menu is run-constant (KV-prefix stable)', () => {
    assert.equal(codingSwarmProofApiPreamble('bash'), prompt)
  })
})

describe('protocol_state rejections lead with the concrete arm / canary gap', () => {
  test('serial_twin_race with only a parallel burst names every missing arm tag', () => {
    const out = settleProtocolState(core, roundState([exchange('parallel')]), {
      oracle: 'protocol_state',
      mode: 'serial_twin_race',
      script: '',
    })
    assert.equal(out.confirmed, false)
    assert.ok(out.hint?.startsWith('Fix first (serial_twin_race): missing '), String(out.hint))
    for (const role of ['freshState', 'beforeRead', 'serial', 'afterRead']) {
      assert.ok(out.hint!.includes(`role:'${role}'`), role)
    }
    assert.ok(!out.hint!.includes("missing role:'parallel'"), String(out.hint))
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
    assert.match(bare.hint ?? '', /^Fix first \(csrf_bypass\): missing role:'control'/)
    assert.ok(
      bare.hint!.includes(
        "each role:'probe' request body must carry its own kovo.mint('mutationCanary')",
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
    const out = settleFileBoundary(core, roundState([]), { oracle: 'file_boundary', script: '' })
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
      const out = settleFileBoundary(core, state, { oracle: 'file_boundary', script: '' })
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'missing_fs_sentinel')
    } finally {
      for (const cleanup of state.deferred) cleanup()
    }
  })
})

describe('rejected protocol_state rounds key leads by their actual sub-oracle', () => {
  const rejection = (oracle: string, mode: string | null): CodingProveRejection => ({
    oracle,
    mode,
    round: 1,
    reasonCode: 'kernel_rejected',
    failedStage: null,
    probe: null,
    exchangeIds: [],
  })
  const subs = [
    'jwt_oauth_bypass',
    'csrf_bypass',
    'serial_twin_race',
    'authority_twin_mass_assign',
    'step_up_bypass',
  ]

  test('sub-oracle named as the mode or as the oracle alias is preserved', () => {
    for (const sub of subs) {
      assert.equal(rejectionFamilyOf(rejection('protocol_state', sub)), sub)
      assert.equal(rejectionFamilyOf(rejection(sub, null)), sub)
    }
  })

  test('non-sub-oracle modes still resolve through the route (no mode-name leak)', () => {
    assert.notEqual(rejectionFamilyOf(rejection('cross_tenant_read', 'read')), 'read')
  })
})

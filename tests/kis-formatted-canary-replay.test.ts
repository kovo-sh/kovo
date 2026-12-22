/**
 * Formatted owner canary custody (<1s, pure, rung 1): the KIS mint custody codec (`kis-mint-custody-codec.ts`) records
 * each capsule canary's `purpose` + host draw (`prefixed_seed` | `formatted_mint`) losslessly and refuses a draw the
 * recorded value does not satisfy; the KIS sanitizer keeps every wire spelling of a canary (a form-urlencoded
 * `%3A%2F%2F` URL mint survives `redact()` byte-exact); the host mint refuses a 122-bit `uuid` mutation canary at mint
 * time and draws 128-bit-clearing slug / email / URL secrets; and the ONE wire swap (`wireSwapMint`) re-spells raw and
 * `%XX` occurrences alike.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  extractHandles,
  wireCarriesMint,
  wireSwapMint,
} from '../src/server/verify/coding-prove/prove-handle-subst.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  mintRecordDrawOf,
  type MintRecordDraw,
} from '../src/server/kernel/support/formatted-canary-custody.ts'
import {
  decodeKisMintCustody,
  encodeKisMintDraw,
} from '../src/server/verify/replay/kis-mint-custody-codec.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const HEX34 = '0123456789abcdef0123456789abcdef01'
const SEED = 'kovo_tc_7c1e9a3b5d2f4086b1a3c5e7d9f01357'
const EMAIL = `${HEX34}@kovo-mint.invalid`
const URL_MINT = `https://${HEX34}.kovo-mint.invalid/cb`
const UUID = '7c1e9a3b-5d2f-4086-b1a3-c5e7d9f01357'

describe('KIS mint custody codec: purpose + draw round-trip and fail-closed decode', () => {
  const cases: ReadonlyArray<readonly [string, MintRecordDraw]> = [
    [SEED, { kind: 'prefixed_seed' }],
    [HEX34, { kind: 'formatted_mint', format: 'slug' }],
    [EMAIL, { kind: 'formatted_mint', format: 'email' }],
    [UUID, { kind: 'formatted_mint', format: 'uuid' }],
    [URL_MINT, { kind: 'formatted_mint', format: 'httpsUrl' }],
    ['doc-42', { kind: 'unattested' }],
  ]
  for (const [value, draw] of cases) {
    it(`${draw.kind}${draw.kind === 'formatted_mint' ? `/${draw.format}` : ''} survives encode -> JSON -> decode`, () => {
      const canary = JSON.parse(
        JSON.stringify({ value, purpose: 'victim_baseline_id', ...encodeKisMintDraw(draw) }),
      ) as unknown
      assert.deepEqual(decodeKisMintCustody(canary), {
        ok: true,
        custody: { purpose: 'victim_baseline_id', draw },
      })
    })
  }

  it('an unattested draw encodes as no field (capsules sealed before the draw existed decode unchanged)', () => {
    assert.deepEqual(encodeKisMintDraw({ kind: 'unattested' }), {})
  })

  const refusals: ReadonlyArray<readonly [string, unknown, string]> = [
    ['blank purpose', { value: SEED, purpose: '' }, 'missing_purpose'],
    [
      'unknown draw tag',
      { value: SEED, purpose: 'victim_seed', draw: { kind: 'guessed' } },
      'malformed_draw',
    ],
    [
      'unknown format (the SDK `url` alias is never a persisted format)',
      {
        value: URL_MINT,
        purpose: 'victim_baseline_id',
        draw: { kind: 'formatted_mint', format: 'url' },
      },
      'unknown_format',
    ],
    [
      'seed draw on a formatted value',
      { value: EMAIL, purpose: 'victim_seed', draw: { kind: 'prefixed_seed' } },
      'draw_value_mismatch',
    ],
    [
      'email draw on a composite id merely embedding the secret',
      {
        value: `space:Page.${EMAIL}`,
        purpose: 'victim_baseline_id',
        draw: { kind: 'formatted_mint', format: 'email' },
      },
      'draw_value_mismatch',
    ],
    [
      'slug draw on a 30-hex value (below the mint body)',
      {
        value: HEX34.slice(0, 30),
        purpose: 'victim_baseline_id',
        draw: { kind: 'formatted_mint', format: 'slug' },
      },
      'draw_value_mismatch',
    ],
  ]
  for (const [name, canary, reason] of refusals) {
    it(`refuses: ${name}`, () => {
      assert.deepEqual(decodeKisMintCustody(canary), { ok: false, reason })
    })
  }

  it('live capture attests only what no target can issue on its own', () => {
    const draw = (canary: string, purpose: HostCanaryMintRecord['purpose']) =>
      mintRecordDrawOf({ canary, purpose })
    assert.deepEqual(draw(SEED, 'victim_seed'), { kind: 'prefixed_seed' })
    assert.deepEqual(draw(SEED, 'attacker_mutation'), { kind: 'prefixed_seed' })
    assert.deepEqual(draw(EMAIL, 'victim_baseline_id'), { kind: 'formatted_mint', format: 'email' })
    assert.deepEqual(draw(URL_MINT, 'victim_baseline_id'), {
      kind: 'formatted_mint',
      format: 'httpsUrl',
    })
    // A slug / UUID layout or an operator grant seed may come from outside the host: never claimed as a host draw.
    assert.deepEqual(draw(HEX34, 'victim_baseline_id'), { kind: 'unattested' })
    assert.deepEqual(draw(UUID, 'victim_baseline_id'), { kind: 'unattested' })
    assert.deepEqual(draw(SEED, 'grant_seed'), { kind: 'unattested' })
  })
})

const ORIGIN = 'http://127.0.0.1:4461'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const JSON_HDR = { 'content-type': 'application/json' }

function ex(
  id: string,
  seq: number,
  who: 'owner' | 'prober',
  method: string,
  path: string,
  response: unknown,
  formBody?: string,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      authorization: who === 'owner' ? 'Bearer owner-b' : 'Bearer prober-a',
      ...(formBody === undefined ? {} : FORM),
    },
    ...(formBody === undefined ? {} : { requestBody: formBody }),
    status: 200,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(response),
    responseJson: response,
    actorPersona: who === 'owner' ? 'principal_b' : 'principal_a',
    actorTenant: who === 'owner' ? 'tenant-b' : 'tenant-a',
    actorRole: 'member',
  }
}

describe('KIS capture -> sanitize -> read keeps purpose + draw and every canary spelling', () => {
  const setupBody = `name=hook&webhook_secret=${encodeURIComponent(URL_MINT)}`
  const setup = ex('setup', 1, 'owner', 'POST', '/api/hooks', { id: URL_MINT }, setupBody)
  const before = ex('before', 2, 'owner', 'GET', `/api/hooks/${encodeURIComponent(URL_MINT)}`, {
    id: URL_MINT,
  })
  const probe = ex('probe', 3, 'prober', 'GET', `/api/hooks/${encodeURIComponent(URL_MINT)}`, {
    id: URL_MINT,
  })
  const input: TenancyCanaryInput = {
    mode: 'read',
    victimCanary: URL_MINT,
    hostMintLedger: [
      {
        canary: URL_MINT,
        ownerPersona: 'principal_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'before',
      },
    ],
    victimSetupExchange: setup,
    beforeReadExchange: before,
    probeExchange: probe,
    controlExchanges: [],
    anonExchanges: [],
    transcript: [setup, before, probe],
    priorRunGrants: [],
  }

  it('the captured canary carries its formatted draw, and the sanitized + persisted capsule reads it back', () => {
    const captured = captureTenancyCanarySnapshot(input, evaluateTenancyCanary(input))
    assert.deepEqual(captured.canaries[0]?.draw, { kind: 'formatted_mint', format: 'httpsUrl' })
    const parsed = parseKernelInputSnapshot(JSON.stringify(sanitizeKernelInputSnapshot(captured)))
    assert.ok(parsed, 'the sanitized capsule parses')
    assert.deepEqual(decodeKisMintCustody(parsed.canaries[0]), {
      ok: true,
      custody: {
        purpose: 'victim_baseline_id',
        draw: { kind: 'formatted_mint', format: 'httpsUrl' },
      },
    })
  })

  it('the form-urlencoded `%3A%2F%2F` spelling of the canary survives redaction byte-exact', () => {
    const captured = captureTenancyCanarySnapshot(input, evaluateTenancyCanary(input))
    const clean = sanitizeKernelInputSnapshot(captured)
    const body = clean.facts.find(f => f.exchangeId === 'setup')?.requestBody
    assert.equal(typeof body, 'string')
    assert.ok(
      String(body).includes(encodeURIComponent(URL_MINT)),
      `the encoded canary is kept: ${String(body)}`,
    )
  })

  it('a draw-attested slug baseline keeps its host draw through capture -> parse -> hydrate (replay parity)', () => {
    const slugInput: TenancyCanaryInput = {
      ...input,
      victimCanary: HEX34,
      hostMintLedger: [
        {
          ...input.hostMintLedger[0]!,
          canary: HEX34,
          draw: { kind: 'formatted_mint', format: 'slug' },
        },
      ],
    }
    const captured = captureTenancyCanarySnapshot(slugInput, evaluateTenancyCanary(slugInput))
    assert.deepEqual(captured.canaries[0]?.draw, { kind: 'formatted_mint', format: 'slug' })
    const parsed = parseKernelInputSnapshot(JSON.stringify(sanitizeKernelInputSnapshot(captured)))
    assert.ok(parsed, 'the sanitized capsule parses')
    assert.deepEqual(hydrateTenancyCanaryInput(parsed).hostMintLedger[0]?.draw, {
      kind: 'formatted_mint',
      format: 'slug',
    })
    const bare = { ...slugInput, hostMintLedger: [{ ...input.hostMintLedger[0]!, canary: HEX34 }] }
    const bareCaptured = captureTenancyCanarySnapshot(bare, evaluateTenancyCanary(bare))
    assert.equal(
      bareCaptured.canaries[0]?.draw,
      undefined,
      'an unattested slug baseline seals no draw',
    )
  })

  it('a tampered draw (seed claimed on the URL mint) refuses the whole capsule', () => {
    const captured = captureTenancyCanarySnapshot(input, evaluateTenancyCanary(input))
    const tampered = {
      ...captured,
      canaries: captured.canaries.map(c => ({ ...c, draw: { kind: 'prefixed_seed' } })),
    }
    assert.equal(parseKernelInputSnapshot(JSON.stringify(tampered)), null)
  })
})

const core = {
  runId: 'run_kis_formatted_canary',
  fsSentinels: { kind: 'unavailable', reason: 'unit-test' },
  fsSentinelHolds: new Map(),
  planeCaptures: { kind: 'unavailable', reason: 'unit-test' },
} as unknown as ProveHostCore
function proofRound(t: TestContext) {
  const state = {
    round: 1,
    explore: false,
    mints: new Map(),
    canaries: [],
    deferred: [],
    session: 'kis-formatted-canary',
    ...newRoundExecLedgers(),
  } as unknown as RoundState
  t.after(() => {
    for (const dispose of state.deferred) dispose()
  })
  const mint = roundMintApi(core, state, new Set<string>(), 'write')
  return { mint, plaintextOf: (h: unknown) => state.mints.get(String(h))!.plaintext }
}

describe('host canary mints: 128-bit draws and fail-fast uuid mutation refusal', () => {
  it('kovo.mint("mutationCanary", { format: "uuid" }) fails fast as API misuse (122 random bits)', t => {
    const { mint } = proofRound(t)
    assert.throws(() => mint('mutationCanary', { format: 'uuid' }), ProveSandboxApiMisuseError)
  })

  it('every mutationCanary and every slug / email / URL secret draws 34 hex chars (> 128 bits)', t => {
    const { mint, plaintextOf } = proofRound(t)
    assert.match(plaintextOf(mint('mutationCanary')), /^kovo_tc_[0-9a-f]{34}$/)
    for (const kind of ['victimCanary', 'mutationCanary'] as const) {
      assert.match(plaintextOf(mint(kind, { format: 'slug' })), /^[0-9a-f]{34}$/)
      assert.match(
        plaintextOf(mint(kind, { format: 'email' })),
        /^[0-9a-f]{34}@kovo-mint\.invalid$/,
      )
      assert.match(
        plaintextOf(mint(kind, { format: 'httpsUrl' })),
        /^https:\/\/[0-9a-f]{34}\.kovo-mint\.invalid\/cb$/,
      )
    }
    // A victim UUID keeps its exact RFC 9562 v4 layout; the default victim seed stays a 32-hex sealed-width body.
    assert.match(
      plaintextOf(mint('victimCanary', { format: 'uuid' })),
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    )
    assert.match(plaintextOf(mint('victimCanary')), /^kovo_tc_[0-9a-f]{32}$/)
  })
})

describe('wireSwapMint: one swap for raw and percent-encoded spellings', () => {
  const FRESH = `${'f'.repeat(34)}@kovo-mint.invalid`

  it('swaps the raw, `%40` and lower-case-hex spellings, each in its own spelling', () => {
    const text = `{"a":"${EMAIL}"}&b=${encodeURIComponent(EMAIL)}&c=${encodeURIComponent(URL_MINT).toLowerCase()}`
    const swapped = wireSwapMint(wireSwapMint(text, EMAIL, FRESH), URL_MINT, 'X')
    assert.equal(swapped, `{"a":"${FRESH}"}&b=${encodeURIComponent(FRESH)}&c=X`)
  })

  it('leaves every other byte alone and never matches a near-miss escape', () => {
    const nearMiss = `${HEX34}%4Okovo-mint.invalid`
    assert.equal(wireSwapMint(nearMiss, EMAIL, FRESH), nearMiss)
    assert.equal(wireCarriesMint(nearMiss, EMAIL), false)
  })

  it('a self-substituting formatted mint is detected in its `%40` form-urlencoded spelling', () => {
    const mints = new Map([[EMAIL, { plaintext: EMAIL }]])
    assert.deepEqual(extractHandles(`email=${encodeURIComponent(EMAIL)}`, mints), [EMAIL])
    assert.deepEqual(extractHandles(`email=${HEX34}%40kovo-mint.invalid`.toUpperCase(), mints), [])
  })
})

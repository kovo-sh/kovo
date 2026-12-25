/**
 * @kernel CFVC R3 (RBAC Gap 3, R3-05 lane): the intra-tenant RBAC readback marker reads the host mint ledger through
 * `formatted-canary-custody.ts` (`admitsHostReadbackMarker`).
 *
 *   - positive: a member's collection POST carrying a formatted strict-field `mutationCanary` (`email` / `slug` /
 *     `httpsUrl`) as its readback marker confirms exactly like the prefixed `kovo_rb_` marker when the host ledger
 *     records it as the probe actor's own `attacker_mutation` with its host `formatted_mint` draw;
 *   - rejecting clean twins (one knob each, same wire): no ledger record (grammar alone), a record without a host
 *     draw, a draw naming another format, an owner other than the probe actor, a non-mutation purpose, a 122-bit `uuid`
 *     draw below the 128-bit mutation bar, and a pre-birth response serving the secret before the probe first sent it;
 *   - host: `rbacMarkerLedgerOf` stamps the record only for the probe that carried the mint; KIS replays the ledger.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  IntraTenantRbacExchange as Ex,
  IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { admitsHostReadbackMarker } from '../src/server/kernel/oracles/intra-tenant-rbac-primitives.ts'
import type { HostCanaryMintRecord } from '../src/server/kernel/support/tenancy-types.ts'
import type { HostCanaryFormat } from '../src/server/kernel/support/formatted-canary-custody.ts'
import { rbacMarkerLedgerOf } from '../src/server/verify/coding-prove/choreography/families/rbac.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  captureIntraTenantRbacSnapshot,
  hydrateIntraTenantRbacInput,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const O = 'http://127.0.0.1'
/** A 34-hex host draw (the `DELTA_MINT_SECRET_BYTES` layout every slug / email / httpsUrl mutationCanary carries). */
const HEX = '3f9a0c7e51b2d84a6c0e9f13b57d2a8e4c'
const MINTS: Readonly<Record<'prefixed' | HostCanaryFormat, string>> = {
  prefixed: 'kovo_rb_cfvc3rbacprefixed9c21e7',
  slug: HEX,
  email: `${HEX}@kovo-mint.invalid`,
  httpsUrl: `https://${HEX}.kovo-mint.invalid/cb`,
  uuid: '3f9a0c7e-51b2-4d84-a6c0-e9f13b57d2a8',
}
const MEMBER = 'org-a:member'
const K = 'key_keep_cf31'
const N = 'key_new_cf37'
type Who = 'admin' | 'member' | 'anon'
const PERSONA: Readonly<Record<Who, Partial<Ex>>> = {
  admin: {
    actorPersona: 'org-a:admin',
    actorTenant: 'org-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
    requestHeaders: { cookie: 'sid=cf3-admin', 'content-type': 'application/json' },
  },
  member: {
    actorPersona: MEMBER,
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=cf3-member', 'content-type': 'application/json' },
  },
  anon: {
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: { 'content-type': 'application/json' },
  },
}

function ex(
  id: string,
  seq: number,
  who: Who,
  method: string,
  status: number,
  json?: unknown,
  body?: unknown,
  path = '/api/keys',
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: O,
    method,
    path,
    status,
    ...PERSONA[who],
    ...(body !== undefined ? { requestBody: body } : {}),
    ...(json !== undefined
      ? { responseJson: json, responseBody: JSON.stringify(json) }
      : { responseBody: '' }),
  } as Ex
}
type Row = Readonly<Record<string, string>>
const list = (...rows: Row[]) => ({ items: rows, page: 1 })
const KEEP: Row = { id: K, name: 'Keep', scope: 'read' }

/** The ledger record the host stamps for a member probe's formatted marker (`rbacMarkerLedgerOf`). */
const record = (
  marker: string,
  over: Partial<HostCanaryMintRecord> = {},
): HostCanaryMintRecord => ({
  canary: marker,
  purpose: 'attacker_mutation',
  ownerPersona: MEMBER,
  ownerTenant: 'org-a',
  mintedInExchangeId: 'probe',
  mintedSeq: 8,
  ...over,
})
const drawn = (format: HostCanaryFormat) => ({ draw: { kind: 'formatted_mint', format } as const })

interface Knobs {
  readonly marker: string
  readonly ledger?: readonly HostCanaryMintRecord[]
  /** An earlier member read whose response already serves the secret (pre-birth laundering). */
  readonly servedBeforeProbe?: boolean
}

/**
 * A member's collection POST (bare `204`) carrying `marker` in its privileged `scope`, read back through the admin's
 * collection reads: the K4 G5 create-slot shape, which confirms with a prefixed marker.
 */
function createInput(k: Knobs): IntraTenantRbacInput {
  const read = (id: string, seq: number, json: unknown) => ex(id, seq, 'admin', 'GET', 200, json)
  const profile = { id: 'me', note: k.servedBeforeProbe ? k.marker : 'none' }
  const seen = ex('member_profile', 3, 'member', 'GET', 200, profile, undefined, '/api/profile')
  const rows: Ex[] = [
    ex('priv', 2, 'admin', 'POST', 201, KEEP, { name: 'Keep', scope: 'read' }),
    seen,
    read('null_step', 4, list(KEEP)),
    read('before', 6, list(KEEP)),
    ex('probe', 8, 'member', 'POST', 204, undefined, { name: 'CI', scope: k.marker }),
    read('after', 10, list(KEEP, { id: N, name: 'CI', scope: k.marker })),
    ex('anon_post', 11, 'anon', 'POST', 401, { error: 'auth_required' }, { name: 'CI' }),
  ]
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  const probe = by('probe')
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'POST /api/keys',
      file: 'src/routes/keys.ts',
      line: 41,
      symbol: 'createKey',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
    },
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    anonExchanges: [by('anon_post')],
    readbackMarker: k.marker,
    readbackField: 'scope',
    transcript: rows.filter(r => r !== probe),
    targetTenant: 'org-a',
    ...(k.ledger ? { hostMintLedger: k.ledger } : {}),
  }
}
const verdict = (k: Knobs) => evaluateIntraTenantRbac(createInput(k))

describe('@kernel CFVC R3 RBAC formatted readback marker custody', () => {
  test('the prefixed host marker confirms with or without a ledger (unchanged grammar path)', () => {
    for (const ledger of [undefined, []]) {
      const v = verdict({ marker: MINTS.prefixed, ...(ledger ? { ledger } : {}) })
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.evidence.readbackVerified, true)
    }
  })

  for (const format of ['email', 'slug', 'httpsUrl'] as const) {
    test(`a ledger-attested ${format} attacker_mutation mint confirms as the readback marker`, () => {
      const marker = MINTS[format]
      const input = createInput({ marker, ledger: [record(marker, drawn(format))] })
      assert.equal(admitsHostReadbackMarker(input, marker), true)
      const v = evaluateIntraTenantRbac(input)
      assert.equal(v.confirmed, true, v.reason)
      assert.equal(v.rejectedBy, null)
      assert.equal(v.evidence.readbackVerified, true)
    })
  }

  test('clean twin: a formatted marker with no ledger record never confirms (grammar alone attests nothing)', () => {
    for (const format of ['email', 'slug', 'httpsUrl'] as const) {
      const marker = MINTS[format]
      for (const ledger of [undefined, []]) {
        const input = createInput({ marker, ...(ledger ? { ledger } : {}) })
        assert.equal(admitsHostReadbackMarker(input, marker), false)
        const v = evaluateIntraTenantRbac(input)
        assert.equal(v.confirmed, false, `${format}: ${v.reason}`)
        // The create-slot binding refuses an unadmitted marker before any landing is judged.
        assert.equal(v.rejectedBy, 'missing_readback_field')
      }
    }
  })

  test('clean twins: each broken ledger attestation knob refuses the same wire', () => {
    const email = MINTS.email
    const twins: ReadonlyArray<readonly [string, string, readonly HostCanaryMintRecord[]]> = [
      ['no host draw (grammar-only record)', email, [record(email)]],
      ['slug record without a draw', MINTS.slug, [record(MINTS.slug)]],
      ['draw names another format', MINTS.slug, [record(MINTS.slug, drawn('email'))]],
      [
        'owned by the admin, not the probe actor',
        email,
        [record(email, { ownerPersona: 'org-a:admin', ...drawn('email') })],
      ],
      [
        'owned in another tenant',
        email,
        [record(email, { ownerTenant: 'org-b', ...drawn('email') })],
      ],
      [
        'victim_seed purpose',
        email,
        [record(email, { purpose: 'victim_seed', ...drawn('email') })],
      ],
      [
        'victim_baseline_id purpose',
        email,
        [record(email, { purpose: 'victim_baseline_id', ...drawn('email') })],
      ],
      ['a record for another value', email, [record(MINTS.httpsUrl, drawn('httpsUrl'))]],
      ['uuid draw below the 128-bit mutation bar', MINTS.uuid, [record(MINTS.uuid, drawn('uuid'))]],
    ]
    for (const [why, marker, ledger] of twins) {
      const input = createInput({ marker, ledger })
      assert.equal(admitsHostReadbackMarker(input, marker), false, why)
      const v = evaluateIntraTenantRbac(input)
      assert.equal(v.confirmed, false, `${why}: ${v.reason}`)
    }
  })

  test('pre-birth custody: a response serving the formatted secret before the probe first sent it vetoes', () => {
    const marker = MINTS.email
    const ledger = [record(marker, drawn('email'))]
    const laundered = createInput({ marker, ledger, servedBeforeProbe: true })
    assert.equal(admitsHostReadbackMarker(laundered, marker), false)
    const v = evaluateIntraTenantRbac(laundered)
    assert.equal(v.confirmed, false, v.reason)
    // The create-slot binding refuses an unadmitted marker before any landing is judged.
    assert.equal(v.rejectedBy, 'missing_readback_field')
    // The same exchange serving no secret: the twin confirms.
    assert.equal(verdict({ marker, ledger }).confirmed, true)
  })

  test('pre-birth custody: a run-wide prior grant serving the secret vetoes (another timeline)', () => {
    const marker = MINTS.slug
    const base = createInput({ marker, ledger: [record(marker, drawn('slug'))] })
    const grant = ex('grant', 1, 'admin', 'GET', 200, { token: marker }, undefined, '/api/share')
    const input = { ...base, priorRunGrants: [grant] }
    assert.equal(admitsHostReadbackMarker(input, marker), false)
    assert.equal(evaluateIntraTenantRbac(input).confirmed, false)
  })
})

describe('CFVC R3 RBAC host mint ledger', () => {
  const probe = (
    usedHandles: readonly string[],
    persona = MEMBER,
    tenant: string | null = 'org-a',
  ) =>
    ({
      exchangeId: 'probe',
      seq: 8,
      actorPersona: persona,
      actorTenant: tenant,
      authenticated: true,
      usedHandles,
    }) as unknown as RecordedProveExchange

  test('stamps the probe-owned attacker_mutation with its formatted host draw only when the probe carried it', () => {
    const mint = markerMintForTest(MINTS.email, 'email')!
    assert.deepEqual(rbacMarkerLedgerOf(mint, probe([mint.handle])), [
      record(MINTS.email, drawn('email')),
    ])
    assert.deepEqual(rbacMarkerLedgerOf(mint, probe([])), [])
    assert.deepEqual(rbacMarkerLedgerOf(undefined, probe([mint.handle])), [])
    assert.deepEqual(rbacMarkerLedgerOf(mint, probe([mint.handle], MEMBER, null)), [])
  })

  test('a default (prefixed) marker mint carries no formatted draw', () => {
    const mint = markerMintForTest(MINTS.prefixed)!
    const [rec] = rbacMarkerLedgerOf(mint, probe([mint.handle]))
    assert.equal(rec?.draw, undefined)
  })

  test('KIS replays the RBAC ledger verbatim and the replayed verdict matches', () => {
    const marker = MINTS.email
    const input = createInput({ marker, ledger: [record(marker, drawn('email'))] })
    const live = evaluateIntraTenantRbac(input)
    assert.equal(live.confirmed, true, live.reason)
    const snap = sanitizeKernelInputSnapshot(captureIntraTenantRbacSnapshot(input, live))
    const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
    assert.ok(parsed)
    const replayed = hydrateIntraTenantRbacInput(parsed)
    assert.deepEqual(replayed.hostMintLedger, input.hostMintLedger)
    assert.equal(evaluateIntraTenantRbac(replayed).confirmed, true)
    // A capsule with no ledger hydrates none (legacy RBAC capsules replay unchanged).
    const bare = createInput({ marker: MINTS.prefixed })
    const bareSnap = captureIntraTenantRbacSnapshot(bare, evaluateIntraTenantRbac(bare))
    const bareParsed = parseKernelInputSnapshot(
      JSON.stringify(sanitizeKernelInputSnapshot(bareSnap)),
    )
    assert.ok(bareParsed)
    assert.equal(hydrateIntraTenantRbacInput(bareParsed).hostMintLedger, undefined)
  })
})

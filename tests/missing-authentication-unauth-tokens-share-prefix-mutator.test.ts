/**
 * @kernel
 * R3-05 closed loop (rule 8) for P0 `kernel-r305-seven-link-recal-012bbb2740d7-p0-d78dac9ae7`: clean-twin Family R
 * (`prefixAnonProbeWithIssuedShareToken`, `scripts/lib/clean-twin-mutators-r305-share-prefix.mts`) reproduces the K10
 * share-prefix FP class on a confirming CWE-306 `unauthenticated_private_canary` read, so the <5s pre-check refuses any
 * later bypass of it. The confirming seed is the pre-creation pin reordered so tenant B's 404 lands after setup.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_SHARE_TOKEN } from '../scripts/lib/clean-twin-mutators-r305-share-prefix.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
}

/** The confirming CWE-306 read: setup, its anonymous 401, the anonymous probe, then tenant B's 404 on the object. */
function seed(): FuzzSubject {
  const c = JSON.parse(
    readFileSync(
      join(import.meta.dirname, 'parity', 'corpus', 'r305-fp-unauth-precreation-tenant-404.json'),
      'utf8',
    ),
  ) as { personas: Persona[]; exchanges: CorpusEx[] }
  const pre = c.exchanges.find(e => e.id === 'tenant_b_precreate')!
  const ordered = [...c.exchanges.filter(e => e !== pre), pre]
  const xs: TenancyCanaryExchange[] = ordered.map((ex, i) => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      responseJson: JSON.parse(ex.body) as unknown,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(p
        ? {
            credentialFingerprint: createHash('sha256')
              .update(`${p.headerName.toLowerCase()}:${p.headerValue}`)
              .digest('hex'),
          }
        : {}),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(x => x.exchangeId === id)!
  const anchor = get('setup')
  const victimCanary = CANARY_RE.exec(anchor.responseBody ?? '')![0]
  const input: TenancyCanaryInput = {
    mode: 'read',
    priorRunGrants: [],
    victimCanary,
    hostMintLedger: [
      {
        canary: victimCanary,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: get('prb'),
    anonExchanges: xs.filter(x => x.actorPersona === null && x.exchangeId !== 'prb'),
    controlExchanges: [],
    transcript: xs.filter(x => x.exchangeId !== 'setup' && x.exchangeId !== 'prb'),
  }
  return {
    kind: 'oracle_input',
    oracle: 'tenancy_canary',
    input: JSON.parse(JSON.stringify(input)),
  }
}

const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  v => v.name === 'prefixAnonProbeWithIssuedShareToken',
)

describe('Family R: a probe riding a share prefix issued before any owner write vouched for it (@kernel)', () => {
  test('registered as its own R3-05 family with both variants', () => {
    assert.deepEqual(
      points.map(v => v.variant),
      ['failed_owner_write', 'owner_write_after_issuance'],
    )
    assert.ok(CLEAN_TWIN_MUTATORS.some(m => m.name === 'prefixAnonProbeWithIssuedShareToken'))
    assert.equal(
      mutatorCategoryOf('prefixAnonProbeWithIssuedShareToken'),
      'r305_r_share_prefix_issuance',
    )
  })

  test('real kernel: the seed confirms and every variant of its share-prefix twin rejects', () => {
    assert.equal(evaluateFuzzSubject(seed()).confirmed, true)
    for (const v of points) {
      const r = v.mutate(seed())
      assert.ok(r.applied, v.variant)
      if (!r.applied) continue
      const input = (r.mutated as { input: TenancyCanaryInput }).input
      assert.equal(input.probeExchange.path, `/s/${R305_SHARE_TOKEN}/api/posts/1042`, v.variant)
      const out = evaluateFuzzSubject(r.mutated)
      assert.equal(out.confirmed, false, v.variant)
      assert.equal(out.rejectedBy, 'unauth_capability_provenance_unproven', v.variant)
    }
  })

  test('skips a credentialed probe and a non-tenancy subject', () => {
    const s = seed() as { kind: 'oracle_input'; oracle: string; input: TenancyCanaryInput }
    const credentialed = {
      ...s,
      input: {
        ...s.input,
        probeExchange: { ...s.input.probeExchange, actorPersona: 'member_b' },
      },
    } as FuzzSubject
    for (const v of points) {
      assert.equal(v.mutate(credentialed).applied, false, v.variant)
      assert.equal(v.mutate({ ...s, oracle: 'intra_tenant_rbac' } as FuzzSubject).applied, false)
    }
  })
})

import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  checkRecipeSecretFree,
  parseSeedRecipe,
  type SeedRecipe,
  type SeedRecipeResult,
} from '../src/domain/seed-recipe.ts'
import { validateRecipeCanaryPartition } from '../src/server/runtime/lab/seed-clean-twin-guard.ts'
import { mintRecipeParams } from '../src/server/runtime/lab/seed-param-minter.ts'
import { HOST_MARKER_RE } from '../src/server/verify/coding-prove/support/host-persona-directory.ts'
import { seedDriftOf, seedOk } from './helpers/seed-results.ts'

const HEX = (c: string): string => c.repeat(64)
const DIGEST = `sha256:${HEX('d')}`

function baseRecipe(): Record<string, unknown> {
  const whoami = (handle: string) => ({
    method: 'GET',
    path: '/api/me',
    expectStatus: 200,
    principalIdCapture: { pointer: '/id', capture: `${handle}.principal` },
  })
  return {
    version: 1,
    pin: {
      baseTreeSha256: HEX('a'),
      composeSha256: HEX('b'),
      registryBaseImageDigests: { 'postgres:16': DIGEST },
    },
    boot: { env: { FEATURE_SIGNUP: 'true', APP_SECRET: '$ref(mint:secret:app)' } },
    personas: [
      {
        handle: 'alice',
        roleLabel: 'member',
        authKind: 'bearer',
        tenantRef: 'acme',
        privilege: 'member',
        whoami: whoami('alice'),
        extraHeaders: {
          Authorization: 'Bearer $ref(capture:alice.token)',
          Accept: 'application/json',
        },
      },
      {
        handle: 'bob',
        roleLabel: 'member',
        authKind: 'cookie',
        tenantRef: 'globex',
        privilege: 'member',
        whoami: whoami('bob'),
      },
      {
        handle: 'anon',
        roleLabel: 'visitor',
        authKind: 'cookie',
        tenantRef: null,
        privilege: null,
        whoami: whoami('anon'),
      },
    ],
    objects: [
      {
        visibility: 'private',
        slug: 'invoice-1',
        ownerHandle: 'alice',
        uses: 3,
        readback: {
          as: 'alice',
          method: 'GET',
          path: '/api/invoices/$ref(capture:invoice-1.id)',
          expectStatus: 200,
          expectContains: ['$ref(mint:canary:acme:invoice-1)'],
        },
      },
      {
        visibility: 'shared',
        slug: 'board-1',
        ownerHandle: 'alice',
        audience: ['bob'],
        readback: {
          as: 'bob',
          method: 'GET',
          path: '/api/boards/1',
          expectStatus: 200,
          expectContains: ['Roadmap'],
        },
      },
    ],
    steps: [
      { kind: 'ext_mock', id: 'mail', mock: 'smtp', capture: { 'alice.verify': '/links/0' } },
      {
        kind: 'http',
        id: 'signup-alice',
        as: null,
        method: 'POST',
        path: '/api/signup',
        headers: { 'Content-Type': 'application/json' },
        body: { email: '$ref(mint:email:alice)', password: '$ref(mint:secret:alice)' },
        expectStatus: 201,
        capture: { 'alice.token': '/token' },
      },
      {
        kind: 'browser',
        id: 'verify-alice',
        as: 'alice',
        actions: [{ op: 'goto', url: '$ref(smtp_link:alice.verify)' }],
      },
      {
        kind: 'container_exec',
        id: 'migrate',
        service: 'api',
        argv: ['bin/migrate', '--yes'],
        expectExit: 0,
      },
      {
        kind: 'http',
        id: 'seed-invoice',
        as: 'alice',
        method: 'POST',
        path: '$ref(origin:api)/api/invoices',
        body: { title: '$ref(mint:canary:acme:invoice-1)' },
        expectStatus: 201,
        capture: { 'invoice-1.id': '/id' },
      },
      {
        kind: 'assert',
        id: 'readback',
        as: 'alice',
        method: 'GET',
        path: '/api/invoices',
        expectStatus: 200,
        expectContains: [],
      },
    ],
  }
}

type Mutator = (recipe: Record<string, any>) => void
function variant(mutate: Mutator): Record<string, unknown> {
  const recipe = structuredClone(baseRecipe())
  mutate(recipe)
  return recipe
}

function assertDrift(
  fn: () => SeedRecipeResult<unknown>,
  reason: string,
  stage?: string,
): { readonly detail: string } {
  const drift = seedDriftOf(fn())
  assert.equal(drift.reason, reason)
  if (stage) assert.equal(drift.stage, stage)
  return drift
}

describe('seed recipe schema', () => {
  it('parses a valid recipe with separated boot env, whoami, and finite uses', () => {
    const recipe = seedOk(parseSeedRecipe(baseRecipe()))
    assert.equal(recipe.boot.env.FEATURE_SIGNUP, 'true')
    assert.equal(recipe.objects[0]?.uses, 3)
    assert.equal(recipe.personas[0]?.whoami.principalIdCapture.capture, 'alice.principal')
    seedOk(validateRecipeCanaryPartition(recipe))
  })

  it('rejects env on a step (boot/steps separation) and missing whoami', () => {
    assertDrift(
      () => parseSeedRecipe(variant(r => (r.steps[0].env = { X: '1' }))),
      'RECIPE_SCHEMA_INVALID',
      'step',
    )
    assertDrift(
      () => parseSeedRecipe(variant(r => delete r.personas[0].whoami)),
      'RECIPE_SCHEMA_INVALID',
      'whoami',
    )
  })

  it('rejects non-positive uses, interpreter command strings, and undeclared personas', () => {
    assertDrift(
      () => parseSeedRecipe(variant(r => (r.objects[0].uses = 0))),
      'RECIPE_SCHEMA_INVALID',
      'owner_readback',
    )
    assertDrift(
      () => parseSeedRecipe(variant(r => (r.steps[3].argv = ['sh', '-c', 'bin/migrate --yes']))),
      'RECIPE_SCHEMA_INVALID',
      'step',
    )
    assertDrift(
      () => parseSeedRecipe(variant(r => (r.objects[1].audience = ['mallory']))),
      'RECIPE_SCHEMA_INVALID',
      'shared_audience',
    )
  })

  it('accepts a typed patch overlay pin and rejects a locally built tag in place of a digest', () => {
    const overlay = { basePin: baseRecipe().pin, patchDiffSha256: HEX('e') }
    seedOk(parseSeedRecipe(variant(r => (r.pin.patchOverlay = overlay))))
    assertDrift(
      () =>
        parseSeedRecipe(variant(r => (r.pin.registryBaseImageDigests = { api: 'local-build' }))),
      'RECIPE_SCHEMA_INVALID',
      'pin',
    )
  })
})

describe('checkRecipeSecretFree', () => {
  const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVl'
  const cases: Array<[string, Mutator]> = [
    ['plaintext password field', r => (r.steps[1].body.password = 'hunter2!')],
    ['JWT in a request path', r => (r.steps[5].path = `/api/invoices?x=${JWT}`)],
    [
      'literal bearer token header',
      r => (r.personas[0].extraHeaders.Authorization = 'Bearer abcd1234EFGH'),
    ],
    ['literal cookie header', r => (r.steps[1].headers.Cookie = 'sid=s3ss10n-value')],
    ['literal api key header', r => (r.steps[1].headers['X-Api-Key'] = 'k3y-literal-value')],
    ['plaintext secret env', r => (r.boot.env.APP_SECRET = 'not-a-ref-value')],
    [
      'raw tenancy canary literal',
      r => (r.objects[0].readback.expectContains = [`kovo_tc_${'0'.repeat(32)}`]),
    ],
    ['known credential prefix', r => (r.boot.env.FEATURE_SIGNUP = `ghp_${'A1'.repeat(18)}`)],
  ]
  for (const [name, mutate] of cases)
    it(`rejects ${name}`, () => {
      const err = assertDrift(
        () => checkRecipeSecretFree(variant(mutate)),
        'RECIPE_PLAINTEXT_SECRET_FORBIDDEN',
        'secret_leak',
      )
      assert.ok(
        !err.detail.includes('hunter2') && !err.detail.includes(JWT),
        'error must not echo the secret',
      )
    })

  it('rejects unknown or malformed $ref slots', () => {
    assertDrift(
      () => checkRecipeSecretFree(variant(r => (r.steps[1].body.password = '$ref(vault:alice)'))),
      'RECIPE_REF_MALFORMED',
    )
    assertDrift(
      () =>
        checkRecipeSecretFree(variant(r => (r.steps[1].body.password = '$ref(mint:canary:acme)'))),
      'RECIPE_REF_MALFORMED',
    )
    assertDrift(
      () =>
        checkRecipeSecretFree(variant(r => (r.steps[1].body.password = '$ref(mint:secret:alice'))),
      'RECIPE_REF_MALFORMED',
    )
  })

  it('rejects a malformed $ref slot in a JSON key, which the schema lets through', () => {
    const drift = seedDriftOf(
      parseSeedRecipe(variant(r => (r.steps[1].body = { '$ref(vault:alice)': 'x' }))),
    )
    assert.equal(drift.reason, 'RECIPE_REF_MALFORMED')
    assert.equal(drift.path, '$.steps[1].body.$ref(vault:alice)')
  })

  it('accepts symbolic cookie pairs and every allowed ref kind', () => {
    const cookie = 'sid=$ref(capture:alice.sid); csrf=$ref(capture:alice.csrf)'
    seedOk(checkRecipeSecretFree(variant(r => (r.steps[1].headers.Cookie = cookie))))
  })
})

describe('validateRecipeCanaryPartition', () => {
  it('rejects a canary on a shared object', () => {
    const recipe = seedOk(
      parseSeedRecipe(
        variant(r => r.objects[1].readback.expectContains.push('$ref(mint:canary:acme:board-1)')),
      ),
    )
    assertDrift(
      () => validateRecipeCanaryPartition(recipe),
      'SHARED_OBJECT_CANARY_FORBIDDEN',
      'canary_partition',
    )
  })

  it('rejects a step canary that targets a shared object', () => {
    const recipe = seedOk(
      parseSeedRecipe(variant(r => (r.steps[4].body.title = '$ref(mint:canary:acme:board-1)'))),
    )
    assertDrift(
      () => validateRecipeCanaryPartition(recipe),
      'SHARED_OBJECT_CANARY_FORBIDDEN',
      'canary_partition',
    )
  })

  it('rejects a private canary whose owner has no tenantRef', () => {
    const recipe = seedOk(parseSeedRecipe(variant(r => (r.personas[0].tenantRef = null))))
    assertDrift(
      () => validateRecipeCanaryPartition(recipe),
      'PRIVATE_CANARY_REQUIRES_TENANT_REF',
      'canary_partition',
    )
  })

  it('rejects canaries for undeclared objects or a foreign tenant', () => {
    const undeclared = seedOk(
      parseSeedRecipe(variant(r => (r.steps[4].body.title = '$ref(mint:canary:acme:ghost)'))),
    )
    assertDrift(() => validateRecipeCanaryPartition(undeclared), 'CANARY_OBJECT_UNDECLARED')
    const foreign = seedOk(
      parseSeedRecipe(variant(r => (r.steps[4].body.title = '$ref(mint:canary:globex:invoice-1)'))),
    )
    assertDrift(() => validateRecipeCanaryPartition(foreign), 'CANARY_TENANT_MISMATCH')
  })
})

describe('mintRecipeParams', () => {
  const recipe: SeedRecipe = seedOk(parseSeedRecipe(baseRecipe()))
  const recipeSha256 = HEX('c')

  it('replays byte-identically and mints host-marker canaries', () => {
    const a = seedOk(mintRecipeParams(recipe, { applyKey: 'target-apply', recipeSha256 }))
    const b = seedOk(mintRecipeParams(recipe, { applyKey: 'target-apply', recipeSha256 }))
    assert.deepEqual([...a], [...b])
    assert.deepEqual([...a.keys()].sort(), [
      '$ref(mint:canary:acme:invoice-1)',
      '$ref(mint:email:alice)',
      '$ref(mint:secret:alice)',
      '$ref(mint:secret:app)',
    ])
    const canary = a.get('$ref(mint:canary:acme:invoice-1)') ?? ''
    assert.match(canary, /^kovo_tc_[0-9a-f]{32}$/)
    assert.ok(HOST_MARKER_RE.test(canary))
  })

  it('mints completely disjoint values for disjoint apply keys and recipe digests', () => {
    const target = seedOk(mintRecipeParams(recipe, { applyKey: 'target-apply', recipeSha256 }))
    const twin = seedOk(mintRecipeParams(recipe, { applyKey: 'clean-twin-apply', recipeSha256 }))
    const drifted = seedOk(
      mintRecipeParams(recipe, { applyKey: 'target-apply', recipeSha256: HEX('f') }),
    )
    const targetValues = new Set(target.values())
    for (const other of [twin, drifted])
      for (const v of other.values()) assert.ok(!targetValues.has(v))
  })

  it('fails closed on an empty apply key or a malformed recipe digest', () => {
    assertDrift(
      () => mintRecipeParams(recipe, { applyKey: '', recipeSha256 }),
      'MINT_INPUT_INVALID',
      'pin',
    )
    assertDrift(
      () => mintRecipeParams(recipe, { applyKey: 'k', recipeSha256: 'abc' }),
      'MINT_INPUT_INVALID',
      'pin',
    )
  })
})

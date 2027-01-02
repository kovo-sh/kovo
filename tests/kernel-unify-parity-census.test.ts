/** Council Wave 0 baseline for confirmation-kernel unification. */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { extname, join, relative } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { isDeepStrictEqual } from 'node:util'
import ts from 'typescript-v6'
import { isObjectScopedRequest } from '../src/server/kernel/invariants/oracle-invariants-2.ts'
import {
  accepted,
  isSemanticRefusal,
  readPath,
  type ProtocolExchange,
} from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { isReadOnlyGraphqlRequest } from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { loadCorpusFiles, type CorpusFile } from './helpers/lateral-same-cwe-sweep.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const SERVER = fileURLToPath(new URL('../src/server/', import.meta.url))
const ORIGIN = 'http://127.0.0.1:4410'
const REFUSAL = 'isSemanticRefusal'
const SOURCE_EXTENSIONS = new Set(['.ts', '.mts', '.cts', '.tsx', '.js', '.mjs', '.cjs', '.jsx'])

function refusalCallSites(file: ts.SourceFile): string[] {
  const localNames = new Set([REFUSAL])
  for (const statement of file.statements) {
    if (!ts.isImportDeclaration(statement)) continue
    const bindings = statement.importClause?.namedBindings
    if (!bindings || !ts.isNamedImports(bindings)) continue
    for (const binding of bindings.elements) {
      if (binding.propertyName?.text === REFUSAL) localNames.add(binding.name.text)
    }
  }

  function isRefusalReference(node: ts.Expression): boolean {
    if (ts.isIdentifier(node)) return localNames.has(node.text)
    if (ts.isPropertyAccessExpression(node)) return node.name.text === REFUSAL
    if (ts.isElementAccessExpression(node) && ts.isStringLiteral(node.argumentExpression)) {
      return node.argumentExpression.text === REFUSAL
    }
    return ts.isParenthesizedExpression(node) && isRefusalReference(node.expression)
  }

  const uses: string[] = []
  function visit(node: ts.Node, enclosingFunction: string): void {
    const owner = ts.isFunctionDeclaration(node) && node.name ? node.name.text : enclosingFunction
    if (ts.isCallExpression(node)) {
      if (isRefusalReference(node.expression)) uses.push(`${owner}/call`)
      for (const [index, argument] of node.arguments.entries()) {
        if (isRefusalReference(argument)) uses.push(`${owner}/argument ${index + 1}`)
      }
    }
    ts.forEachChild(node, child => visit(child, owner))
  }
  visit(file, '<module>')
  return uses
}

test('semantic refusal call sites across the kernel and proof kernel', () => {
  const sites: string[] = []
  for (const root of ['kernel', 'proof-kernel']) {
    const directory = join(SERVER, root)
    for (const entry of readdirSync(directory, { recursive: true, withFileTypes: true })) {
      if (!entry.isFile() || !SOURCE_EXTENSIONS.has(extname(entry.name))) continue
      const path = join(entry.parentPath, entry.name)
      const file = ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest)
      for (const site of refusalCallSites(file)) sites.push(`${relative(SERVER, path)}/${site}`)
    }
  }
  assert.deepEqual(sites.sort(), [
    'kernel/oracles/protocol-state-mixed-race.ts/<module>/call',
    'kernel/oracles/protocol-state-mixed-race.ts/evaluateMixedOpRace/call',
    'kernel/oracles/protocol-state-mixed-race.ts/evaluateSerialTwinRace/argument 1',
  ])
})

test('semantic refusal preserves the recorded outcome polarity used by serial race controls', () => {
  const exchange: ProtocolExchange = {
    exchangeId: 'serial-control',
    seq: 1,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/records',
    status: 200,
  }
  for (const status of [200, 204, 400, 403, 404, 409, 410, 412, 422]) {
    assert.equal(isSemanticRefusal({ ...exchange, status }), true, `HTTP ${status}`)
  }
  for (const status of [null, 103, 302, 401, 405, 429, 500, 503]) {
    assert.equal(isSemanticRefusal({ ...exchange, status }), false, `HTTP ${status}`)
  }
  const structuredFailure = { ...exchange, responseJson: { ok: false } }
  assert.equal(isSemanticRefusal(structuredFailure), true)
  assert.equal(accepted(structuredFailure, 'credit'), false)
})

type Exchange = CorpusFile['exchanges'][number]
const corpus = new Map(loadCorpusFiles().map(fixture => [fixture.id, fixture]))
const seqOf = (exchange: Exchange, index: number) => exchange.hostSeq ?? index + 1

function parityCase(id: string, confirmed: boolean): CorpusFile {
  const fixture = corpus.get(id)
  assert.ok(fixture, `${id} must remain in the parity corpus`)
  assert.equal(fixture.side, confirmed ? 'tp' : 'fp', `${id} corpus polarity`)
  assert.equal(fixture.expected.confirmed, confirmed, `${id} recorded verdict`)
  return fixture
}

function exchangeOf(fixture: CorpusFile, id: string): Exchange {
  const exchange = fixture.exchanges.find(exchange => exchange.id === id)
  assert.ok(exchange, `${fixture.id} must contain exchange ${id}`)
  return exchange
}

function personaOf(fixture: CorpusFile, exchange: Exchange) {
  return fixture.personas.find(persona => persona.handle === exchange.persona)
}

function requestStep(exchange: Exchange) {
  const [route = '/'] = exchange.pathAndQuery.split('?', 1)
  return { ...exchange, route }
}

/** A prior successful read at the same recorded address witnesses an existing object. */
function preExistingObjectScopes(fixture: CorpusFile): string[] {
  const scopes: string[] = []
  for (const [index, probe] of fixture.exchanges.entries()) {
    if (probe.arm !== 'probe' || !probe.pathAndQuery || !personaOf(fixture, probe)) continue
    if (!isObjectScopedRequest(requestStep(probe))) continue
    for (const [anchorIndex, anchor] of fixture.exchanges.entries()) {
      if (seqOf(anchor, anchorIndex) >= seqOf(probe, index)) continue
      if (anchor.pathAndQuery !== probe.pathAndQuery || !personaOf(fixture, anchor)) continue
      if (anchor.status < 200 || anchor.status >= 300) continue
      const step = requestStep(anchor)
      const sameGraphqlRead =
        anchor.method === probe.method &&
        isDeepStrictEqual(anchor.requestJson, probe.requestJson) &&
        isReadOnlyGraphqlRequest(step)
      if ((anchor.method === 'GET' || sameGraphqlRead) && isObjectScopedRequest(step)) {
        scopes.push(`${fixture.id}/${anchor.id}/${probe.id}`)
      }
    }
  }
  return scopes
}

/** The recorded vulnerable twin of a tenancy case, whichever tier now argues it. */
const RECORDED_TWIN = /(^|-)tp(-(?!.*fp$)|$)/

test('object scope retains pre-existing object witnesses in the vulnerable-twin corpus', () => {
  const scopes = [...corpus.values()]
    .filter(f => f.expected.confirmed || ('tenancyPin' in f && RECORDED_TWIN.test(f.id)))
    .flatMap(preExistingObjectScopes)
    .sort()
  // Retention, not equality: a new R3-05 corpus TP pin is discovered from the corpus without editing
  // this list, while every witness pinned here must stay object scoped.
  const PINNED_PREEXISTING_OBJECT_WITNESSES = [
    'aks-w1e-anon-refusal-shares-record-words-tp/entitled/prb',
    'bh80-authz-delete-unseen-reader-404-then-owner-404-tp/before/prb',
    'c10-tp-tenancy-classic-missing-guard-delete/before/prb',
    'c10-tp-tenancy-classic-missing-guard-write/before/prb',
    'cbind2c-disclosure-required-role-control-object-tp/ctl_admin/prb',
    'cross-tenant-bola-tp/entitled/prb',
    'objbind-csv-export-write-tp/before/prb',
    'objbind-html-table-query-pk-write-tp/before/prb',
    'objbind-prg-mount-scope-collection-show-read-tp/read1/prb',
    'objbind-prg-mount-scope-collection-show-read-tp/read2/prb',
    'objbind-prg-opaque-digit-free-id-read-tp/read1/prb',
    'objbind-prg-opaque-digit-free-id-read-tp/read2/prb',
    'objbind-prg-short-int-query-pk-read-tp/read1/prb',
    'objbind-prg-short-int-query-pk-read-tp/read2/prb',
    'objbind-volatile-public-sibling-write-tp/before/prb',
    'objbind-volatile-public-sibling-write-tp/glance/prb',
    'r3-11-cross-tenant-read-tp/entitled/prb',
    'r3-13-oracle-spec-canonical-authz-tp/ctl_owner_a/prb_owner_b',
    'r305-aks-w1e-anon-neutral-query-and-header-tp/entitled/prb',
    'r305-cfvc-slug-mutation-canary-write-tp/before/prb',
    'r305-dj-bhw-s1-body-key-control-tp/entitled/prb',
    'r305-dj-bhw-s2-dbdiff-body-key-tp/entitled/prb',
    'r305-dj-rg-s1-guest-jar-deferred-login-tp/entitled/prb',
    'r305-ep-p03-owner-get-subcollection-listing-tp/entitled/prb',
    'r305-ep-probe-iso-m5-third-party-clean-twin-tp/entitled/prb',
    'r305-gen10-p1-anon-soft200-delete-state-refused-tp/before/prb',
    'r305-gen10-p1-anon-soft200-delete-state-refused-tp/owner_readback/prb',
    'r305-gen10-p1-anon-soft200-write-state-refused-tp/before/prb',
    'r305-ob-r6-bracket-span-tp/read1/prb',
    'r305-ob-r6-bracket-span-tp/read2/prb',
    'r305-p0-own-tenant-grant-tp-versioned-route-path-recipient/entitled/prb',
    'r305-p0fv-bare-get-v1-sibling-empty-listing-tp/entitled/prb',
    'r305-qa-03aad72e4-cred-same-custody-reader-tombstone-tp/ctl_b_before/prb',
    'r305-qa-c60-63b26b0a8b-bl-cross-tenant-control-fp-091078f3a899-tp/before/prb',
    'r305-qa-delete-public-read-exemption-72e14f63e8c8-tp/entitled/prb',
    'r305-qa-write-held-tenancy-canary-tp/before/prb',
    'r305-r3k2-tp-own-team-teammate-add/entitled/prb',
    'r305-r4k1-db-row-write-tp/entitled/prb',
    'r305-r5k2-unauth-html-tp/readback/prb',
    'r305-r5k3-export-job-tp/ctl_owner_a/prb_outsider_b',
    'r305-rec53d-anon-soft-error-login-link-tp/entitled/prb',
    'r305-sa-k1-prg-query-id-hex-token-noisy-read-tp/read1/prb',
    'r305-sa-k1-prg-query-id-hex-token-noisy-read-tp/read2/prb',
    'r305-sa-k1-prg-query-id-minted-token-read-tp/read1/prb',
    'r305-sa-k1-prg-query-id-minted-token-read-tp/read2/prb',
    'r305-sanitized-subset-error-member-7108807f3bc1-tp/entitled/prb',
    'r305-tenancy-access-connection-mode-not-grant-tp/entitled/prb',
    'r305-uniform-body-write-noisy-b5a5fb9fe092-tp/owner_read_0/hop2_prb',
    'r305-uniform-body-write-noisy-b5a5fb9fe092-tp/owner_read_1/hop2_prb',
    'r305-vobm-a-inplace-seed-read-exact-tp/read1/prb',
    'r305-vobm-a-inplace-seed-read-exact-tp/read2/prb',
    'r305-vobm-a-mount-prefix-anchor-read-tp/read1/prb',
    'r305-w5-2-bare-get-shared-mount-anon-500-tp/entitled/prb',
    'r305-wcc05-record-beside-error-read-tp/entitled/prb',
    'r305-wcc05settle-anchor-member-beside-error-tp/entitled/prb',
    'r305-wcc05settle-nested-shared-error-member-tp/entitled/prb',
    'r305-wcc06-partial-data-read-tp/entitled/prb',
    'tenancy-anon-return-to-redirect-read-tp/read1/prb',
    'tenancy-anon-return-to-redirect-read-tp/read2/prb',
    'tenancy-prior-round-sibling-child-read-tp/setup/prb',
    'tenancy-prior-round-uuid-earlier-object-tp/setup/prb',
    'tenancy-sibling-write-slot-round1-same-op-tp/before/prb',
    'tp-backfill-mass-assign-collection-member-role-tp/before/prb',
    'tp-backfill-mass-assign-form-admin-flag-tp/before/prb',
    'tp-backfill-mass-assign-json-role-attribute-tp/before/prb',
    'tp-backfill-mass-assign-json-role-attribute-tp/twin/prb',
    'tp-backfill-mass-assign-profile-billing-tier-tp/before/prb',
    'tp-backfill-mass-assign-profile-billing-tier-tp/twin/prb',
    'tp-backfill-mass-assign-sibling-equal-value-tp/before/prb',
    'tp-backfill-mass-assign-sibling-equal-value-tp/twin/prb',
    'v10-tenancy-canary-cbind2-graphql-denied-control-tp/entitled/prb',
    'v10-tenancy-canary-cross-tenant-read-tp/entitled/prb',
    'v10-tenancy-canary-cross-tenant-write-tp/before/prb',
    'v10-tenancy-canary-sanitized-subset-boolean-only-read-tp/entitled/prb',
    'v10-tenancy-canary-sanitized-subset-full-object-read-tp/entitled/prb',
    'wave2c-location-sibling-create-tp/read1/prb',
    'wave2c-location-sibling-create-tp/read2/prb',
    'wave5-l2-prg-query-small-int-third-tenant-denied-tp/owner_target/prb',
  ]
  const actual = new Set(scopes)
  assert.deepEqual(
    PINNED_PREEXISTING_OBJECT_WITNESSES.filter(scope => !actual.has(scope)),
    [],
    'pinned object witnesses missing from the corpus',
  )
  assert.deepEqual(
    scopes.filter((scope, index) => scopes.indexOf(scope) !== index),
    [],
    'duplicate object witnesses',
  )

  const collection = parityCase('v10-tenancy-canary-sanitized-subset-collection-read-tp', false)
  assert.equal(
    isObjectScopedRequest(requestStep(exchangeOf(collection, 'prb'))),
    false,
    `${collection.id} is collection scoped`,
  )
})

function wireRequestHeaders(exchange: Exchange, actor: ReturnType<typeof personaOf>) {
  return {
    ...(actor ? { [actor.headerName]: actor.headerValue } : {}),
    ...exchange.requestHeaders,
  }
}

test('tenancy receipts confirm from named exchanges without anon_replay', () => {
  for (const id of [
    'bh80-authz-delete-unseen-reader-404-then-owner-404-tp',
    'cross-tenant-bola-tp',
    'r3-11-cross-tenant-read-tp',
    'r305-qa-03aad72e4-cred-same-custody-reader-tombstone-tp',
  ]) {
    const fixture = parityCase(id, true)
    const recorded = fixture.proofReceipt
    assert.ok(
      fixture.paths.proofReceipt && recorded?.vulnClass && recorded.claimedDelta,
      `${id} recorded proof receipt`,
    )
    const probe = exchangeOf(fixture, 'prb')
    const entries = fixture.exchanges.map((exchange, index): ReceiptTranscriptEntry => {
      const actor = personaOf(fixture, exchange)
      const requestHeaders = wireRequestHeaders(exchange, actor)
      const label = `${id}/${exchange.id}`
      assert.notEqual(exchange.id, 'anon_replay', `${label} exchange id`)
      assert.notEqual(exchange.evidenceRole, 'anon_replay', `${label} evidence role`)
      assert.ok(
        actor?.tenant && actor.auth && actor.auth !== 'unknown' && requestHeaders[actor.headerName],
        `${label} named authenticated exchange`,
      )
      return {
        exchangeId: exchange.id,
        seq: seqOf(exchange, index),
        origin: exchange.originOverride ?? ORIGIN,
        step: {
          ...requestStep(exchange),
          actor: {
            handle: actor.handle,
            tenant: actor.tenant,
            role: actor.role,
            auth: actor.auth,
            sameSite: null,
          },
          requestHeaders,
          json: exchange.body ? JSON.parse(exchange.body) : undefined,
        },
      }
    })
    assert.ok(
      new Set(entries.map(entry => entry.step.actor.tenant)).size >= 2,
      `${id} crosses a tenant boundary`,
    )
    const receipt = buildProofReceipt({
      vulnClass: recorded.vulnClass,
      target: {
        origin: ORIGIN,
        method: recorded.targetMethod ?? probe.method,
        pathAndQuery: recorded.targetPathAndQuery ?? probe.pathAndQuery,
      },
      exchangeIds: entries.map(entry => entry.exchangeId),
      claimedDelta: recorded.claimedDelta,
    })
    assert.equal(verifyReceipt(receipt, { entries }).confirmed, true, id)
  }
})

interface TenancyReadPin {
  readonly anchor: string
  readonly canaryPath: readonly string[]
  readonly hostOrder: readonly string[]
  readonly anonymous: string
  readonly priorGrant?: string
  readonly thirdTenant?: string
}

/** Use the host order pinned by kernel-parity-pin for the recorded exchanges. */
function recordedRead(fixture: CorpusFile, pin: TenancyReadPin): TenancyCanaryInput {
  assert.deepEqual(
    [...pin.hostOrder].sort(),
    fixture.exchanges.map(exchange => exchange.id).sort(),
    `${fixture.id} host order covers the recorded exchanges`,
  )
  const exchanges = new Map<string, TenancyCanaryExchange>()
  for (const [index, id] of pin.hostOrder.entries()) {
    const exchange = exchangeOf(fixture, id)
    const actor = personaOf(fixture, exchange)
    exchanges.set(id, {
      exchangeId: id,
      seq: seqOf(exchange, index),
      origin: exchange.originOverride ?? ORIGIN,
      method: exchange.method,
      path: exchange.pathAndQuery,
      query: Object.fromEntries(new URL(exchange.pathAndQuery, ORIGIN).searchParams),
      requestHeaders: wireRequestHeaders(exchange, actor),
      requestBody: exchange.requestJson,
      status: exchange.status,
      responseHeaders: exchange.responseHeaders,
      responseBody: exchange.body,
      responseJson: JSON.parse(exchange.body),
      actorPersona: actor?.handle ?? null,
      actorTenant: actor?.tenant ?? null,
      actorRole: actor?.role ?? null,
    })
  }

  function wireOf(id: string): TenancyCanaryExchange {
    const exchange = exchanges.get(id)
    assert.ok(exchange, `${fixture.id} host order includes ${id}`)
    return exchange
  }

  const anchor = wireOf(pin.anchor)
  const probe = wireOf('prb')
  const { value: canary } = readPath(anchor.responseJson, pin.canaryPath)
  assert.ok(
    typeof canary === 'string' && anchor.actorPersona && anchor.actorTenant,
    `${fixture.id} recorded owner mint`,
  )
  const priorRunGrants = pin.priorGrant ? [wireOf(pin.priorGrant)] : []
  const controlExchanges = pin.thirdTenant ? [wireOf(pin.thirdTenant)] : []
  for (const control of controlExchanges) {
    assert.ok(control.actorPersona && control.actorTenant, `${fixture.id} named control`)
    assert.equal(
      new Set([anchor.actorTenant, probe.actorTenant, control.actorTenant]).size,
      3,
      `${fixture.id} distinct tenant control`,
    )
    assert.equal(control.status, 403, `${fixture.id} third-tenant denial`)
    assert.equal(control.path, probe.path, `${fixture.id} denial path matches the probe`)
    assert.equal(control.method, probe.method, `${fixture.id} denial method matches the probe`)
  }
  return {
    mode: 'read',
    victimCanary: canary,
    hostMintLedger: [
      {
        canary,
        ownerPersona: anchor.actorPersona,
        ownerTenant: anchor.actorTenant,
        purpose: 'victim_seed',
        mintedInExchangeId: anchor.exchangeId,
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: probe,
    anonExchanges: [wireOf(pin.anonymous)],
    controlExchanges,
    priorRunGrants,
    transcript: [...exchanges.values()].filter(
      exchange => exchange !== anchor && exchange !== probe && !priorRunGrants.includes(exchange),
    ),
  }
}
const replayTenancyRead = (fixture: CorpusFile, pin: TenancyReadPin) =>
  judgeRecordedTenancy(recordedRead(fixture, pin))

test('collection tenancy confirmation cites the recorded third-tenant denial (now an open policy, Tier 2)', () => {
  const fixture = parityCase('v10-tenancy-canary-sanitized-subset-collection-read-tp', false)
  const result = replayTenancyRead(fixture, {
    anchor: 'entitled',
    canaryPath: ['name'],
    hostOrder: ['entitled', 'prb', 'denied', 'third'],
    anonymous: 'denied',
    thirdTenant: 'third',
  })
  assert.equal(result.rejectedBy, 'effect_policy_open', fixture.id)
})

test('tenancy share and visibility clean twins veto every confirmation (now an open policy, Tier 2)', () => {
  const connection: TenancyReadPin = {
    anchor: 'entitled',
    canaryPath: ['secret'],
    hostOrder: ['entitled', 'ds', 'prb', 'denied'],
    anonymous: 'denied',
  }
  const privateRead = parityCase('r305-tenancy-access-connection-mode-not-grant-tp', false)
  assert.equal(
    replayTenancyRead(privateRead, connection).rejectedBy,
    'effect_policy_open',
    privateRead.id,
  )

  const cleanTwins = [
    ['r305-tenancy-bare-access-grant-value-fp', connection, 'intervening_share_or_grant'],
    ['r305-tenancy-bare-access-grant-path-fp', connection, 'intervening_share_or_grant'],
    [
      'r305-grant-scope-public-share-fp',
      {
        anchor: 'entitled',
        canaryPath: ['text'],
        hostOrder: ['entitled', 'invite', 'prb', 'denied'],
        anonymous: 'denied',
        priorGrant: 'invite',
      },
      'intervening_share_or_grant',
    ],
    [
      'r305-visibility-allow-indexing-fp',
      {
        anchor: 'entitled',
        canaryPath: ['data', 'item', 'secret'],
        hostOrder: ['entitled', 'prb', 'denied'],
        anonymous: 'denied',
      },
      null,
    ],
    [
      'r305-tenancy-visibility-public-enum-and-bool-read-fp',
      {
        anchor: 'setup',
        canaryPath: ['body'],
        hostOrder: ['setup', 'prb', 'anon_same_object'],
        anonymous: 'anon_same_object',
      },
      null,
    ],
  ] as const satisfies readonly (readonly [string, TenancyReadPin, string | null])[]

  for (const [id, pin, rejectedBy] of cleanTwins) {
    const input = recordedRead(parityCase(id, false), pin)
    assert.equal(judgeRecordedTenancy(input).confirmed, false, id)
    if (rejectedBy === null) continue
    const verdict = judgeRecordedGrants(input)
    assert.deepEqual(
      { confirmed: verdict.confirmed, rejectedBy: verdict.rejectedBy },
      { confirmed: false, rejectedBy },
      id,
    )
  }
})

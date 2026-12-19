/**
 * C10v15 P0-2 (non-kernel half):
 *   - JAX-RS `@ApplicationPath` on the `Application` subclass mounts every resource path (one resolved value only; several
 *     or an unresolvable one mount nothing, never a guessed prefix).
 *   - Java in-body permission calls passing an in-repo `Type.CONST` String constant yield the opaque permission token in
 *     the policy model AND through the guard-anchor verifier (same check); ambiguous / unknown owners yield nothing.
 *   - Run-wide prior grants stay fail closed: a sibling worker's read-only hop is projected to the kernel (a read can
 *     issue a capability handle), only the settling round's own ids drop, and every candidate carries its fact-log seq.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import type { RepoSourceFile } from '../src/server/discovery/audit/data-access-obligations.ts'
import { collectJaxRsRoutes } from '../src/server/discovery/audit/policy-java-routes.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { provePriorRunGrantsWithCustody } from './helpers/prior-grant-custody.ts'

const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
const roots: string[] = []
after(() => {
  phase.close()
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
const syntaxOf = policySyntaxOf(phase.source)

const javaFile = (rel: string, lines: readonly string[]): RepoSourceFile => ({
  rel,
  ext: '.java',
  text: lines.join('\n'),
})
const RESOURCE = javaFile('src/main/java/org/acme/api/ThingsApiResource.java', [
  'package org.acme.api;',
  '@Path("/v1/things")',
  'public class ThingsApiResource {',
  '  @GET',
  '  @Path("{thingId}")',
  '  public String one(@PathParam("thingId") final Long thingId) { return null; }',
  '}',
])
const app = (rel: string, cls: string, annotation: string, extra: readonly string[] = []) =>
  javaFile(rel, [
    'package org.acme.config;',
    annotation,
    `public class ${cls} extends ResourceConfig {`,
    ...extra,
    '}',
  ])
const routesOf = (files: readonly RepoSourceFile[]): string[] =>
  collectJaxRsRoutes(files, syntaxOf).map(r => `${r.method} ${r.path}`)

describe('JAX-RS @ApplicationPath mounts resource paths', () => {
  it('one application path (literal, own constant, package-qualified, servlet wildcard) mounts every resource', () => {
    const cfg = 'src/main/java/org/acme/config/JerseyConfig.java'
    assert.deepEqual(routesOf([RESOURCE, app(cfg, 'JerseyConfig', '@ApplicationPath("/api")')]), [
      'GET /api/v1/things/{thingId}',
    ])
    const viaConst = app(cfg, 'JerseyConfig', '@ApplicationPath(JerseyConfig.BASE)', [
      '  static final String BASE = "rest";',
    ])
    assert.deepEqual(routesOf([RESOURCE, viaConst]), ['GET /rest/v1/things/{thingId}'])
    const qualified = app(cfg, 'JerseyConfig', '@jakarta.ws.rs.ApplicationPath("/svc/*")')
    assert.deepEqual(routesOf([RESOURCE, qualified]), ['GET /svc/v1/things/{thingId}'])
  })

  it('fails closed to the declared resource path: no, several or an unresolvable application path', () => {
    assert.deepEqual(routesOf([RESOURCE]), ['GET /v1/things/{thingId}'])
    const two = [
      RESOURCE,
      app('src/main/java/org/acme/config/A.java', 'A', '@ApplicationPath("/api")'),
      app('src/main/java/org/acme/config/B.java', 'B', '@ApplicationPath("/internal")'),
    ]
    assert.deepEqual(routesOf(two), ['GET /v1/things/{thingId}'])
    const unresolved = app(
      'src/main/java/org/acme/config/C.java',
      'C',
      '@ApplicationPath(Missing.BASE)',
    )
    assert.deepEqual(routesOf([RESOURCE, unresolved]), ['GET /v1/things/{thingId}'])
    const other = app('src/main/java/org/acme/config/D.java', 'D', '@other.ApplicationPath("/api")')
    assert.deepEqual(
      routesOf([RESOURCE, other]),
      ['GET /v1/things/{thingId}'],
      'non-JAX-RS annotation',
    )
  })
})

// ---- Type.CONST permission-call arguments ----------------------------------------------------------------------

type Files = Readonly<Record<string, readonly string[]>>
function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-jaxrs-perm-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), lines.join('\n'), 'utf8')
  }
  return root
}
const lineOf = (files: Files, rel: string, marker: string): number =>
  files[rel]!.findIndex(l => l.includes(marker)) + 1

const USER = 'src/main/java/org/acme/AppUser.java'
const CONSTS = 'src/main/java/org/acme/ThingsApiConstants.java'
const DUP_A = 'src/main/java/org/acme/a/DupConstants.java'
const DUP_B = 'src/main/java/org/acme/b/DupConstants.java'
const NESTED = 'src/main/java/org/acme/NestedConstants.java'
const RES = 'src/main/java/org/acme/ThingsApiResource.java'
const JAVA: Files = {
  [USER]: [
    'package org.acme;',
    '',
    'public class AppUser {',
    '',
    '    public void validateHasPermissionTo(final String function) {',
    '        if (hasNotPermissionTo(function)) {',
    '            throw new NoAuthorizationException("no authority: " + function);',
    '        }',
    '    }',
    '',
    '    private boolean hasNotPermissionTo(final String permissionCode) {',
    '        return !hasPermissionTo(permissionCode);',
    '    }',
    '',
    '    private boolean hasPermissionTo(final String permissionCode) {',
    '        boolean has = false;',
    '        for (final Role role : this.roles) {',
    '            if (role.hasPermissionTo(permissionCode)) {',
    '                has = true;',
    '            }',
    '        }',
    '        return has;',
    '    }',
    '}',
  ],
  [CONSTS]: [
    'package org.acme;',
    '',
    'public final class ThingsApiConstants {',
    '    public static Object marker() { return register(Other.class, ThingsApiConstants.class); }',
    '    public static final String DELETE_PERMISSION = "DELETE_THING";',
    '    public static final String ARCHIVE_PERMISSION = "ARCHIVE_THING";',
    '}',
  ],
  [DUP_A]: [
    'package org.acme.a;',
    'public final class DupConstants {',
    '    public static final String P = "A_THING";',
    '}',
  ],
  [DUP_B]: [
    'package org.acme.b;',
    'public final class DupConstants {',
    '    public static final String P = "B_THING";',
    '}',
  ],
  [NESTED]: [
    'package org.acme;',
    'public final class NestedConstants {',
    '    public static final String P = "OUTER_THING";',
    '    public static final class Inner {',
    '        public static final String P = "INNER_THING";',
    '    }',
    '}',
  ],
  [RES]: [
    'package org.acme;',
    '',
    '@Path("/v1/things")',
    'public class ThingsApiResource {',
    '',
    '    @DELETE',
    '    @Path("{thingId}")',
    '    public String delete(@PathParam("thingId") final Long thingId) {',
    '        this.context.authenticatedUser().validateHasPermissionTo(ThingsApiConstants.DELETE_PERMISSION); // @qualified',
    '        return this.service.delete(thingId);',
    '    }',
    '',
    '    @PUT',
    '    @Path("{thingId}")',
    '    public String put(@PathParam("thingId") final Long thingId) {',
    '        this.context.authenticatedUser().validateHasPermissionTo(DupConstants.P); // @duplicate-type',
    '        return null;',
    '    }',
    '',
    '    @PATCH',
    '    @Path("{thingId}")',
    '    public String patch(@PathParam("thingId") final Long thingId) {',
    '        this.context.authenticatedUser().validateHasPermissionTo(NestedConstants.P); // @nested-shadow',
    '        return null;',
    '    }',
    '',
    '    @POST',
    '    public String create(final String body) {',
    '        this.context.authenticatedUser().validateHasPermissionTo(UnknownConstants.P); // @unknown-type',
    '        return null;',
    '    }',
    '',
    '    @GET',
    '    public String list() {',
    '        this.context.authenticatedUser().validateHasPermissionTo(ThingsApiConstants.MISSING); // @missing-const',
    '        return null;',
    '    }',
    '}',
  ],
}

describe('Java permission calls over an in-repo Type.CONST argument', () => {
  const root = repoOf(JAVA)
  const model = extractPolicyModel({ repoRoot: root, env: {} })
  const roleRules = (marker: string) =>
    model.rules.filter(r => r.file === RES && r.line === lineOf(JAVA, RES, marker)).map(r => r.role)

  it('the owning type declared once with one matching constant yields the opaque permission token', () => {
    assert.deepEqual(roleRules('@qualified'), ['delete_thing'])
    const premised = model.rolePremises
      .filter(p => p.file === RES)
      .map(p => p.requiredRoles.join('|'))
    assert.ok(premised.includes('delete_thing'), JSON.stringify(model.rolePremises))
  })

  it('fails closed: duplicate owner type, nested same-named constant, unknown owner, missing constant', () => {
    for (const marker of ['@duplicate-type', '@nested-shadow', '@unknown-type', '@missing-const'])
      assert.deepEqual(roleRules(marker), [], marker)
  })

  it('the guard-anchor verifier re-derives the token through the same constant resolution', () => {
    const v = verifyCamGuardAnchor(root, {
      anchor: `${RES}:${lineOf(JAVA, RES, '@qualified')}`,
      operationKey: 'DELETE /v1/things/1',
      scope: 'sibling',
    })
    assert.equal(v.verified && v.requiredRole, 'delete_thing', JSON.stringify(v))
    const n = verifyCamGuardAnchor(root, {
      anchor: `${RES}:${lineOf(JAVA, RES, '@duplicate-type')}`,
      operationKey: 'PUT /v1/things/1',
      scope: 'sibling',
    })
    assert.equal(n.verified, false, JSON.stringify(n))
  })
})

// ---- Run-wide prior grants: fail-closed projection --------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4471'
const JSON_HDR = { 'content-type': 'application/json' }
const CANARY = 'kovo_tc_3b7e9d1f5a2c8e4b6d0f2a4c6e8b1d3f'
const DOC_ID = 'doc_Wm7Kq2Vz'
const DOC_PATH = `/api/docs/${DOC_ID}`
const TOKEN = 'inv_Rt8Lp3Nx6QcH2wD'
const PERSONAS: Record<string, { tenant: string; role: string; auth: string }> = {
  owner_b: { tenant: 'tenant-b', role: 'owner', auth: 'Bearer grants-owner-b' },
  member_a: { tenant: 'tenant-a', role: 'member', auth: 'Bearer grants-member-a' },
}
const dir = {
  personaInfoOf: (p: string) => ({
    tenant: PERSONAS[p]?.tenant ?? null,
    role: PERSONAS[p]?.role ?? null,
  }),
  credentialFingerprintOf: (p: string) => `fp-${p}`,
}

/** A sibling worker's read-only owner hop (issuing `issued` in its response) and a round probe hop, in one run log. */
function runLog(issued: Record<string, unknown>) {
  const factLog = new HostFactLog({})
  factLog.recordExchange({
    exchangeId: 'sibling_read',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: DOC_PATH,
    status: 200,
    actor: 'owner_b',
    actorTenant: 'tenant-b',
    requestHeaders: { authorization: PERSONAS.owner_b!.auth },
    responseHeaders: JSON_HDR,
    rawResponseBody: JSON.stringify({ id: DOC_ID, title: CANARY, ...issued }),
  })
  factLog.recordExchange({
    exchangeId: 'round_probe',
    method: 'GET',
    origin: ORIGIN,
    pathAndQuery: `${DOC_PATH}?invite=${TOKEN}`,
    status: 200,
    actor: 'member_a',
    actorTenant: 'tenant-a',
    requestHeaders: { authorization: PERSONAS.member_a!.auth },
  })
  factLog.recordExchange({
    exchangeId: 'sibling_anon_write',
    method: 'POST',
    origin: ORIGIN,
    pathAndQuery: '/api/telemetry',
    status: 204,
    requestHeaders: {},
  })
  return { kind: 'recorded' as const, factLog, recordedIds: new Set<string>(['round_probe']) }
}

function ex(id: string, seq: number, persona: string | null, o: Partial<TenancyCanaryExchange>) {
  const p = persona ? PERSONAS[persona] : undefined
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: DOC_PATH,
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: p ? persona : null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
    requestHeaders: p ? { authorization: p.auth } : {},
    ...o,
  } satisfies TenancyCanaryExchange
}

function verdict(issued: Record<string, unknown>) {
  const evidence = runLog(issued)
  const setup = ex('setup', 1, 'owner_b', {
    method: 'POST',
    path: '/api/docs',
    status: 201,
    requestBody: { title: CANARY },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const probe = ex('round_probe', 2, 'member_a', {
    query: { invite: TOKEN },
    responseJson: { id: DOC_ID, title: CANARY },
  })
  const anon = ex('anon', 3, null, {
    query: { invite: TOKEN },
    status: 401,
    responseJson: { error: 'unauthenticated' },
  })
  const { priorRunGrants } = provePriorRunGrantsWithCustody(
    evidence,
    [{ exchangeId: 'round_probe' }],
    dir,
  )
  return evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [],
    priorRunGrants,
  })
}

describe('run-wide prior grants keep sibling read-only hops (fail closed)', () => {
  it('projects every run hop but the round own ids, persona-less writes dropped, each stamped with its fact seq', () => {
    const evidence = runLog({ invite: { code: TOKEN } })
    const { priorRunGrants } = provePriorRunGrantsWithCustody(
      evidence,
      [{ exchangeId: 'round_probe' }],
      dir,
    )
    assert.deepEqual(
      priorRunGrants.map(g => [
        g.exchangeId,
        g.method,
        g.actorPersona,
        g.actorTenant,
        g.credentialFingerprint,
      ]),
      [['sibling_read', 'GET', 'owner_b', 'tenant-b', 'fp-owner_b']],
    )
    assert.equal(priorRunGrants[0]!.factLogSeq, evidence.factLog.getExchange('sibling_read')!.seq)
    const unbound = provePriorRunGrantsWithCustody(
      { kind: 'unbound', reason: 'no_fact_log' },
      [],
      dir,
    )
    assert.deepEqual(unbound.priorRunGrants, [])
  })

  it('a sibling read that issued the handle the probe carries still vetoes; its clean twin confirms', () => {
    const issued = verdict({ invite: { code: TOKEN } })
    assert.equal(issued.confirmed, false, `${issued.rejectedBy}: ${issued.reason}`)
    assert.equal(issued.rejectedBy, 'intervening_share_or_grant')
    assert.match(issued.reason ?? '', /run-wide grant sibling_read/)
    const clean = verdict({})
    assert.equal(clean.confirmed, true, `${clean.rejectedBy}: ${clean.reason}`)
  })
})

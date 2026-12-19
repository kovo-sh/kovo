/**
 * Hermetic (<5s) host-side alignment pins:
 *
 *   - secondary_fk_write: a canonical small-int victim FK id passes the host pre-check into the kernel (whose own
 *     fail-closed in-run small-int proof settles it), while a non-canonical numeric / generic id is still refused
 *     before the kernel as the inconclusive `fk_leaf_value_unanchored`;
 *   - Go capability middleware: a factory that aliases its flag parameter (`required := p`) and overrides the alias
 *     for read verbs (`if r.Method == "GET" || r.Method == "HEAD" { required = X }`) guards every other verb with the
 *     flag, and fails closed for an overridden or unknown verb and for any other write / late read of the alias.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import {
  goRouteCapabilityHits,
  type GoCapabilityContext,
} from '../src/server/discovery/audit/cam-guard-go-capability.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  syntaxFileOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { planSecondaryFkSettlement } from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'

const OWNER = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
const PROBER = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }

function exchange(over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange {
  const path = over.path ?? '/'
  return {
    exchangeId: `x${over.seq}`,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorRole: 'admin',
    usedHandles: [],
    ...OWNER,
    ...over,
  }
}

const json = (v: unknown) => ({
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(v),
  responseJson: v,
})

function plan(id: string | number) {
  const setup = exchange({
    seq: 1,
    method: 'POST',
    path: '/api/projects',
    roleTag: 'victimSetup',
    ...json({ id }),
  })
  const probe = exchange({
    seq: 2,
    method: 'POST',
    path: '/api/tasks',
    roleTag: 'probe',
    ...PROBER,
    requestJson: { project_id: id },
  })
  return planSecondaryFkSettlement({
    credentialCustodyOf: hopCustody,
    exchanges: [setup, probe],
    canaries: [],
    adopted: [],
    fkLeafPath: ['project_id'],
  })
}

describe('secondary_fk_write: small-int FK ids reach the kernel proof', () => {
  it('a canonical small-int FK id passes the host pre-check and the kernel settles it (fail closed here)', () => {
    for (const id of [42, '42', 7]) {
      const r = plan(id)
      assert.ok('probe' in r, JSON.stringify(r))
      const input = r.kernelInput([], { kind: 'single_worker_transcript', reason: 'unit' })
      assert.equal(input.victimCanary, String(id))
      const verdict = evaluateTenancyCanary(input)
      assert.equal(verdict.confirmed, false, JSON.stringify(verdict))
      // The kernel's small-int leg ran: its own id-shape gate never refused the id.
      assert.notEqual(verdict.rejectedBy, 'baseline_id_invalid', JSON.stringify(verdict))
    }
  })

  it('non-canonical numeric and generic ids are still refused before the kernel (inconclusive)', () => {
    for (const [id, rule] of [
      ['042', 'numeric_id_ineligible'],
      ['abc', ''],
    ] as const) {
      const r = plan(id)
      assert.ok(!('probe' in r), JSON.stringify(r))
      assert.equal(r.reasonCode, 'fk_leaf_value_unanchored')
      assert.match(r.hint, /secondary_fk_id_ineligible/)
      assert.match(r.hint, new RegExp(rule))
      assert.doesNotMatch(r.hint, new RegExp(`\\b${id}\\b`))
    }
  })
})

type Files = Readonly<Record<string, readonly string[]>>
const phase = openPolicySyntaxPhase(process.cwd(), policySyntaxDeadlineAtMs())
after(() => phase.close())
const indexOf = (files: Files): GoCapabilityContext => ({
  linesOf: rel => files[rel] ?? null,
  declarationsOf: symbol =>
    Object.entries(files).flatMap(([file, lines]) =>
      lines.flatMap((l, i) => (l.startsWith(`func ${symbol}(`) ? [{ file, line: i + 1 }] : [])),
    ),
  syntax: phase.source,
  irOf: (rel, lines) => {
    const sf = syntaxFileOf(phase.source, rel, lines.join('\n'))
    return sf.kind === 'parsed' ? sf : null
  },
})

const ROUTER: readonly string[] = [
  'package api',
  'func Route() *mux.Router {',
  '\tr := mux.NewRouter()',
  '\tapi := r.PathPrefix("/api/project/{project_id}").Subrouter()',
  '\tapi.Use(projects.MustCan(db.CanManageProject))',
  '\tapi.Methods("PUT").HandlerFunc(projects.Update)',
  '\treturn r',
  '}',
]

/** `MustCan(p)` whose body declares `me` / `userPerms`, runs `pre`, denies on `required` lacking, then runs `post`. */
const factory = (pre: readonly string[], post: readonly string[] = []): string[] => [
  'package projects',
  'func MustCan(permissions db.Permission) mux.MiddlewareFunc {',
  '\treturn func(next http.Handler) http.Handler {',
  '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
  ...[
    'me := userOf(r)',
    'userPerms := permsOf(r)',
    ...pre,
    'if !me.Admin && userPerms&required != required {',
    '\thelpers.RecordDenied(r, names(required))',
    '\tw.WriteHeader(http.StatusForbidden)',
    '\treturn',
    '}',
    ...post,
    'next.ServeHTTP(w, r)',
  ].map(l => `\t\t\t${l}`),
  '\t\t})',
  '\t}',
  '}',
]
const READ_OVERRIDE = [
  'required := permissions',
  'if r.Method == "GET" || r.Method == "HEAD" {',
  '\trequired = db.CanReadProject',
  '}',
]
const hits = (
  factoryLines: readonly string[],
  method: string,
  router: readonly string[] = ROUTER,
): string[] => {
  const files: Files = { 'api/router.go': router, 'projects/mw.go': factoryLines }
  const anchor = router.findIndex(l => l.includes('Methods("PUT")')) + 1
  return goRouteCapabilityHits(
    indexOf(files),
    { rel: 'api/router.go', lines: router },
    anchor,
    method,
  ).flatMap(h => h.roles)
}
/** The same route function with a multi-line parameter header (`func Route(` ... `) *mux.Router {`). */
const routerWithHeader = (header: readonly string[], param = 'store'): string[] => [
  ROUTER[0]!,
  ...header,
  ...ROUTER.slice(2).map(l => l.replace('db.CanManageProject', `${param}.CanManageProject`)),
]

describe('Go capability middleware: aliased flag with a verb-guarded override', () => {
  it('guards non-overridden verbs with the factory flag', () => {
    for (const m of ['PUT', 'post', 'DELETE', 'PATCH'])
      assert.deepEqual(hits(factory(READ_OVERRIDE), m), ['canmanageproject'], m)
    assert.deepEqual(hits(factory(['required := permissions']), 'GET'), ['canmanageproject'])
  })

  it('fails closed for an overridden or unknown verb', () => {
    for (const m of ['GET', 'HEAD', 'get', ''])
      assert.deepEqual(hits(factory(READ_OVERRIDE), m), [], m)
  })

  it('fails closed on any other write, a non-literal override, an impure block or a late read', () => {
    const cases: Record<string, string[]> = {
      unguardedWrite: [...READ_OVERRIDE, 'required = 0'],
      compoundWrite: [
        'required := permissions',
        'if r.Method == "GET" {',
        '\trequired |= db.X',
        '}',
      ],
      conjunctiveOverride: [
        'required := permissions',
        'if r.Method == "GET" && ok {',
        '\trequired = db.CanReadProject',
        '}',
      ],
      variableOverride: ['required := permissions', 'if r.Method == m {', '\trequired = 0', '}'],
      mixedSubjects: [
        'required := permissions',
        'if r.Method == "GET" || r.Proto == "HEAD" {',
        '\trequired = db.CanReadProject',
        '}',
      ],
      impureBlock: [
        'required := permissions',
        'if r.Method == "GET" {',
        '\trequired = db.CanReadProject',
        '\tlog.Println(r)',
        '}',
      ],
      elseWrite: [
        'required := permissions',
        'if r.Method == "GET" {',
        '\trequired = db.CanReadProject',
        '} else {',
        '\trequired = 0',
        '}',
      ],
      derivedAlias: ['required := permissions | db.X'],
    }
    for (const [name, pre] of Object.entries(cases))
      assert.deepEqual(hits(factory(pre), 'PUT'), [], name)
    assert.deepEqual(hits(factory(READ_OVERRIDE, ['audit(required)']), 'PUT'), [], 'lateRead')
  })

  it('binds through a multi-line route-function header; its parameters stay local names', () => {
    const multi = ['func Route(', '\tstore db.Store,', '\tjwtSigner jwt.Signer,', ') *mux.Router {']
    assert.deepEqual(hits(factory(READ_OVERRIDE), 'PUT', routerWithHeader(multi, 'db')), [
      'canmanageproject',
    ])
    // A header parameter is a local value, never a package flag constant.
    assert.deepEqual(hits(factory(READ_OVERRIDE), 'PUT', routerWithHeader(multi, 'store')), [])
    // A closing `) {` line that ends no named callable header (a call's argument list) yields nothing.
    const notCallable = ['route := wrap(', '\tx,', ') {']
    assert.deepEqual(hits(factory(READ_OVERRIDE), 'PUT', routerWithHeader(notCallable, 'db')), [])
  })
})

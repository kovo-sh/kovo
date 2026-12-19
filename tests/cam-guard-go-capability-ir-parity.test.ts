/**
 * Go capability-flag middleware over the Go syntax IR (hermetic, <5s): the route statement's receiver `R.Use(F(pkg.Flag))`
 * binds the flag (the opaque role) only through the ONE in-repo factory whose deny `if` lacks the flag, through the
 * verifier (`goRouteCapabilityHits`, `RepoPolicyContext.irOf`) and the producer (`goCapabilityRouteGuards`) alike.
 *
 * Parity pins of the retired line-scanning check: principal-attribute bypasses (`!me.Admin`) admit, request-bound
 * bypasses (`!r.Form.Skip`) and literal exemptions naming the probed (or an unknown) verb (`r.Method != "GET"`) waive
 * the guard, and the aliased flag (`required := permissions`) with a `GET` / `HEAD` override guards every other verb.
 * Fail closed (0 FP): unguarded / logging / pass-through / `||` / bare-predicate / non-held-predicate factories, a
 * rebound receiver, a local or receiver flag root, a nested closure `Use`, and a non-Go file.
 */
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import {
  capabilitySourceIndexOf,
  goCapabilityRouteGuards,
  goRouteCapabilityHits,
  type GoCapabilityContext,
} from '../src/server/discovery/audit/cam-guard-go-capability.ts'
import type { RepoSourceFile } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
  syntaxFileOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'

const phase = openPolicySyntaxPhase(process.cwd(), policySyntaxDeadlineAtMs())
after(() => phase.close())

type Files = Readonly<Record<string, readonly string[]>>
const repoFiles = (files: Files): RepoSourceFile[] =>
  Object.entries(files).map(([rel, lines]) => ({
    rel,
    ext: rel.slice(rel.lastIndexOf('.')),
    text: lines.join('\n'),
  }))
const contextOf = (files: Files): GoCapabilityContext => ({
  ...capabilitySourceIndexOf(repoFiles(files)),
  syntax: phase.source,
  irOf: (rel, lines) => {
    const sf = syntaxFileOf(phase.source, rel, lines.join('\n'))
    return sf.kind === 'parsed' ? sf : null
  },
})

/** A middleware factory `name(param)` whose request closure runs `body` before `next.ServeHTTP(w, r)`. */
const factory = (name: string, body: readonly string[], param = 'perm'): string[] => [
  `func ${name}(${param} db.ProjectUserPermission) mux.MiddlewareFunc {`,
  '\treturn func(next http.Handler) http.Handler {',
  '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
  ...[...body, 'next.ServeHTTP(w, r)'].map(l => `\t\t\t${l}`),
  '\t\t})',
  '\t}',
  '}',
  '',
]
const deny = (
  cond: string,
  exit: readonly string[] = ['w.WriteHeader(403)', 'return'],
): string[] => [`if ${cond} {`, ...exit.map(l => `\t${l}`), '}']
const ROLE = 'myRole := roleOf(r)'

const MIDDLEWARE: readonly string[] = [
  'package projects',
  '',
  ...factory(
    'MustCan',
    [
      'me := userOf(r)',
      ROLE,
      ...deny('!me.Admin && r.Method != "GET" && r.Method != "HEAD" && !myRole.Can(permissions)'),
    ],
    'permissions',
  ),
  ...factory('RequireBit', deny('UserFrom(r).Perms&perm == 0')),
  ...factory('HeldBitElse', [
    'if UserFrom(r).Perms&perm != 0 {',
    '\tlog.Println(r)',
    '} else {',
    '\treturn',
    '}',
  ]),
  ...factory('WithLog', ['log.Println(perm)']),
  ...factory(
    'PassThenCheck',
    deny('UserFrom(r).Perms&perm == 0', ['next.ServeHTTP(w, r)', 'return']),
  ),
  ...factory('RequestBypass', [ROLE, ...deny('!r.Form.Skip && !myRole.Can(perm)')]),
  ...factory('EitherDenies', [ROLE, ...deny('!userOf(r).Admin || !myRole.Can(perm)')]),
  ...factory('ErrorOnly', [
    ROLE,
    ...deny('!myRole.Can(perm)', ['http.Error(w, "forbidden", 403)']),
  ]),
  ...factory('BarePredicate', deny('!Can(perm)')),
  ...factory('WeakPredicate', [ROLE, ...deny('!myRole.Lacks(perm)')]),
  ...factory('NextFirst', ['next.ServeHTTP(w, r)', ROLE, ...deny('!myRole.Can(perm)')]),
  ...factory(
    'ReadOverride',
    [
      'required := permissions',
      'if r.Method == "GET" || r.Method == "HEAD" {',
      '\trequired = db.CanReadProject',
      '}',
      'me := userOf(r)',
      'userPerms := permsOf(r)',
      ...deny('!me.Admin && userPerms&required != required'),
    ],
    'permissions',
  ),
  ...factory(
    'CompoundOverride',
    [
      'required := permissions',
      'if r.Method == "GET" {',
      '\trequired |= db.CanReadProject',
      '}',
      ...deny('permsOf(r)&required != required'),
    ],
    'permissions',
  ),
  ...factory(
    'LateRead',
    ['required := permissions', ...deny('permsOf(r)&required != required'), 'audit(required)'],
    'permissions',
  ),
]

const PERMS: readonly string[] = [
  'package db',
  '',
  'func (r ProjectUserRole) Can(permissions ProjectUserPermission) bool {',
  '\treturn (rolePermissions[r] & permissions) == permissions',
  '}',
  '',
  'func (r ProjectUserRole) Lacks(p ProjectUserPermission) bool {',
  '\treturn (rolePermissions[r] & p) == 0',
  '}',
]

/** One subrouter block per case: `<name>API.Use(<use>)` then the marked registration. */
const block = (name: string, use: string | null, extra: readonly string[] = []): string[] => [
  `\t${name}API := r.PathPrefix("/${name}").Subrouter()`,
  ...(use === null ? [] : [`\t${name}API.Use(${use})`]),
  ...extra.map(l => `\t${l}`),
  `\t${name}API.Methods("PUT").HandlerFunc(projects.Update${name}) // @${name}`,
]
const ROUTER: readonly string[] = [
  'package api',
  '',
  'func Route(store db.Store) *mux.Router {',
  '\tr := mux.NewRouter()',
  ...block('mustCan', 'projects.ProjectMiddleware, projects.MustCan(db.CanManageProject)'),
  ...block('bit', 'projects.RequireBit(db.CanUpdateProject)'),
  ...block('heldElse', 'projects.HeldBitElse(db.CanUpdateProject)'),
  ...block('unguarded', null),
  ...block('logging', 'projects.WithLog(db.CanManageProject)'),
  ...block('pass', 'projects.PassThenCheck(db.CanManageProject)'),
  ...block('reqBypass', 'projects.RequestBypass(db.CanManageProject)'),
  ...block('either', 'projects.EitherDenies(db.CanManageProject)'),
  ...block('errorOnly', 'projects.ErrorOnly(db.CanManageProject)'),
  ...block('bare', 'projects.BarePredicate(db.CanManageProject)'),
  ...block('weak', 'projects.WeakPredicate(db.CanManageProject)'),
  ...block('nextFirst', 'projects.NextFirst(db.CanManageProject)'),
  ...block('override', 'projects.ReadOverride(db.CanManageProject)'),
  ...block('compound', 'projects.CompoundOverride(db.CanManageProject)'),
  ...block('lateRead', 'projects.LateRead(db.CanManageProject)'),
  ...block('localRoot', 'projects.MustCan(store.CanManageProject)'),
  ...block('rebound', 'projects.MustCan(db.CanManageProject)', [
    'reboundAPI = r.PathPrefix("/other").Subrouter()',
  ]),
  ...block('nestedRebound', 'projects.MustCan(db.CanManageProject)', [
    'if store.Alt {',
    '\tnestedReboundAPI = r.PathPrefix("/alt").Subrouter()',
    '}',
  ]),
  ...block('closureUse', null, [
    'r.Route("/g", func(closureUseAPI chi.Router) {',
    '\tclosureUseAPI.Use(projects.MustCan(db.CanManageProject))',
    '})',
  ]),
  '\tr.With(projects.MustCan(db.CanManageProject)).Put("/inline", projects.Inline) // @inline',
  '\treturn r',
  '}',
  '',
]
const APP: readonly string[] = [
  'package api',
  '',
  'func (a *App) Route() *mux.Router {',
  '\tr := mux.NewRouter()',
  '\tr.Use(projects.MustCan(a.CanManageProject))',
  '\tr.Methods("PUT").HandlerFunc(projects.Update) // @receiverRoot',
  '\treturn r',
  '}',
]
const PY: readonly string[] = [
  'def route(r):',
  '    r.Use(MustCan(db.CanManageProject))',
  '    r.Put("/x", update)  # @python',
]

const FILES: Files = {
  'api/router.go': ROUTER,
  'api/app.go': APP,
  'api/router.py': PY,
  'projects/mw.go': MIDDLEWARE,
  'db/perms.go': PERMS,
}
const ctx = contextOf(FILES)
const hitsAt = (marker: string, method: string) => {
  const [rel, lines] = Object.entries(FILES).find(([, ls]) =>
    ls.some(l => l.endsWith(`@${marker}`)),
  )!
  const line = lines.findIndex(l => l.endsWith(`@${marker}`)) + 1
  return goRouteCapabilityHits(ctx, { rel, lines }, line, method)
}
const rolesAt = (marker: string, method = 'PUT'): string[] =>
  hitsAt(marker, method).flatMap(h => h.roles)

describe('Go capability middleware over the Go IR: verifier parity', () => {
  it('binds the factory flag through `!me.Admin` bypasses and non-matching verb exemptions', () => {
    for (const m of ['PUT', 'post', 'DELETE'])
      assert.deepEqual(rolesAt('mustCan', m), ['canmanageproject'], m)
    const [hit] = hitsAt('mustCan', 'PUT')
    const use = ROUTER.findIndex(l => l.includes('mustCanAPI.Use(')) + 1
    const guard = MIDDLEWARE.findIndex(l => l.includes('!myRole.Can(permissions)')) + 1
    assert.equal(hit?.line, use)
    assert.equal(hit?.symbol, 'Route')
    assert.equal(hit?.crossFile, true)
    assert.ok(hit?.pattern.endsWith(` -> projects/mw.go:${guard}`), hit?.pattern)
    assert.deepEqual(rolesAt('bit'), ['canupdateproject'])
    assert.deepEqual(rolesAt('inline'), ['canmanageproject'])
  })

  it('waives the guard for an exempted or unknown verb', () => {
    for (const m of ['GET', 'HEAD', 'get', '']) assert.deepEqual(rolesAt('mustCan', m), [], m)
  })

  it('aliased flag with a GET / HEAD override guards every other verb, fails closed otherwise', () => {
    for (const m of ['PUT', 'POST', 'delete'])
      assert.deepEqual(rolesAt('override', m), ['canmanageproject'], m)
    for (const m of ['GET', 'HEAD', '']) assert.deepEqual(rolesAt('override', m), [], m)
    assert.deepEqual(rolesAt('compound'), [], 'compound `|=` write')
    assert.deepEqual(rolesAt('lateRead'), [], 'alias read after the deny test')
  })

  it('rejects non-restrictive factories and detached / local / nested / non-Go flags (0 FP)', () => {
    for (const marker of [
      'heldElse',
      'unguarded',
      'logging',
      'pass',
      'reqBypass',
      'either',
      'errorOnly',
      'bare',
      'weak',
      'nextFirst',
      'localRoot',
      'rebound',
      'nestedRebound',
      'closureUse',
      'receiverRoot',
      'python',
    ])
      assert.deepEqual(rolesAt(marker), [], marker)
  })
})

describe('Go capability middleware over the Go IR: producer parity', () => {
  it('the producer binds exactly the verifier-verified registrations', () => {
    const files = repoFiles(FILES)
    const names = ['mustCan', 'bit', 'override', 'compound', 'reqBypass', 'unguarded']
    const units = names.map(n => ({
      name: `Update${n}`,
      lang: 'go',
      routeHint: `PUT /${n}`,
    }))
    const guards = goCapabilityRouteGuards(
      units,
      files,
      policySyntaxOf(phase.source),
      capabilitySourceIndexOf(files),
    )
    const bound = Object.fromEntries(
      units.map(u => [u.name, (guards.get(u) ?? []).flatMap(g => g.roles)]),
    )
    assert.deepEqual(bound, {
      UpdatemustCan: ['canmanageproject'],
      Updatebit: ['canupdateproject'],
      Updateoverride: ['canmanageproject'],
      Updatecompound: [],
      UpdatereqBypass: [],
      Updateunguarded: [],
    })
  })
})

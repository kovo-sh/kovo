/**
 * Host-extracted opaque capability tokens and router-file / handler-file splits (hermetic, <5s).
 *
 * Opaque capability tokens (Go `Use(F(pkg.Flag))`, gate `W(h, "perm")`) survive `whitebox_guard_premise` and
 * `sibling_handler_premise` resolution verbatim (compared by identity, never ranked), and a router-file guard attests a
 * handler-file sibling only through the model's own lead (`guardedSiblings`) + rule (`enclosingSymbol` at the guard
 * anchor) linkage. Fail closed: another resource, another token, an unlinked rule, directory proximity alone and
 * disagreeing opaque floors never resolve.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { camGuardAnchorPortOf } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import type {
  ExtractedRolePremise,
  MissingRoleGuardLead,
  PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { resolveVerifiedRolePremise } from '../src/server/discovery/audit/sibling-role-attestation.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Rule = PolicyModel['rules'][number]
const ROUTER = 'api/router.go'
const HANDLERS = 'lists/handlers.go'

const guard = (
  operationHint: string,
  requiredRoles: readonly string[],
  file: string,
  line: number,
  resource = 'lists',
): ExtractedRolePremise => ({
  kind: 'whitebox_guard_premise',
  resource,
  operationHint,
  requiredRoles,
  file,
  line,
  evidenceSummary: `middleware requires ${requiredRoles.join('|')}`,
})
const sibling = (requiredRoles: readonly string[], file = HANDLERS): ExtractedRolePremise => ({
  kind: 'sibling_handler_premise',
  resource: 'lists',
  operationHint: 'DELETE /api/lists/{list_id}',
  requiredRoles,
  file,
  line: 8,
  evidenceSummary: `siblings enforce ${requiredRoles.join('|')}; DeleteList enforces no role guard`,
})
const rule = (enclosingSymbol: string, routeHint: string, line: number): Rule => ({
  role: 'listsmanage',
  action: 'update',
  objectType: 'lists',
  scope: 'unknown',
  guardKind: 'middleware',
  file: ROUTER,
  line,
  enclosingSymbol,
  language: 'go',
  routeHint,
})
const lead = (
  p: ExtractedRolePremise,
  guardedSiblings: readonly string[],
): MissingRoleGuardLead => ({
  guardStrengthTier: 'none',
  id: 'rbac_fixture',
  language: 'go',
  resource: p.resource,
  file: p.file,
  line: p.line,
  enclosingSymbol: 'DeleteList',
  operationHint: p.operationHint,
  requiredRoles: p.requiredRoles,
  guardedSiblings,
  confidence: 'medium',
  reason: 'privileged_sibling_divergence',
  rolePremise: p,
})
const DELETE = 'DELETE /api/lists/3'

describe('opaque capability tokens survive role-premise attestation', () => {
  it('a white-box guard requiring only an opaque token resolves under that token', () => {
    for (const token of ['lists_manage', 'permrolesmanage']) {
      const hit = resolveVerifiedRolePremise(
        { rolePremises: [guard('PUT /api/lists/{list_id}', [token], ROUTER, 7)] },
        'PUT /api/lists/3',
      )
      assert.equal(hit?.kind, 'whitebox_guard_premise')
      assert.equal(hit?.requiredRole, token)
      assert.equal(`${hit?.file}:${hit?.line}`, `${ROUTER}:7`)
    }
  })

  it('a same-file sibling premise binds only a guard carrying the SAME opaque token', () => {
    const premise = sibling(['permrolesmanage'])
    const ok = resolveVerifiedRolePremise(
      {
        rolePremises: [
          guard('PUT /api/lists/{list_id}', ['permrolesmanage'], HANDLERS, 3),
          premise,
        ],
      },
      DELETE,
    )
    assert.equal(ok?.kind, 'sibling_handler_premise')
    assert.equal(ok?.requiredRole, 'permrolesmanage')
    const other = resolveVerifiedRolePremise(
      { rolePremises: [guard('PUT /api/lists/{list_id}', ['lists_manage'], HANDLERS, 3), premise] },
      DELETE,
    )
    assert.equal(other, undefined, 'a different opaque token never attests the premise')
    const ranked = resolveVerifiedRolePremise(
      { rolePremises: [guard('PUT /api/lists/{list_id}', ['admin'], HANDLERS, 3), premise] },
      DELETE,
    )
    assert.equal(ranked, undefined, 'an opaque token is never ordered against a canonical role')
  })

  it('an opaque floor never takes the admin-or-higher same-directory relaxation', () => {
    const near = 'lists/router.go'
    assert.equal(
      resolveVerifiedRolePremise(
        {
          rolePremises: [
            guard('PUT /api/lists/{list_id}', ['lists_manage'], near, 4),
            sibling(['lists_manage']),
          ],
        },
        DELETE,
      ),
      undefined,
    )
    const admin = resolveVerifiedRolePremise(
      { rolePremises: [guard('PUT /api/lists/{list_id}', ['admin'], near, 4), sibling(['admin'])] },
      DELETE,
    )
    assert.equal(
      admin?.requiredRole,
      'admin',
      'canonical admin floor keeps the directory relaxation',
    )
  })

  it('disagreeing opaque floors bound to one operation fail closed', () => {
    const key = 'PUT /api/lists/{list_id}'
    assert.equal(
      resolveVerifiedRolePremise(
        {
          rolePremises: [
            guard(key, ['lists_manage'], ROUTER, 7),
            guard(key, ['permrolesmanage'], ROUTER, 9),
          ],
        },
        'PUT /api/lists/3',
      ),
      undefined,
    )
  })
})

describe('router-file guards attest handler-file siblings by attested handler linkage', () => {
  const put = guard('PUT /api/lists/{list_id}', ['listsmanage'], ROUTER, 7)
  const premise = sibling(['listsmanage'])
  const putRule = rule('UpdateList', 'PUT /api/lists/{list_id}', 7)

  it('lead guardedSiblings + rule enclosingSymbol at the guard anchor link the split', () => {
    const hit = resolveVerifiedRolePremise(
      {
        rolePremises: [put, premise],
        rules: [putRule],
        missingGuardLeads: [lead(premise, ['UpdateList'])],
      },
      DELETE,
    )
    assert.equal(hit?.kind, 'sibling_handler_premise')
    assert.equal(hit?.requiredRole, 'listsmanage')
  })

  it('fails closed without the lead, on an unnamed handler, a foreign anchor or another resource', () => {
    const cases: readonly [string, Parameters<typeof resolveVerifiedRolePremise>[0]][] = [
      ['no lead', { rolePremises: [put, premise], rules: [putRule], missingGuardLeads: [] }],
      [
        'no rule',
        {
          rolePremises: [put, premise],
          rules: [],
          missingGuardLeads: [lead(premise, ['UpdateList'])],
        },
      ],
      [
        'rule names a handler the lead never attested',
        {
          rolePremises: [put, premise],
          rules: [putRule],
          missingGuardLeads: [lead(premise, ['RenameList'])],
        },
      ],
      [
        'rule at another anchor line',
        {
          rolePremises: [put, premise],
          rules: [rule('UpdateList', 'PUT /api/lists/{list_id}', 12)],
          missingGuardLeads: [lead(premise, ['UpdateList'])],
        },
      ],
      [
        'unrelated resource',
        {
          rolePremises: [
            guard('PUT /api/boards/{board_id}', ['listsmanage'], ROUTER, 7, 'boards'),
            premise,
          ],
          rules: [rule('UpdateList', 'PUT /api/boards/{board_id}', 7)],
          missingGuardLeads: [lead(premise, ['UpdateList'])],
        },
      ],
    ]
    for (const [label, model] of cases)
      assert.equal(resolveVerifiedRolePremise(model, DELETE), undefined, label)
  })

  it('a dir-scoped (TS router directory) sibling group never links a guard from another file', () => {
    const tsPremise = sibling(['listsmanage'], 'src/lists-router/delete.ts')
    const tsLead = { ...lead(tsPremise, ['UpdateList']), language: 'typescript' as const }
    const model = { rolePremises: [put, tsPremise], rules: [putRule], missingGuardLeads: [tsLead] }
    assert.equal(resolveVerifiedRolePremise(model, DELETE), undefined)
  })
})

describe('Go router-file capability guard resolves a handler-file sibling end to end', () => {
  const factory = [
    'func MustCan(p db.Permission) func(http.Handler) http.Handler {',
    '\treturn func(next http.Handler) http.Handler {',
    '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
    '\t\t\trole := roleOf(r)',
    '\t\t\tif !role.Can(p) {',
    '\t\t\t\thttp.Error(w, "forbidden", http.StatusForbidden)',
    '\t\t\t\treturn',
    '\t\t\t}',
    '\t\t\tnext.ServeHTTP(w, r)',
    '\t\t})',
    '\t}',
    '}',
  ]
  const handlers = (pkg: string, names: readonly string[]): string[] => [
    `package ${pkg}`,
    ...names.flatMap(h => [
      `func ${h}(w http.ResponseWriter, r *http.Request) {`,
      '\tstore.Write(mux.Vars(r))',
      '}',
    ]),
  ]
  const files: Readonly<Record<string, readonly string[]>> = {
    [ROUTER]: [
      'package api',
      'func Route() *mux.Router {',
      '\tr := mux.NewRouter()',
      '\tlistAPI := r.PathPrefix("/api/lists/{list_id}").Subrouter()',
      '\tlistAdminAPI := listAPI.PathPrefix("").Subrouter()',
      '\tlistAdminAPI.Use(lists.MustCan(db.ListsManage))',
      '\tlistAdminAPI.Methods("PUT").HandlerFunc(lists.UpdateList)',
      '\tlistAdminAPI.Path("/items/{item_id}").Methods("DELETE").HandlerFunc(lists.RemoveListItem)',
      '\tlistAPI.Methods("DELETE").HandlerFunc(lists.DeleteList)',
      '\tboardAPI := r.PathPrefix("/api/boards/{board_id}").Subrouter()',
      '\tboardAPI.Methods("DELETE").HandlerFunc(boards.DeleteBoard)',
      '\treturn r',
      '}',
    ],
    'lists/middleware.go': ['package lists', ...factory],
    'db/role.go': [
      'package db',
      'func (r Role) Can(p Permission) bool {',
      '\treturn (rolePermissions[r] & p) == p',
      '}',
    ],
    [HANDLERS]: handlers('lists', ['UpdateList', 'RemoveListItem', 'DeleteList']),
    'boards/handlers.go': handlers('boards', ['DeleteBoard']),
  }
  const root = mkdtempSync(join(tmpdir(), 'kovo-opaque-capability-'))
  after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  const port = camGuardAnchorPortOf(root, () => undefined)
  assert.equal(port.kind, 'mounted')
  const resolve = (operationKey: string) =>
    port.kind === 'mounted' ? port.resolve({ operationKey }) : undefined

  it('the opaque white-box guard and the attested handler-file sibling both verify', () => {
    const own = resolve('PUT /api/lists/3')
    assert.equal(own?.kind, 'resolved', JSON.stringify(own))
    assert.equal(own?.kind === 'resolved' && own.verdict.requiredRole, 'listsmanage')
    const sib = resolve(DELETE)
    assert.equal(sib?.kind, 'resolved', JSON.stringify(sib))
    if (sib?.kind !== 'resolved') return
    assert.match(sib.anchor, /^api\/router\.go:\d+$/)
    assert.equal(sib.verdict.requiredRole, 'listsmanage')
    assert.equal(sib.verdict.premise.operationKey, DELETE)
  })

  it('an unrelated resource in the same router stays unattested', () => {
    const board = resolve('DELETE /api/boards/3')
    assert.deepEqual(board, { kind: 'unresolved', reason: 'no_verified_route_guard' })
  })
})

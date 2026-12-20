/**
 * Go capability guards bind through the ONE resolved Go route table (hermetic, <5s): gorilla/mux subrouter
 * registrations without a literal path argument (`adminAPI.Methods("PUT").HandlerFunc(h)`,
 * `adminAPI.Path("/x").Methods("DELETE").HandlerFunc(h)`) yield a `whitebox_guard_premise` at the statement and the
 * guard-anchor verifier verifies that exact anchor against the table's joined `METHOD /path`. Fail closed: a method or
 * path mismatch, an unguarded subrouter and a pass-through factory never verify.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type Files = Readonly<Record<string, readonly string[]>>
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-go-capability-routes-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}

const factory = (name: string, body: readonly string[]): string[] => [
  `func ${name}(p db.Permission) func(http.Handler) http.Handler {`,
  '\treturn func(next http.Handler) http.Handler {',
  '\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {',
  '\t\t\trole := roleOf(r)',
  ...body.map(l => `\t\t\t${l}`),
  '\t\t\tnext.ServeHTTP(w, r)',
  '\t\t})',
  '\t}',
  '}',
]
const ROUTER = 'api/router.go'
const GO: Files = {
  [ROUTER]: [
    'package api',
    'func Route() *mux.Router {',
    '\tr := mux.NewRouter()',
    '\tprojectAPI := r.PathPrefix("/api/project/{project_id}").Subrouter()',
    '\tprojectAdminAPI := projectAPI.PathPrefix("").Subrouter()',
    '\tprojectAdminAPI.Use(projects.MustCan(db.CanManageProject))',
    '\tprojectAdminAPI.Methods("PUT").HandlerFunc(projects.UpdateProject) // @put',
    '\tprojectAdminAPI.Path("/keys/{key_id}").Methods("DELETE").HandlerFunc(projects.RemoveKey) // @delete',
    '\topenAPI := r.PathPrefix("/api/open/{open_id}").Subrouter()',
    '\topenAPI.Methods("PUT").HandlerFunc(projects.UpdateOpen) // @unguarded',
    '\tlogAPI := r.PathPrefix("/api/log/{log_id}").Subrouter()',
    '\tlogAPI.Use(projects.MustLog(db.CanManageProject))',
    '\tlogAPI.Methods("PUT").HandlerFunc(projects.UpdateLog) // @log-factory',
    '\treturn r',
    '}',
  ],
  'projects/middleware.go': [
    'package projects',
    ...factory('MustCan', [
      'if !role.Can(p) {',
      '\thttp.Error(w, "forbidden", http.StatusForbidden)',
      '\treturn',
      '}',
    ]),
    ...factory('MustLog', ['log.Println(role, p)']),
  ],
  'db/role.go': [
    'package db',
    'func (r Role) Can(p Permission) bool {',
    '\treturn (rolePermissions[r] & p) == p',
    '}',
  ],
  'projects/handlers.go': [
    'package projects',
    ...['UpdateProject', 'RemoveKey', 'UpdateOpen', 'UpdateLog'].flatMap(h => [
      `func ${h}(w http.ResponseWriter, r *http.Request) {`,
      '\tstore.Write(mux.Vars(r))',
      '}',
    ]),
  ],
}
const lineOf = (marker: string): number => GO[ROUTER]!.findIndex(l => l.includes(marker)) + 1

describe('Go capability guards bind through the resolved Go route table', () => {
  const root = repoOf(GO)

  it('producer: gorilla/mux subrouter registrations without a path argument yield anchored premises', () => {
    const model = extractPolicyModel({ repoRoot: root, env: {} })
    const premises = model.rolePremises
      .filter(p => p.kind === 'whitebox_guard_premise')
      .map(p => `${p.operationHint} ${p.requiredRoles.join('|')} @${p.file}:${p.line}`)
      .sort()
    assert.deepEqual(premises, [
      `DELETE /api/project/{project_id}/keys/{key_id} canmanageproject @${ROUTER}:${lineOf('@delete')}`,
      `PUT /api/project/{project_id} canmanageproject @${ROUTER}:${lineOf('@put')}`,
    ])
  })
})

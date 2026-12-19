/**
 * Go route-table guard intersection over gorilla/mux registrations: a handler's `middleware` guard holds only when
 * EVERY registration of that handler carries the role. A registration the mux builder cannot resolve (a non-literal
 * `PathPrefix(var)` or `Methods(verbVar)`) is still a live registration of the handler, so it must not be silently
 * dropped from the intersection and let a guarded sibling registration's middleware stand for the handler.
 * Clean twins: an admin-only registration keeps the guard; a resolvable unguarded sibling strips it.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import type { RepoSourceFile } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  applyGoRouteTable,
  type GoUnitShape,
} from '../src/server/discovery/audit/policy-go-routes.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  policySyntaxOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'

const phase = openPolicySyntaxPhase('/', policySyntaxDeadlineAtMs())
after(() => phase.close())
const syntaxOf = policySyntaxOf(phase.source)

const ROLES_OF = (ids: readonly string[]): string[] =>
  ids.some(i => /^Admin/.test(i)) ? ['admin'] : []
const LOWER_ROLE = (): boolean => false

const HANDLERS: RepoSourceFile = {
  rel: 'api/users/handlers.go',
  ext: '.go',
  text: [`package users`, `func DeleteUser(w http.ResponseWriter, r *http.Request) {}`].join('\n'),
}

/** Bind the `DeleteUser` unit against a router whose second registration is `second` (or none). */
const guardRolesOf = (second: string | null): string[][] => {
  const router: RepoSourceFile = {
    rel: 'api/router.go',
    ext: '.go',
    text: [
      `package api`,
      `func Route(r *mux.Router, apiBase string, verb string) {`,
      `\tadm := r.PathPrefix("/admin").Subrouter()`,
      `\tadm.Use(AdminOnly)`,
      `\tadm.HandleFunc("/users/{id}", users.DeleteUser).Methods("DELETE")`,
      ...(second === null ? [] : [second]),
      `}`,
    ].join('\n'),
  }
  const unit: GoUnitShape = {
    name: 'DeleteUser',
    lang: 'go',
    file: HANDLERS.rel,
    start: 2,
    handlerLike: false,
    guards: [],
  }
  const bound = applyGoRouteTable([unit], [router, HANDLERS], syntaxOf, ROLES_OF, LOWER_ROLE)
  assert.equal(bound.size, 1, 'DeleteUser binds through its admin registration')
  return unit.guards.map(g => [...g.roles])
}

test('clean twin: a handler registered only on the admin subrouter keeps the admin middleware guard', () => {
  assert.deepEqual(guardRolesOf(null), [['admin']])
})

test('clean twin: a resolvable unguarded sibling registration strips the admin middleware guard', () => {
  const second = `\tr.PathPrefix("/v2").Subrouter().HandleFunc("/users/{id}", users.DeleteUser).Methods("DELETE")`
  assert.deepEqual(guardRolesOf(second), [])
})

test('unguarded registration under a non-literal PathPrefix(var) does not inherit the admin sibling guard', () => {
  const second = `\tr.PathPrefix(apiBase).Subrouter().HandleFunc("/users/{id}", users.DeleteUser).Methods("DELETE")`
  assert.deepEqual(
    guardRolesOf(second),
    [],
    'unresolved-prefix registration was dropped; DeleteUser inherited [admin] from its guarded sibling',
  )
})

test('unguarded registration with a non-literal Methods(verbVar) does not inherit the admin sibling guard', () => {
  const second = `\tr.HandleFunc("/v2/users/{id}", users.DeleteUser).Methods(verb)`
  assert.deepEqual(
    guardRolesOf(second),
    [],
    'unresolved-verb registration was dropped; DeleteUser inherited [admin] from its guarded sibling',
  )
})

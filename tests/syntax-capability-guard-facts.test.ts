/**
 * Single-deny-exit capability guard facts (C61 IR) and their verified route -> handler bindings in the policy model:
 * polyglot opaque tokens (Go middleware `pm("lists_manage")`, Python `@has_perm`, Spring `@PreAuthorize`, TS boolean
 * accessors) confer a capability guard ONLY when the guard is one predicate denying before handler entry; an extra
 * ownership / workflow-state branch (or a compound declarative expression) refuses the fact (negative controls).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, before } from 'node:test'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { policySyntaxDeadlineAtMs } from '../src/server/discovery/audit/policy-syntax-phase.ts'
import {
  guardDefinitionShape,
  functionDeclsNamed,
  provesCapability,
  type CapabilityGuardShape,
} from '../src/server/discovery/syntax/capability-guard-facts.ts'
import {
  createPolyglotSyntaxIndex,
  type PolyglotSyntaxIndex,
} from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'

let syntaxIndex: PolyglotSyntaxIndex | null = null
before(() => {
  syntaxIndex = createPolyglotSyntaxIndex(
    createPolyglotLowerFn({ deadlineAtMs: policySyntaxDeadlineAtMs() }),
  )
})
after(async () => {
  syntaxIndex?.dispose()
  syntaxIndex = null
  await closePolyglotParseClient()
})
const index = (): PolyglotSyntaxIndex => {
  if (syntaxIndex === null) throw new Error('shared polyglot syntax index is not open')
  return syntaxIndex
}

const GO_OK = `package api

import (
	"net/http"

	"github.com/go-chi/chi/v5"
)

func pm(perm string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !userFrom(r).Has(perm) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func Routes(r chi.Router) {
	r.Route("/lists", func(r chi.Router) {
		r.Use(pm("lists_manage"))
		r.Post("/", createList)
		r.Delete("/{id}", deleteList)
	})
	r.Get("/items", listItems)
}

func createList(w http.ResponseWriter, r *http.Request) {}
func deleteList(w http.ResponseWriter, r *http.Request) {}
func listItems(w http.ResponseWriter, r *http.Request) {}
`
const GO_EXTRA = GO_OK.replace(
  `			next.ServeHTTP(w, r)`,
  `			if r.URL.Query().Get("owner") != userFrom(r).ID {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)`,
)
const PY_OK = `from functools import wraps


def has_perm(perm):
    def deco(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not current_user.can(perm):
                raise PermissionDenied()
            return f(*args, **kwargs)
        return wrapper
    return deco


@app.post("/lists")
@has_perm("lists_manage")
def create_list():
    return "ok"


@app.get("/items")
def list_items():
    return "ok"
`
const PY_EXTRA = PY_OK.replace(
  `                raise PermissionDenied()
`,
  `                raise PermissionDenied()
            if current_list().state == "archived":
                raise PermissionDenied()
`,
)
const JAVA_OK = `package com.acme.web;
@RestController
@RequestMapping("/api/lists")
public class ListController {
    @PostMapping("/{id}/archive")
    @PreAuthorize("hasAuthority('lists_manage')")
    public void archive(@PathVariable Long id) {
        service.archive(id);
    }
    @GetMapping("/{id}")
    public void show(@PathVariable Long id) {
        service.show(id);
    }
}
`
const JAVA_EXTRA = JAVA_OK.replace(
  `hasAuthority('lists_manage')`,
  `hasAuthority('lists_manage') and #id == principal.id`,
)
const TS_USER = `export class User {
  constructor(private readonly perms: Set<string>) {}
  get canManageLists(): boolean {
    return this.perms.has('lists_manage')
  }
}
`
const TS_ROUTE = `import { auth } from '@/lib/auth'
export async function POST(req: Request) {
  if (!(await auth()).canManageLists) {
    return new Response(null, { status: 403 })
  }
  return Response.json({ ok: true })
}
`
const TS_USER_EXTRA = TS_USER.replace(
  `    return this.perms.has('lists_manage')`,
  `    if (this.locked) return false
    return this.perms.has('lists_manage')`,
)

/** Shape of the one guard definition named `name` in `text` (lowered through the real grammar worker). */
function shapeOf(
  rel: string,
  text: string,
  name: string,
): CapabilityGuardShape & { tokenParam: number | null } {
  const sf = index().syntaxOf({ rel, realpath: `/capability-fixture/${rel}`, text })
  assert.equal(sf.kind, 'parsed')
  if (sf.kind !== 'parsed') throw new Error('unreachable')
  const [d] = functionDeclsNamed(sf, name)
  assert.ok(d?.body)
  const a = guardDefinitionShape(d.params, d.body!, () => false, text)
  return { ...a.shape, tokenParam: a.tokenParam }
}
const ALL_TRUE = {
  dominatesHandlerEntry: true,
  pureSinglePredicate: true,
  requestInputFree: true,
  extraStateBranchFree: true,
  alwaysDeniesWithoutContinuation: true,
}

function modelOf(files: Readonly<Record<string, string>>): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-capability-guard-'))
  try {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
    }
    return extractPolicyModel({
      repoRoot: root,
      env: {},
      syntax: { kind: 'syntax_index', host: index(), repoRoot: root },
    })
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}
const premises = (m: PolicyModel): string[] =>
  m.rolePremises.map(p => `${p.operationHint} <- ${p.requiredRoles.join('|')}`).sort()

test('Go middleware factory and Python decorator factory prove all five premises on the token parameter', () => {
  assert.deepEqual(shapeOf('internal/api/routes.go', GO_OK, 'pm'), { ...ALL_TRUE, tokenParam: 0 })
  assert.deepEqual(shapeOf('app/views.py', PY_OK, 'has_perm'), { ...ALL_TRUE, tokenParam: 0 })
})

test('negative controls: an extra ownership / workflow-state branch refuses the fact', () => {
  const go = shapeOf('internal/api/routes.go', GO_EXTRA, 'pm')
  assert.equal(go.extraStateBranchFree, false)
  assert.equal(provesCapability(go), false)
  const py = shapeOf('app/views.py', PY_EXTRA, 'has_perm')
  assert.equal(py.extraStateBranchFree, false)
  assert.equal(provesCapability(py), false)
  const compound = PY_OK.replace(
    'if not current_user.can(perm):',
    'if not current_user.can(perm) or locked():',
  )
  const c = shapeOf('app/compound.py', compound, 'has_perm')
  assert.equal(c.pureSinglePredicate, false)
  const keyed = PY_OK.replace('current_user.can(perm)', 'request.args.get("owner")')
  assert.equal(shapeOf('app/keyed.py', keyed, 'has_perm').requestInputFree, false)
  const late = PY_OK.replace(
    '            if not current_user.can(perm):\n                raise PermissionDenied()\n            return f(*args, **kwargs)',
    '            out = f(*args, **kwargs)\n            if not current_user.can(perm):\n                raise PermissionDenied()\n            return out',
  )
  assert.equal(shapeOf('app/late.py', late, 'has_perm').dominatesHandlerEntry, false)
  const soft = PY_OK.replace('raise PermissionDenied()', 'log_denied()')
  assert.equal(shapeOf('app/soft.py', soft, 'has_perm').alwaysDeniesWithoutContinuation, false)
})

test('Go Use(pm("lists_manage")) binds the opaque token to every route of the group, never a sibling', () => {
  assert.deepEqual(premises(modelOf({ 'internal/api/routes.go': GO_OK })), [
    'DELETE /lists/{id} <- lists_manage',
    'POST /lists <- lists_manage',
  ])
  assert.deepEqual(premises(modelOf({ 'internal/api/routes.go': GO_EXTRA })), [])
})

test('Python @has_perm and Java @PreAuthorize bind their opaque token to the decorated route only', () => {
  assert.deepEqual(premises(modelOf({ 'app/views.py': PY_OK })), ['POST /lists <- lists_manage'])
  assert.deepEqual(premises(modelOf({ 'app/views.py': PY_EXTRA })), [])
  const java = 'src/main/java/com/acme/web/ListController.java'
  assert.deepEqual(premises(modelOf({ [java]: JAVA_OK })), [
    'POST /api/lists/{id}/archive <- lists_manage',
  ])
  assert.deepEqual(premises(modelOf({ [java]: JAVA_EXTRA })), [])
  // A Spring role predicate names a role (vocabulary-owned, member-level here), never an opaque capability.
  const role = JAVA_OK.replace("hasAuthority('lists_manage')", "hasRole('USER')")
  assert.deepEqual(premises(modelOf({ [java]: role })), [])
})

test('TS handler entry reading a single-literal boolean accessor binds that literal as the opaque token', () => {
  const route = 'app/api/lists/route.ts'
  assert.deepEqual(premises(modelOf({ 'src/lib/user.ts': TS_USER, [route]: TS_ROUTE })), [
    'POST /api/lists <- lists_manage',
  ])
  assert.deepEqual(premises(modelOf({ 'src/lib/user.ts': TS_USER_EXTRA, [route]: TS_ROUTE })), [])
  // A flag / constant accessor names no capability (fail closed).
  const flag = TS_USER.replace("this.perms.has('lists_manage')", 'this.flags.enabled')
  assert.deepEqual(premises(modelOf({ 'src/lib/user.ts': flag, [route]: TS_ROUTE })), [])
})

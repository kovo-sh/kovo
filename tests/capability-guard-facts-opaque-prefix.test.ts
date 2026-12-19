/**
 * Capability guard definitions fail closed on unlowered regions (QA d3b9c4fcf Ask 3): an `Opaque` statement (a Go
 * `switch`, a Python `match`) before or around the deny `if` may invoke the continuation first or branch on extra
 * state, so `guardDefinitionShape` proves no premise and binds no token. Recall twins: the same unlowered statement
 * strictly after the deny test, and the clean guard, still prove all five premises.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test, { after, before } from 'node:test'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { policySyntaxDeadlineAtMs } from '../src/server/discovery/audit/policy-syntax-phase.ts'
import {
  capabilityTokenParam,
  functionDeclsNamed,
  guardDefinitionShape,
  provesCapability,
} from '../src/server/discovery/syntax/capability-guard-facts.ts'
import {
  createPolyglotSyntaxIndex,
  type PolyglotSyntaxIndex,
} from '../src/server/discovery/syntax/index.ts'
import {
  closePolyglotParseClient,
  createPolyglotLowerFn,
} from '../src/server/discovery/syntax/polyglot-client.ts'
import type { ParsedSyntaxFile } from '../src/server/discovery/syntax/polyglot-ir.ts'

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

function parsed(rel: string, text: string): ParsedSyntaxFile {
  if (syntaxIndex === null) throw new Error('shared polyglot syntax index is not open')
  const sf = syntaxIndex.syntaxOf({ rel, realpath: `/capability-opaque-fixture/${rel}`, text })
  if (sf.kind !== 'parsed') throw new Error(`fixture ${rel} did not parse: ${sf.kind}`)
  return sf
}
function assess(rel: string, text: string, name: string) {
  const [d] = functionDeclsNamed(parsed(rel, text), name)
  if (d?.body === null || d === undefined) throw new Error(`no ${name} definition in ${rel}`)
  const a = guardDefinitionShape(d.params, d.body, () => false, text)
  return {
    ...a,
    proves: provesCapability(a.shape),
    slot: capabilityTokenParam([{ decl: d, text }], () => false),
  }
}
const NONE = {
  dominatesHandlerEntry: false,
  pureSinglePredicate: false,
  requestInputFree: false,
  extraStateBranchFree: false,
  alwaysDeniesWithoutContinuation: false,
}

const GO_CLEAN = `package api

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
	})
}

func createList(w http.ResponseWriter, r *http.Request) {}
`
const DENY_IF = `			if !userFrom(r).Has(perm) {`
/** bh-proof-d3b9c4fcf-14 shape: an unlowered `switch` before the deny test reaches the continuation first. */
const GO_OPAQUE_PREFIX = GO_CLEAN.replace(
  DENY_IF,
  `			switch r.Method {
			case http.MethodPost:
				next.ServeHTTP(w, r)
				return
			}
${DENY_IF}`,
)
const GO_OPAQUE_PREFIX_BENIGN = GO_CLEAN.replace(
  DENY_IF,
  `			switch r.Method {
			case http.MethodOptions:
				w.WriteHeader(http.StatusNoContent)
			}
${DENY_IF}`,
)
const GO_OPAQUE_AFTER = GO_CLEAN.replace(
  `			next.ServeHTTP(w, r)
		})`,
  `			switch r.Method {
			case http.MethodPost:
				w.Header().Set("X-Seen", "1")
			}
			next.ServeHTTP(w, r)
		})`,
)
const GO_OPAQUE_FACTORY = GO_CLEAN.replace(
  `	return func(next http.Handler) http.Handler {`,
  `	switch perm {
	case "":
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {`,
)

const PY_CLEAN = `from functools import wraps


def has_perm(perm):
    def deco(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if not current_user.can(perm):
                raise PermissionDenied()
            return f(*args, **kwargs)
        return wrapper
    return deco
`
const PY_DENY_IF = `            if not current_user.can(perm):`
const PY_OPAQUE_PREFIX = PY_CLEAN.replace(
  PY_DENY_IF,
  `            match request.method:
                case "POST":
                    return f(*args, **kwargs)
${PY_DENY_IF}`,
)
const PY_OPAQUE_AFTER = PY_CLEAN.replace(
  `            return f(*args, **kwargs)`,
  `            match request.method:
                case "POST":
                    audit()
            return f(*args, **kwargs)`,
)

test('fixtures lower the inserted switch / match to an unlowered (opaque) statement', () => {
  for (const [rel, text] of [
    ['internal/api/routes.go', GO_OPAQUE_PREFIX],
    ['app/views.py', PY_OPAQUE_PREFIX],
  ] as const) {
    const [d] = functionDeclsNamed(parsed(rel, text), rel.endsWith('.go') ? 'pm' : 'has_perm')
    assert.ok(
      JSON.stringify(d?.body).includes('"kind":"opaque"'),
      `${rel} carries an opaque statement`,
    )
  }
})

test('bh-proof-d3b9c4fcf-14: an opaque prefix before the deny if fails closed (no premise, no token)', () => {
  for (const text of [GO_OPAQUE_PREFIX, GO_OPAQUE_PREFIX_BENIGN, GO_OPAQUE_FACTORY]) {
    const a = assess('internal/api/routes.go', text, 'pm')
    assert.deepEqual(a.shape, NONE)
    assert.equal(a.tokenParam, null)
    assert.equal(a.proves, false)
    assert.equal(a.slot, null)
  }
  const py = assess('app/views.py', PY_OPAQUE_PREFIX, 'has_perm')
  assert.deepEqual(py.shape, NONE)
  assert.equal(py.slot, null)
})

test('recall twins: clean guards and an opaque statement strictly after the deny if still prove', () => {
  for (const text of [GO_CLEAN, GO_OPAQUE_AFTER]) {
    const a = assess('internal/api/routes.go', text, 'pm')
    assert.equal(a.proves, true, JSON.stringify(a.shape))
    assert.equal(a.slot, 0)
  }
  for (const text of [PY_CLEAN, PY_OPAQUE_AFTER]) {
    const a = assess('app/views.py', text, 'has_perm')
    assert.equal(a.proves, true, JSON.stringify(a.shape))
    assert.equal(a.slot, 0)
  }
})

test('policy model binds no capability premise through an opaque-prefix guard; the after-twin still binds', () => {
  const premises = (text: string): string[] => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-capability-opaque-'))
    try {
      const rel = 'internal/api/routes.go'
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), text, 'utf8')
      if (syntaxIndex === null) throw new Error('shared polyglot syntax index is not open')
      const m = extractPolicyModel({
        repoRoot: root,
        env: {},
        syntax: { kind: 'syntax_index', host: syntaxIndex, repoRoot: root },
      })
      return m.rolePremises.map(p => `${p.operationHint} <- ${p.requiredRoles.join('|')}`).sort()
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
  assert.deepEqual(premises(GO_OPAQUE_PREFIX), [])
  assert.deepEqual(premises(GO_OPAQUE_AFTER), ['POST /lists <- lists_manage'])
  assert.deepEqual(premises(GO_CLEAN), ['POST /lists <- lists_manage'])
})

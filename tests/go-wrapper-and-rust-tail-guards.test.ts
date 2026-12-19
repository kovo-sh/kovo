/**
 * Go route-wrapper flag gates and Rust tail-expression guards on the polyglot syntax IR (hermetic, <5s):
 *   - `goWrapperGates`: a permission wrapper that records its decision in a flag (`for _, perm = range perms { if _, ok
 *     := u.PermissionsMap[perm]; ok { has = true } }; if !has { return 403 }`) gates through implicit flow, while a flag
 *     set under a test that never reads the wrapper's values, or a flag that never reaches a deny exit, gates nothing;
 *     end to end, a `var ( pm = a.auth.Perm )` route wrapper `pm(h, auth.PermX)` host-verifies, its non-denying twin and
 *     an unwrapped handler stay unverified;
 *   - `rustIrGuards`: an arm whose final expression is an unterminated `Err(..)` denies when its `if` / `match` is the
 *     function's tail value (`if !v.local_user.admin { Err(E::NotAnAdmin.into()) } else { Ok(()) }`, the positive
 *     `if v.admin { Ok(()) } else { Err(..) }` twin), never when the value is discarded (`Err(..);`, a block / `if` /
 *     `match` closed by `;`, a `let` binding, a closure body) or the positive test heads an `else if` arm; end to end,
 *     `check_site_access(&view)?;` inherits the tail-`Err` helper's role while a discarded-`Err` helper confers none.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'

import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import type { RepoSourceFile } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import { ifStatements } from '../src/server/discovery/audit/policy-model-extractor-helpers.ts'
import { goWrapperGates } from '../src/server/discovery/audit/policy-go-wrapper-guard.ts'
import {
  rustIrGuards,
  type RustGuardTools,
} from '../src/server/discovery/audit/policy-rust-guards.ts'
import { lowerSyntaxTree, type SyntaxCursor } from '../src/server/discovery/syntax/lower.ts'
import type { Expr, ParsedSyntaxFile } from '../src/server/discovery/syntax/polyglot-ir.ts'
import { GO_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/go.ts'
import { RUST_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/rust.ts'

// ---- direct IR reads over the pinned grammars (createRequire keeps typecheck independent of node_modules) ---------

interface TsTree {
  walk(): SyntaxCursor & { delete(): void }
  delete(): void
}
interface TsParser {
  setLanguage(language: unknown): void
  parse(source: string): TsTree | null
}
interface TsModule {
  Parser: { init(opts: { locateFile: () => string }): Promise<void>; new (): TsParser }
  Language: { load(wasm: Uint8Array): Promise<unknown> }
}
const require = createRequire(import.meta.url)
const PKG = '@vscode/tree-sitter-wasm'
const parsers: { go?: TsParser; rust?: TsParser } = {}

before(async () => {
  const { Parser, Language } = ((await import(PKG)) as { default: TsModule }).default
  await Parser.init({ locateFile: () => require.resolve(`${PKG}/wasm/tree-sitter.wasm`) })
  for (const lang of ['go', 'rust'] as const) {
    const grammar = await Language.load(
      readFileSync(require.resolve(`${PKG}/wasm/tree-sitter-${lang}.wasm`)),
    )
    const parser = new Parser()
    parser.setLanguage(grammar)
    parsers[lang] = parser
  }
})

function lower(lang: 'go' | 'rust', rel: string, text: string): ParsedSyntaxFile {
  const parser = parsers[lang]
  assert.ok(parser, `${lang} tree-sitter runtime not initialized`)
  const tree = parser.parse(text)
  assert.ok(tree, `${lang} parse returned no tree`)
  const cursor = tree.walk()
  try {
    const key = { realpath: `/fixture/${rel}`, byteLength: text.length, sha256: '0'.repeat(64) }
    const spec = lang === 'go' ? GO_SYNTAX_SPEC : RUST_SYNTAX_SPEC
    const parsed = { kind: 'tagged', text } as const
    const { file } = lowerSyntaxTree(cursor, { spec, rel, key, parsed })
    assert.equal(file.kind, 'parsed', JSON.stringify(file))
    return file as ParsedSyntaxFile
  } finally {
    cursor.delete()
    tree.delete()
  }
}

// ---- Go: implicit-flow permission flags ---------------------------------------------------------------------------

/** One `auth` package method `(o *Auth) <name>(next, perms...)` returning a handler literal with `body`. */
const goPermWrapper = (name: string, body: readonly string[]): string[] => [
  `func (o *Auth) ${name}(next echo.HandlerFunc, perms ...string) echo.HandlerFunc {`,
  '\treturn func(c echo.Context) error {',
  '\t\tu, found := c.Get("user").(User)',
  '\t\tif !found {',
  '\t\t\treturn echo.NewHTTPError(http.StatusForbidden, "invalid session")',
  '\t\t}',
  ...body.map(l => `\t\t${l}`),
  '\t}',
  '}',
]
const FLAG_LOOP = [
  'var (',
  '\thas  = false',
  '\tperm = ""',
  ')',
  'for _, perm = range perms {',
  '\tif _, ok := u.PermissionsMap[perm]; ok {',
  '\t\thas = true',
  '\t\tbreak',
  '\t}',
  '}',
]
const AUTH_GO = [
  'package auth',
  '',
  ...goPermWrapper('Perm', [
    ...FLAG_LOOP,
    'if !has {',
    '\treturn echo.NewHTTPError(http.StatusForbidden, fmt.Sprintf("permission denied: %s", perm))',
    '}',
    'return next(c)',
  ]),
  // The flag reaches no deny exit: a logging wrapper that only reports the decision.
  ...goPermWrapper('Logged', [
    ...FLAG_LOOP,
    'if !has {',
    '\tlog.Printf("missing %s", perm)',
    '}',
    'return next(c)',
  ]),
  // The flag is set under a test that never reads the wrapper's permission values.
  ...goPermWrapper('Active', [
    'has := false',
    'if u.Active {',
    '\thas = true',
    '}',
    'if !has {',
    '\treturn echo.NewHTTPError(http.StatusForbidden, "inactive")',
    '}',
    'return next(c)',
  ]),
  '',
  'const PermSettingsGet = "settings:get"',
]

describe('goWrapperGates: permission flags set under a value-reading branch', () => {
  const gatesOf = (): ReturnType<typeof goWrapperGates> => {
    const file: RepoSourceFile = {
      rel: 'internal/auth/auth.go',
      ext: '.go',
      text: AUTH_GO.join('\n'),
    }
    const sf = lower('go', file.rel, file.text)
    return goWrapperGates([file], f => (f.rel === file.rel ? sf : null))
  }
  const span = { startLine: 1, startCol: 1, endLine: 1, endCol: 1, startOffset: 0, endOffset: 0 }
  const member = (property: string): Expr => ({
    kind: 'member',
    object: {
      kind: 'member',
      object: { kind: 'ident', name: 'a', span },
      property: 'auth',
      span,
    },
    property,
    span,
  })
  const site = { text: '', aliasOf: () => undefined }

  it('credits a wrapper whose deny exit reads a flag the permission loop sets', () => {
    assert.equal(gatesOf()(member('Perm'), 0, site), true)
  })

  it('never credits a flag that reaches no deny exit, or one set under a test that reads no wrapper value', () => {
    const gates = gatesOf()
    assert.equal(gates(member('Logged'), 0, site), false)
    assert.equal(gates(member('Active'), 0, site), false)
  })
})

// ---- Go end to end: `var ( pm = a.auth.Perm )` route wrappers through the guard-anchor verifier --------------------

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repoOf(files: Readonly<Record<string, readonly string[]>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-go-rust-tail-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}

const HANDLERS_GO = [
  'package main',
  '',
  'import (',
  '\t"github.com/example/app/internal/auth"',
  ')',
  '',
  'func initHTTPHandlers(e *echo.Echo, a *App) {',
  '\t{',
  '\t\tvar (',
  '\t\t\tpm = a.auth.Perm',
  '\t\t\tlg = a.auth.Logged',
  '\t\t\tg  = e.Group("")',
  '\t\t)',
  '\t\tg.GET("/api/settings", pm(a.GetSettings, auth.PermSettingsGet)) // @perm',
  '\t\tg.GET("/api/logged", lg(a.GetSettings, auth.PermSettingsGet)) // @logged',
  '\t\tg.GET("/api/health", a.HealthCheck) // @plain',
  '\t}',
  '}',
]

describe('verifyCamGuardAnchor on a flag-gated Go permission wrapper', () => {
  let root: string | undefined
  const rootOf = (): string =>
    (root ??= repoOf({ 'cmd/handlers.go': HANDLERS_GO, 'internal/auth/auth.go': AUTH_GO }))
  const anchorOf = (marker: string): string =>
    `cmd/handlers.go:${HANDLERS_GO.findIndex(l => l.includes(marker)) + 1}`
  const verify = (marker: string, operationKey: string) =>
    verifyCamGuardAnchor(rootOf(), { anchor: anchorOf(marker), operationKey, scope: 'target' })

  it('binds `pm(h, auth.PermX)` to the opaque permission token', () => {
    const v = verify('@perm', 'GET /api/settings')
    assert.equal(v.verified && v.requiredRole, 'permsettingsget', JSON.stringify(v))
  })

  it('keeps the non-denying flag wrapper and the unwrapped handler unverified', () => {
    assert.equal(verify('@logged', 'GET /api/logged').verified, false)
    assert.equal(verify('@plain', 'GET /api/health').verified, false)
  })
})

// ---- Rust: tail-expression `Err(..)` arms ------------------------------------------------------------------------

/** A two-word stand-in for the extractor's role vocabulary: names and pattern text resolve the same way. */
const roleWords = (text: string): string[] =>
  ['admin', 'moderator'].filter(r => text.toLowerCase().includes(r))
const TOOLS: RustGuardTools = {
  rolesInName: roleWords,
  rolesInArgs: roleWords,
  privRoles: roles => [...roles],
}

/** Role sets of the IR guards heading each line of `lines`, keyed by 1-based line. */
function guardRoles(lines: readonly string[]): Record<number, string[]> {
  const text = lines.join('\n')
  const at = rustIrGuards(text, ifStatements(lower('rust', 'lib.rs', text), false), TOOLS)
  const out: Record<number, string[]> = {}
  if (at === null) return out
  lines.forEach((t, i) => {
    const roles = at(t, i + 1).flatMap(g => g.roles)
    if (roles.length > 0) out[i + 1] = roles
  })
  return out
}

describe('rustIrGuards: tail-expression `Err(..)` deny arms', () => {
  it('credits a tail `if` arm evaluating to `Err(..)`, its positive `else` twin, and an attributed impl method', () => {
    assert.deepEqual(
      guardRoles([
        'pub fn is_admin(view: &LocalUserView) -> LemappResult<()> {',
        '  check_local_user_valid(view)?;',
        '  if !view.local_user.admin {',
        '    Err(LemappErrorType::NotAnAdmin.into())',
        '  } else {',
        '    Ok(())',
        '  }',
        '}',
        '',
        '#[tracing::instrument(skip_all)]',
        'pub fn is_admin_positive(view: &LocalUserView) -> LemappResult<()> {',
        '  if view.local_user.admin { Ok(()) } else { Err(E::NotAnAdmin) }',
        '}',
        '',
        'impl Checks {',
        '  pub fn require_admin(&self, view: &LocalUserView) -> LemappResult<()> {',
        '    if !view.local_user.admin {',
        '      // denied',
        '      Err(E::NotAnAdmin)',
        '    } else {',
        '      Ok(())',
        '    }',
        '  }',
        '}',
      ]),
      { 3: ['admin'], 12: ['admin'], 17: ['admin'] },
    )
  })

  it('credits a tail role `match` whose catch-all arm evaluates to `Err(..)`', () => {
    assert.deepEqual(
      guardRoles([
        'pub fn require_staff(view: &LocalUserView) -> LemappResult<()> {',
        '  match view.role {',
        '    Role::Admin | Role::Moderator => Ok(()),',
        '    _ => Err(E::Forbidden),',
        '  }',
        '}',
      ]),
      { 2: ['admin', 'moderator'] },
    )
  })

  it('never credits a discarded `Err(..)` value (`;`, `let`, a discarded `match` arm), an `else if` twin, or a closure', () => {
    assert.deepEqual(
      guardRoles([
        'pub fn discarded_semi(view: &LocalUserView) -> LemappResult<()> {',
        '  if !view.local_user.admin {',
        '    Err(E::NotAnAdmin);',
        '  }',
        '  Ok(())',
        '}',
        'pub fn discarded_block(view: &LocalUserView) -> LemappResult<()> {',
        '  {',
        '    if !view.local_user.admin { Err(E::NotAnAdmin) } else { Ok(()) }',
        '  };',
        '  Ok(())',
        '}',
        'pub fn discarded_if(view: &LocalUserView) -> LemappResult<()> {',
        '  if !view.local_user.admin { Err(E::NotAnAdmin) } else { Ok(()) };',
        '  Ok(())',
        '}',
        'pub fn let_bound(view: &LocalUserView) -> LemappResult<()> {',
        '  let r = if !view.local_user.admin { Err(E::NotAnAdmin) } else { Ok(()) };',
        '  log(r);',
        '  Ok(())',
        '}',
        'pub fn else_if_positive(view: &LocalUserView) -> LemappResult<()> {',
        '  if view.person.bot {',
        '    Ok(())',
        '  } else if view.local_user.admin {',
        '    Ok(())',
        '  } else {',
        '    Err(E::NotAnAdmin)',
        '  }',
        '}',
        'pub fn match_discarded(view: &LocalUserView) -> LemappResult<()> {',
        '  match view.role {',
        '    Role::Admin => Ok(()),',
        '    _ => Err(E::Forbidden),',
        '  };',
        '  Ok(())',
        '}',
        'pub fn match_arm_block(view: &LocalUserView) -> LemappResult<()> {',
        '  match view.kind {',
        '    Kind::Local => {',
        '      if !view.local_user.admin { Err(E::NotAnAdmin) } else { Ok(()) }',
        '    }',
        '    Kind::Remote => Ok(()),',
        '  };',
        '  Ok(())',
        '}',
        'pub fn nested_discarded(view: &LocalUserView) {',
        '  if view.person.local {',
        '    if !view.local_user.admin { Err(E::NotAnAdmin) } else { Ok(()) };',
        '  }',
        '}',
        'pub fn closure_arg(view: &LocalUserView) -> LemappResult<()> {',
        '  run(|| {',
        '    if !view.local_user.admin { Err(E::NotAnAdmin) } else { Ok(()) }',
        '  });',
        '  Ok(())',
        '}',
      ]),
      {},
    )
  })
})

// ---- Rust end to end: `?`-propagated calls to tail-`Err` helpers through extractPolicyModel ------------------------

const RS_HANDLERS = 'src/api/handlers/admin.rs'
const RS_FIXTURE: Readonly<Record<string, readonly string[]>> = {
  [RS_HANDLERS]: [
    'use crate::utils::access::{check_site_access, check_audit_access};',
    '',
    'pub async fn add_admin(view: LocalUserView, id: i32) -> LemappResult<Json<()>> {',
    '    check_site_access(&view)?;',
    '    Ok(Json(()))',
    '}',
    '',
    'pub async fn list_logs(view: LocalUserView) -> LemappResult<Json<()>> {',
    '    check_audit_access(&view)?;',
    '    Ok(Json(()))',
    '}',
  ],
  'src/utils/access.rs': [
    'pub fn check_site_access(view: &LocalUserView) -> LemappResult<()> {',
    '    check_local_user_valid(view)?;',
    '    if !view.local_user.admin {',
    '        Err(LemappErrorType::NotAnAdmin.into())',
    '    } else {',
    '        Ok(())',
    '    }',
    '}',
    '',
    'pub fn check_audit_access(view: &LocalUserView) -> LemappResult<()> {',
    '    if !view.local_user.admin {',
    '        Err(LemappErrorType::NotAnAdmin.into());',
    '    }',
    '    Ok(())',
    '}',
  ],
}

describe('extractPolicyModel on `?`-propagated calls to tail-`Err` Rust helpers', () => {
  let model: PolicyModel | undefined
  const modelOf = (): PolicyModel =>
    (model ??= extractPolicyModel({ repoRoot: repoOf(RS_FIXTURE), env: {} }))
  const roles = (symbol: string): string[] =>
    [
      ...new Set(
        modelOf()
          .rules.filter(r => r.file === RS_HANDLERS && r.enclosingSymbol === symbol)
          .map(r => r.role),
      ),
    ].sort()

  it('parses both files through the grammar worker', () => {
    const coverage = modelOf().syntaxCoverage
    assert.equal(coverage.parsed, 2, JSON.stringify(coverage))
  })

  it('credits `check_site_access(&view)?;` (no role word in its name) with the helper’s tail `Err(..)` deny arm', () => {
    assert.deepEqual(roles('add_admin'), ['admin'])
  })

  it('never credits a helper whose `Err(..);` value is discarded', () => {
    assert.deepEqual(roles('list_logs'), [])
  })
})

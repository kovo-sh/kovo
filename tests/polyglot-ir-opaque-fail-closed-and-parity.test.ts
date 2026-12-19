/**
 * Opaque syntax-IR nodes fail closed + differential IR/text parity (hermetic, <5s; QA cycle 64359e0e9). Go / Python /
 * Ruby / Java `switch` / `select` / `match` / `case` lower to `Opaque` (no if-chain lowering for these languages), as
 * does a tree-sitter `ERROR` subtree: no IR read sees the guards, exits or continuation calls inside them.
 *
 *   (a) An inline guard inside an unlowered arm, or after an unlowered statement that may exit without denying, never
 *       gates; an unlowered statement after the guard keeps the denying twin verified (recall).
 *   (b) Go middleware: an unlowered `switch` / `select` before the guard (a hidden continuation call), a predicate whose
 *       unlowered `switch` may `return true`, and a receiver rebinding hidden in an unlowered statement between
 *       `r.Use(..)` and the route all fail closed; the same middleware with the `switch` after the guard verifies. A
 *       parameter-bound check callee holding an unlowered `match` before its check rejects.
 *   (c) Differential corpus parity: a test-local lexical scanner (route registrations, role-literal comparisons) runs
 *       against the syntax-IR extraction (IR route call / annotation sites, policy-model guard rules) over the Python /
 *       Go / Ruby / Java corpus; every text site is extracted by the IR or lies in an explicit unlowered region
 *       (`opaqueStmtsOf` / `errorSpans`): the IR never drops a site silently. A guard site inside an unlowered region
 *       never verifies.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { fileStmts, opaqueStmtsOf } from '../src/server/discovery/audit/cam-guard-param-bound-ir.ts'
import {
  type RepoPolicyContext,
  repoPolicyContextOf,
} from '../src/server/discovery/audit/cam-guard-polyglot-linkage.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  type PolicySyntaxPhase,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'
import { walkStmts } from '../src/server/discovery/syntax/flow.ts'
import type { Arg, ParsedSyntaxFile } from '../src/server/discovery/syntax/polyglot-ir.ts'

type Files = Readonly<Record<string, readonly string[]>>

const DENY_PY = ["    if request.user.role != 'admin':", '        abort(403)']
const PY: readonly string[] = [
  'from flask import Flask, request, abort',
  'app = Flask(__name__)',
  '',
  "@app.route('/a', methods=['POST'])",
  'def match_arm():',
  "    match request.args.get('mode'):",
  "        case 'strict':",
  "            if request.user.role != 'admin':  # @py-match-arm",
  '                abort(403)',
  '        case _:',
  '            pass',
  "    return {'ok': True}",
  '',
  "@app.route('/b', methods=['POST'])",
  'def match_bypass():',
  "    match request.args.get('mode'):",
  "        case 'preview':",
  "            return {'preview': True}",
  `${DENY_PY[0]}  # @py-match-bypass`,
  DENY_PY[1]!,
  "    return {'ok': True}",
  '',
  "@app.route('/c', methods=['POST'])",
  'def match_after():',
  `${DENY_PY[0]}  # @py-match-after`,
  DENY_PY[1]!,
  "    match request.args.get('mode'):",
  "        case 'preview':",
  "            return {'preview': True}",
  "    return {'ok': True}",
  '',
  "@app.route('/d', methods=['POST'])",
  'def error_region():',
  "    ids = [x for x in request.args.get('ids') if]",
  `${DENY_PY[0]}  # @py-error`,
  DENY_PY[1]!,
  "    return {'ok': True}",
  '',
  "@app.route('/e', methods=['POST'])",
  'def asserted():',
  "    require_role(request.user, 'admin')  # @py-param-bound",
  "    return {'ok': True}",
  '',
  "@app.route('/f', methods=['POST'])",
  'def asserted_match():',
  "    require_role_match(request.user, 'admin')  # @py-param-bound-match",
  "    return {'ok': True}",
]

const PY_CHECKS: readonly string[] = [
  'def require_role(user, role):',
  '    if user.role != role:',
  '        raise PermissionDenied()',
  '',
  'def require_role_match(user, role):',
  '    match user.kind:',
  "        case 'service':",
  '            return',
  '    if user.role != role:',
  '        raise PermissionDenied()',
]

const goDeny = (indent: string): string[] => [
  `${indent}if CurrentUser(r).Role != "admin" {`,
  `${indent}\thttp.Error(w, "forbidden", 403)`,
  `${indent}\treturn`,
  `${indent}}`,
]
const goExit = (head: string, arm: string): string[] => [
  `\t${head} {`,
  `\t${arm}:`,
  '\t\tw.WriteHeader(200)',
  '\t\treturn',
  '\t}',
]
const marked = (lines: readonly string[], marker: string): string[] =>
  lines.map((l, i) => (i === 0 ? `${l} // @${marker}` : l))
const GO_HANDLERS: readonly string[] = [
  'package api',
  '',
  'func SwitchArm(w http.ResponseWriter, r *http.Request) {',
  '\tswitch r.Method {',
  '\tcase "POST":',
  ...marked(goDeny('\t\t'), 'go-switch-arm'),
  '\t}',
  '\tw.WriteHeader(200)',
  '}',
  'func SwitchBypass(w http.ResponseWriter, r *http.Request) {',
  ...goExit('switch r.Method', 'case "GET"'),
  ...marked(goDeny('\t'), 'go-switch-bypass'),
  '\tw.WriteHeader(200)',
  '}',
  'func SelectBypass(w http.ResponseWriter, r *http.Request) {',
  ...goExit('select', 'case <-r.Context().Done()'),
  ...marked(goDeny('\t'), 'go-select-bypass'),
  '\tw.WriteHeader(200)',
  '}',
  'func SwitchAfter(w http.ResponseWriter, r *http.Request) {',
  ...marked(goDeny('\t'), 'go-switch-after'),
  ...goExit('switch r.Method', 'case "GET"'),
  '\tw.WriteHeader(201)',
  '}',
]

const goWrapper = (name: string, body: readonly string[]): string[] => [
  `func ${name}(p models.Permission, next echo.HandlerFunc) echo.HandlerFunc {`,
  '\treturn func(c echo.Context) error {',
  '\t\tu := c.Get("user").(*models.User)',
  ...body.map(l => `\t\t${l}`),
  '\t}',
  '}',
]
const permDeny = (pred: string): string[] => [
  `if !u.${pred}(p) {`,
  '\treturn echo.NewHTTPError(http.StatusForbidden, "denied")',
  '}',
]
const nextSwitch = ['switch c.Request().Method {', 'case "GET":', '\treturn next(c)', '}']
const nextSelect = ['select {', 'case <-c.Request().Context().Done():', '\treturn next(c)', '}']
const GO_WRAPPERS: readonly string[] = [
  'package main',
  ...goWrapper('pm', [...permDeny('HasPerm'), 'return next(c)']),
  ...goWrapper('pmSwitch', [...nextSwitch, ...permDeny('HasPerm'), 'return next(c)']),
  ...goWrapper('pmSelect', [...nextSelect, ...permDeny('HasPerm'), 'return next(c)']),
  ...goWrapper('pmGrant', [...permDeny('HasPermSw'), 'return next(c)']),
  ...goWrapper('pmAfter', [...permDeny('HasPerm'), ...nextSwitch, 'return next(c)']),
  'func handleGetLists(c echo.Context) error {',
  '\treturn c.JSON(http.StatusOK, lists)',
  '}',
  'func Routes(g *echo.Group) {',
  '\tg.GET("/api/lists", pm(models.PermListsManage, handleGetLists)) // @go-wrap',
  '\tg.GET("/api/switch", pmSwitch(models.PermListsManage, handleGetLists)) // @go-wrap-switch',
  '\tg.GET("/api/select", pmSelect(models.PermListsManage, handleGetLists)) // @go-wrap-select',
  '\tg.GET("/api/grant", pmGrant(models.PermListsManage, handleGetLists)) // @go-wrap-grant',
  '\tg.GET("/api/after", pmAfter(models.PermListsManage, handleGetLists)) // @go-wrap-after',
  '}',
]

const GO_PERMS: readonly string[] = [
  'package models',
  'func (u *User) HasPerm(p Permission) bool {',
  '\t_, ok := u.PermissionsMap[p]',
  '\treturn ok',
  '}',
  'func (u *User) HasPermSw(p Permission) bool {',
  '\tswitch u.Kind {',
  '\tcase "owner":',
  '\t\treturn true',
  '\t}',
  '\t_, ok := u.PermissionsMap[p]',
  '\treturn ok',
  '}',
]

const GO_ROUTER: readonly string[] = [
  'package main',
  'func permMw(p models.Permission) echo.MiddlewareFunc {',
  '\treturn func(next echo.HandlerFunc) echo.HandlerFunc {',
  '\t\treturn func(c echo.Context) error {',
  '\t\t\tu := c.Get("user").(*models.User)',
  '\t\t\tif !u.HasPerm(p) {',
  '\t\t\t\treturn echo.NewHTTPError(http.StatusForbidden, "denied")',
  '\t\t\t}',
  '\t\t\treturn next(c)',
  '\t\t}',
  '\t}',
  '}',
  'func UseRoutes(g *echo.Group) {',
  '\tg.Use(permMw(models.PermKeysManage))',
  '\tg.POST("/api/keys", handleGetLists) // @go-use',
  '}',
  'func SwitchedUseRoutes(g *echo.Group, e *echo.Echo, env string) {',
  '\tg.Use(permMw(models.PermKeysManage))',
  '\tswitch env {',
  '\tcase "dev":',
  '\t\tg = e.Group("/dev")',
  '\t}',
  '\tg.POST("/api/dev-keys", handleGetLists) // @go-use-switch',
  '}',
]

const RB_DENY = "raise Forbidden unless current_user.role == 'admin'"
const RB: readonly string[] = [
  'class PostsController < ApplicationController',
  '  def destroy',
  '    case params[:mode]',
  "    when 'preview'",
  '      return head(:ok)',
  '    end',
  `    ${RB_DENY} # @rb-case-bypass`,
  '    head :ok',
  '  end',
  '',
  '  def archive',
  '    case params[:mode]',
  "    when 'strict'",
  `      ${RB_DENY} # @rb-case-arm`,
  '    end',
  '    head :ok',
  '  end',
  '',
  '  def update',
  `    ${RB_DENY} # @rb-case-after`,
  '    case params[:mode]',
  "    when 'preview'",
  '      return head(:ok)',
  '    end',
  '    head :ok',
  '  end',
  'end',
]

const JAVA_DENY = [
  '    if (!currentUser(req).getRole().equals("admin")) {',
  '      throw new ResponseStatusException(HttpStatus.FORBIDDEN);',
  '    }',
]
const javaSwitch = (arm: string): string[] => [
  '    switch (req.getParameter("mode")) {',
  '      case "preview":',
  `        ${arm}`,
  '    }',
]
const javaMethod = (verb: string, name: string, body: readonly string[]): string[] => [
  `  @${verb}Mapping("/posts/${name}/{id}")`,
  `  public ResponseEntity<?> ${name}(@PathVariable String id, HttpServletRequest req) {`,
  ...body,
  '    return ResponseEntity.ok().build();',
  '  }',
]
const JAVA: readonly string[] = [
  'package app;',
  'public class PostController {',
  ...javaMethod('Delete', 'remove', [
    ...javaSwitch('return ResponseEntity.ok().build();'),
    ...marked(JAVA_DENY, 'java-switch-bypass'),
  ]),
  ...javaMethod('Post', 'archive', [
    '    switch (req.getParameter("mode")) {',
    '      case "strict":',
    ...marked(
      JAVA_DENY.map(l => `    ${l}`),
      'java-switch-arm',
    ),
    '    }',
  ]),
  ...javaMethod('Put', 'update', [
    ...marked(JAVA_DENY, 'java-switch-after'),
    ...javaSwitch('return ResponseEntity.ok().build();'),
  ]),
  '}',
]

const CORPUS: Files = {
  'app/views.py': PY,
  'app/checks.py': PY_CHECKS,
  'api/handlers.go': GO_HANDLERS,
  'cmd/routes.go': GO_ROUTER,
  'cmd/wrappers.go': GO_WRAPPERS,
  'models/perms.go': GO_PERMS,
  'app/controllers/posts_controller.rb': RB,
  'src/main/java/app/PostController.java': JAVA,
}

// ---- harness: one shared policy context (one bounded syntax phase) per corpus root --------------------------------

const roots: string[] = []
const phases: PolicySyntaxPhase[] = []
after(() => {
  for (const phase of phases) phase.close()
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ir-opaque-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}

const contexts = new Map<string, RepoPolicyContext>()
function contextOf(root: string): RepoPolicyContext {
  let ctx = contexts.get(root)
  if (!ctx) {
    const phase = openPolicySyntaxPhase(root, policySyntaxDeadlineAtMs())
    phases.push(phase)
    contexts.set(root, (ctx = repoPolicyContextOf(root, phase.source)))
  }
  return ctx
}

function anchorOf(files: Files, marker: string): string {
  for (const [rel, lines] of Object.entries(files)) {
    const at = lines.findIndex(l => l.endsWith(`@${marker}`))
    if (at >= 0) return `${rel}:${at + 1}`
  }
  throw new Error(`no marker ${marker}`)
}

const corpusRoot = repoOf(CORPUS)
const verify = (marker: string, operationKey = 'GET /api/lists') =>
  verifyCamGuardAnchor(
    corpusRoot,
    { anchor: anchorOf(CORPUS, marker), operationKey, scope: 'sibling' },
    { policyContext: () => contextOf(corpusRoot) },
  )
const rejects = (marker: string): void => {
  const v = verify(marker)
  assert.equal(v.verified, false, `${marker}: ${JSON.stringify(v)}`)
}
const verifies = (marker: string, role: string): void => {
  const v = verify(marker)
  assert.ok(v.verified, `${marker}: ${JSON.stringify(v)}`)
  assert.equal(v.requiredRole, role, marker)
}

// ---- (a) -------------------------------------------------------------------------------------------------------

describe('(a) an opaque IR node never makes an inline guard gate', () => {
  it('a guard inside an unlowered arm (Python match, Go switch, Ruby case, Java switch) never gates', () => {
    for (const m of ['py-match-arm', 'go-switch-arm', 'rb-case-arm', 'java-switch-arm']) rejects(m)
  })

  it('an unlowered statement before the guard that may exit without denying (match / switch / select / case) rejects', () => {
    for (const m of [
      'py-match-bypass',
      'go-switch-bypass',
      'go-select-bypass',
      'rb-case-bypass',
      'java-switch-bypass',
    ])
      rejects(m)
  })

  it('a tree-sitter ERROR region in the handler body before the guard rejects', () => {
    const sf = irOf(corpusRoot, 'app/views.py')
    const guard = lineOf(CORPUS, 'py-error')
    assert.ok(
      sf.errorSpans.some(s => s.startLine < guard),
      `fixture must hold an ERROR region before line ${guard}: ${JSON.stringify(sf.errorSpans)}`,
    )
    rejects('py-error')
  })

  it('recall twins: the same denying guard with the unlowered statement after it still verifies', () => {
    for (const m of ['py-match-after', 'go-switch-after', 'rb-case-after', 'java-switch-after'])
      verifies(m, 'admin')
  })
})

// ---- (b) -------------------------------------------------------------------------------------------------------

describe('(b) Go switch / select inside middleware and handlers fail closed', () => {
  it('a wrapper whose unlowered switch / select invokes the continuation before the guard never verifies', () => {
    rejects('go-wrap-switch')
    rejects('go-wrap-select')
  })

  it('a predicate whose unlowered switch may `return true` (an alternative grant) never verifies', () => {
    rejects('go-wrap-grant')
  })

  it('recall twins: the plain wrapper and the wrapper with the switch after its guard verify', () => {
    verifies('go-wrap', 'permlistsmanage')
    verifies('go-wrap-after', 'permlistsmanage')
  })

  it('an unlowered switch between `r.Use(..)` and the route may rebind the receiver: the `Use` detaches', () => {
    verifies('go-use', 'permkeysmanage')
    rejects('go-use-switch')
  })

  it('a parameter-bound check callee holding an unlowered match before its check rejects (twin verifies)', () => {
    verifies('py-param-bound', 'admin')
    rejects('py-param-bound-match')
  })
})

// ---- (c) differential corpus parity ------------------------------------------------------------------------------

/** Reference lexical scanner (test-only): route registrations and role-literal comparisons, line by line. */
const ROUTE_TEXT = new RegExp(
  [
    String.raw`@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete)\(`, // Python decorators
    String.raw`@(?:Get|Post|Put|Patch|Delete|Request)Mapping\(`, // Java annotations
    String.raw`\.(?:Get|Post|Put|Patch|Delete|GET|POST|PUT|PATCH|DELETE)\(`, // Go router calls
    String.raw`^\s*(?:get|post|put|patch|delete)\s+`, // Ruby route DSL
  ]
    .map(head => `(?:${head})\\s*["']\\/`)
    .join('|'),
)
const GUARD_TEXT = /\b(?:role|Role|getRole\(\))\s*(?:[!=]=|\.equals\()\s*["'][\w-]+["']/
const COMMENT_TEXT = /^\s*(?:#|\/\/|\*)/

type SiteKind = 'route' | 'guard'
interface TextSite {
  readonly rel: string
  readonly line: number
  readonly kind: SiteKind
}

function textSites(files: Files): TextSite[] {
  return Object.entries(files).flatMap(([rel, lines]) =>
    lines.flatMap((l, i): TextSite[] => {
      if (COMMENT_TEXT.test(l)) return []
      const kinds: SiteKind[] = [
        ...(ROUTE_TEXT.test(l) ? (['route'] as const) : []),
        ...(GUARD_TEXT.test(l) ? (['guard'] as const) : []),
      ]
      return kinds.map(kind => ({ rel, line: i + 1, kind }))
    }),
  )
}

function irOf(root: string, rel: string): ParsedSyntaxFile {
  const ctx = contextOf(root)
  const lines = ctx.linesOf(rel)
  assert.ok(lines, `${rel} indexed`)
  const sf = ctx.irOf(rel, lines)
  assert.ok(sf, `${rel} parsed`)
  return sf
}

function lineOf(files: Files, marker: string): number {
  return Number(anchorOf(files, marker).split(':').at(-1))
}

/** IR route sites: a call or annotation whose first argument is a `/`-rooted path literal. */
function irRouteLines(sf: ParsedSyntaxFile): Set<number> {
  const out = new Set<number>()
  const routed = (args: readonly Arg[]): boolean => {
    const v = args[0]?.value
    return v?.kind === 'string' && v.value.startsWith('/')
  }
  walkStmts(fileStmts(sf), {
    expr: e => void (e.kind === 'call' && routed(e.args) && out.add(e.span.startLine)),
    decl: d => {
      if (d.kind !== 'opaque')
        for (const a of d.annotations) if (routed(a.args)) out.add(a.span.startLine)
    },
  })
  return out
}

/** Lines in an explicit unlowered region: an `Opaque` statement / declaration at any depth, or a parse error. */
function unloweredLines(sf: ParsedSyntaxFile): (line: number) => boolean {
  const spans = [...opaqueStmtsOf(fileStmts(sf)).map(o => o.span), ...sf.errorSpans]
  return line => spans.some(s => s.startLine <= line && line <= s.endLine)
}

/** Text sites the IR extraction neither yields nor marks unlowered (silent drops), as `rel:line kind`. */
function silentDrops(
  sites: readonly TextSite[],
  irOfRel: (rel: string) => ParsedSyntaxFile,
  guardLines: (rel: string) => ReadonlySet<number>,
): string[] {
  return sites.flatMap(site => {
    const sf = irOfRel(site.rel)
    const extracted =
      site.kind === 'route' ? irRouteLines(sf).has(site.line) : guardLines(site.rel).has(site.line)
    return extracted || unloweredLines(sf)(site.line)
      ? []
      : [`${site.rel}:${site.line} ${site.kind}`]
  })
}

const FIXTURE_DIR = resolve(
  dirname(fileURLToPath(import.meta.url)),
  'fixtures/mechanism-kit-twins/railforge',
)
function onDiskCorpus(root: string): Files {
  const walk = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap(e =>
      e.isDirectory() ? walk(join(dir, e.name)) : e.name.endsWith('.rb') ? [join(dir, e.name)] : [],
    )
  return Object.fromEntries(
    walk(root).map(f => [relative(root, f), readFileSync(f, 'utf8').split('\n')] as const),
  )
}

describe('(c) differential corpus parity: the syntax IR never silently drops a text-detected site', () => {
  const corpora: readonly { readonly root: string; readonly files: Files }[] = [
    { root: corpusRoot, files: CORPUS },
    { root: join(FIXTURE_DIR, 'vulnerable'), files: onDiskCorpus(join(FIXTURE_DIR, 'vulnerable')) },
    { root: join(FIXTURE_DIR, 'clean'), files: onDiskCorpus(join(FIXTURE_DIR, 'clean')) },
  ]
  const guardLinesOf =
    (root: string) =>
    (rel: string): ReadonlySet<number> =>
      new Set(
        contextOf(root)
          .model.rules.filter(r => r.file === rel)
          .map(r => r.line),
      )

  it('the lexical scanner is non-vacuous in every language (routes and guards)', () => {
    const sites = corpora.flatMap(c => textSites(c.files))
    for (const ext of ['.py', '.go', '.rb', '.java']) {
      for (const kind of ['route', 'guard'] as const)
        assert.ok(
          sites.some(s => s.rel.endsWith(ext) && s.kind === kind),
          `${ext} ${kind} sites`,
        )
    }
  })

  it('every text route / guard site is extracted by the IR or lies in an explicit unlowered region', () => {
    for (const { root, files } of corpora) {
      const drops = silentDrops(textSites(files), rel => irOf(root, rel), guardLinesOf(root))
      assert.deepEqual(drops, [], `silently dropped sites under ${root}`)
    }
  })

  it('a text guard site inside an unlowered region never verifies (fail closed, not just reported)', () => {
    const opaqueGuards = textSites(CORPUS).filter(
      s => s.kind === 'guard' && unloweredLines(irOf(corpusRoot, s.rel))(s.line),
    )
    assert.ok(opaqueGuards.length >= 4, JSON.stringify(opaqueGuards))
    for (const s of opaqueGuards) {
      const v = verifyCamGuardAnchor(
        corpusRoot,
        { anchor: `${s.rel}:${s.line}`, operationKey: 'GET /api/lists', scope: 'sibling' },
        { policyContext: () => contextOf(corpusRoot) },
      )
      assert.equal(v.verified, false, `${s.rel}:${s.line} ${JSON.stringify(v)}`)
    }
  })

  it('the differential has teeth: an IR that drops a lowered subtree is reported as a silent drop', () => {
    const rel = 'app/views.py'
    const sf = irOf(corpusRoot, rel)
    const dropped: ParsedSyntaxFile = { ...sf, decls: [], topLevel: [], errorSpans: [] }
    const sites = textSites({ [rel]: PY })
    const drops = silentDrops(
      sites,
      () => dropped,
      () => new Set(),
    )
    assert.equal(drops.length, sites.length, JSON.stringify(drops))
    assert.ok(drops.some(d => d.endsWith('route')) && drops.some(d => d.endsWith('guard')))
  })
})

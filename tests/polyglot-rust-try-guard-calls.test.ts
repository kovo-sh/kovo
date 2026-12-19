/**
 * Rust `?`-propagated guard calls on the polyglot syntax IR (hermetic, <5s):
 *   - `rustIrGuards` over the lowered `tree-sitter-rust` IR: an `if !<place>.<member>` arm that propagates
 *     `Err(..)?` (Rust's call-form early return) is a denying early exit, `else if` chains included; `?` on any other
 *     value (`audit(&user)?`, `Ok(())?`) may fall through and proves nothing;
 *   - `extractPolicyModel` over worker-parsed `.rs` fixtures: handlers whose `is_admin(&user)?;` /
 *     `check_mod_action(&ctx, &user).await?;` (single- or multi-line) call helpers with a verified `Err(..)?` deny exit
 *     inherit the helper's role, while a benign `load_record(id).await?;` and helpers whose arm never exits leave the
 *     handler unguarded.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it } from 'node:test'

import {
  extractPolicyModel,
  type PolicyModel,
} from '../src/server/discovery/audit/policy-model-extractor.ts'
import {
  rustIrGuards,
  type RustGuardTools,
} from '../src/server/discovery/audit/policy-rust-guards.ts'
import { lowerSyntaxTree, type SyntaxCursor } from '../src/server/discovery/syntax/lower.ts'
import type { ParsedSyntaxFile, Stmt } from '../src/server/discovery/syntax/polyglot-ir.ts'
import { RUST_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/rust.ts'

// ---- direct IR reads over the pinned grammar (createRequire keeps typecheck independent of node_modules) ----------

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
let parser: TsParser | null = null

before(async () => {
  const { Parser, Language } = ((await import(PKG)) as { default: TsModule }).default
  await Parser.init({ locateFile: () => require.resolve(`${PKG}/wasm/tree-sitter.wasm`) })
  const rust = await Language.load(
    readFileSync(require.resolve(`${PKG}/wasm/tree-sitter-rust.wasm`)),
  )
  parser = new Parser()
  parser.setLanguage(rust)
})

function lower(text: string): ParsedSyntaxFile {
  assert.ok(parser, 'tree-sitter runtime not initialized')
  const tree = parser.parse(text)
  assert.ok(tree, 'rust parse returned no tree')
  const cursor = tree.walk()
  try {
    const key = { realpath: '/fixture/lib.rs', byteLength: text.length, sha256: '0'.repeat(64) }
    const parsed = { kind: 'tagged', text } as const
    const { file } = lowerSyntaxTree(cursor, { spec: RUST_SYNTAX_SPEC, rel: 'lib.rs', key, parsed })
    assert.equal(file.kind, 'parsed', JSON.stringify(file))
    return file as ParsedSyntaxFile
  } finally {
    cursor.delete()
    tree.delete()
  }
}

type IfStmt = Extract<Stmt, { kind: 'if' }>
/** Function-body `if` statements of a parsed file (nested `else if` arms included, closures excluded). */
function ifsOf(sf: ParsedSyntaxFile): IfStmt[] {
  const out: IfStmt[] = []
  const block = (ss: readonly Stmt[]): void =>
    ss.forEach(s => {
      if (s.kind !== 'if') return
      out.push(s)
      block(s.then)
      block(s.otherwise)
    })
  for (const d of sf.decls) if (d.kind === 'function' && d.body) block(d.body)
  return out
}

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
  const at = rustIrGuards(text, ifsOf(lower(text)), TOOLS)
  const out: Record<number, string[]> = {}
  if (at === null) return out
  lines.forEach((t, i) => {
    const roles = at(t, i + 1).flatMap(g => g.roles)
    if (roles.length > 0) out[i + 1] = roles
  })
  return out
}

describe('rustIrGuards: `Err(..)?` deny exits', () => {
  it('credits an `if !<place>.<member>` arm that propagates `Err(..)?`, through an `else if` chain', () => {
    assert.deepEqual(
      guardRoles([
        'pub fn is_admin(view: &LocalUserView) -> Result<(), E> {',
        '    check_valid(&view.person)?;',
        '    if !view.local_user.admin {',
        '        Err(E::NotAnAdmin)?',
        '    } else if view.person.banned {',
        '        Err(E::Banned)?',
        '    } else {',
        '        Ok(())',
        '    }',
        '}',
        'pub async fn check_mod_action(ctx: &Ctx, view: &LocalUserView) -> Result<(), E> {',
        '    if !view.is_moderator() {',
        '        if view.person.banned { Err(E::Banned)?; } else { Err(E::NotAModerator)?; }',
        '    }',
        '    Ok(())',
        '}',
      ]),
      { 3: ['admin'], 12: ['moderator'] },
    )
  })

  it('never credits `?` on a value that may fall through (`audit(..)?`, `Ok(())?`, a one-arm nested exit)', () => {
    assert.deepEqual(
      guardRoles([
        'pub fn audited(view: &LocalUserView) -> Result<(), E> {',
        '    if !view.local_user.admin {',
        '        audit(&view.person)?;',
        '    }',
        '    if !view.is_moderator() {',
        '        Ok(())?',
        '    }',
        '    if !view.is_admin() {',
        '        if view.person.banned { Err(E::Banned)?; }',
        '    }',
        '    Ok(())',
        '}',
      ]),
      {},
    )
  })

  it('reads `Err(..)?` as the denying arm of a role `match`', () => {
    assert.deepEqual(
      guardRoles([
        'pub fn require_staff(view: &LocalUserView) -> Result<(), E> {',
        '    match view.role {',
        '        Role::Admin | Role::Moderator => {}',
        '        _ => Err(E::Forbidden)?,',
        '    }',
        '    Ok(())',
        '}',
      ]),
      { 2: ['admin', 'moderator'] },
    )
  })
})

// ---- extractPolicyModel over worker-parsed `.rs` fixtures ---------------------------------------------------------

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

const HANDLERS = 'src/api/handlers/moderation.rs'
const FIXTURE: Readonly<Record<string, readonly string[]>> = {
  [HANDLERS]: [
    'use crate::utils::access::{check_mod_action, is_admin, load_record};',
    '',
    'pub async fn purge_person(view: LocalUserView, id: i32) -> Result<Json<()>, E> {',
    '    is_admin(&view)?;',
    '    Ok(Json(()))',
    '}',
    '',
    'pub async fn lock_post(ctx: Data<Ctx>, view: LocalUserView, id: i32) -> Result<Json<()>, E> {',
    '    check_mod_action(&ctx, &view).await?;',
    '    Ok(Json(()))',
    '}',
    '',
    'pub async fn remove_post(ctx: Data<Ctx>, view: LocalUserView, id: i32) -> Result<Json<()>, E> {',
    '    check_mod_action(',
    '        &ctx,',
    '        &view,',
    '    )',
    '    .await?;',
    '    Ok(Json(()))',
    '}',
    '',
    'pub async fn read_post(ctx: Data<Ctx>, id: i32) -> Result<Json<Row>, E> {',
    '    let row = load_record(id).await?;',
    '    Ok(Json(row))',
    '}',
    '',
    'pub async fn feature_post(ctx: Data<Ctx>, view: LocalUserView, id: i32) -> Result<Json<()>, E> {',
    '    audit_admin_attempt(&view)?;',
    '    Ok(Json(()))',
    '}',
  ],
  'src/utils/access.rs': [
    'pub fn is_admin(view: &LocalUserView) -> Result<(), E> {',
    '    if !view.local_user.admin {',
    '        Err(E::NotAnAdmin)?',
    '    } else {',
    '        Ok(())',
    '    }',
    '}',
    '',
    'pub async fn check_mod_action(ctx: &Ctx, view: &LocalUserView) -> Result<(), E> {',
    '    if !view.is_moderator() {',
    '        Err(E::NotAModerator)?',
    '    }',
    '    Ok(())',
    '}',
    '',
    'pub async fn load_record(id: i32) -> Result<Row, E> {',
    '    let row = db::find(id).await?;',
    '    Ok(row)',
    '}',
    '',
    'pub fn audit_admin_attempt(view: &LocalUserView) -> Result<(), E> {',
    '    if !view.is_moderator() {',
    '        audit::record(&view.person)?;',
    '    }',
    '    Ok(())',
    '}',
  ],
}

function rustModel(): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-polyglot-rust-try-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(FIXTURE)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return extractPolicyModel({ repoRoot: root, env: {} })
}

describe('extractPolicyModel on `?`-propagated Rust guard calls', () => {
  let model: PolicyModel | undefined
  const modelOf = (): PolicyModel => (model ??= rustModel())
  const roles = (symbol: string): string[] =>
    [
      ...new Set(
        modelOf()
          .rules.filter(r => r.file === HANDLERS && r.enclosingSymbol === symbol)
          .map(r => r.role),
      ),
    ].sort()
  const premiseRoles = (symbol: string): string[] =>
    [
      ...new Set(
        modelOf()
          .rolePremises.filter(p => p.file === HANDLERS && p.operationHint === symbol)
          .flatMap(p => p.requiredRoles),
      ),
    ].sort()

  it('parses both files through the grammar worker', () => {
    const coverage = modelOf().syntaxCoverage
    assert.equal(coverage.parsed, 2, JSON.stringify(coverage))
    assert.equal(coverage['unparsed.parse_fault'], 0, JSON.stringify(coverage))
  })

  it('credits `is_admin(&user)?;` and `check_mod_action(&ctx).await?;` with their helpers’ verified deny exits', () => {
    assert.deepEqual(roles('purge_person'), ['admin'])
    assert.deepEqual(roles('lock_post'), ['moderator'])
    assert.deepEqual(roles('remove_post'), ['moderator'], 'a multi-line `.await?` call binds too')
    assert.deepEqual(premiseRoles('lock_post'), ['moderator'])
    assert.deepEqual(premiseRoles('remove_post'), ['moderator'])
  })

  it('never credits a helper without a denying exit (`load_record(id).await?`, a non-exiting `?` arm)', () => {
    for (const symbol of ['read_post', 'feature_post']) {
      assert.deepEqual(roles(symbol), [], symbol)
      assert.deepEqual(premiseRoles(symbol), [], symbol)
    }
  })
})

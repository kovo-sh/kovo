/**
 * Rust `.rs` on the polyglot syntax IR (hermetic, <5s):
 *   - lowering (`RUST_SYNTAX_SPEC` over the pinned `tree-sitter-rust.wasm`): `impl` methods land in a `class`-form type
 *     named by the implemented type, a `match` lowers to an if-chain with `Opaque` pattern labels and statement arms,
 *     `let` patterns never lower as expressions, closures keep their own bodies, and `#[...]` attributes / comments /
 *     string literals carry no statement structure;
 *   - `extractPolicyModel` over a real `.rs` fixture (worker-parsed, never `unsupported_language`): an early-exit
 *     predicate guard and a role `match` guard bind to their handlers, while closure-only, string-only, comment-only,
 *     non-exiting, value-argument and wildcard-grant shapes leave the handler unguarded.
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
import { lowerSyntaxTree, type SyntaxCursor } from '../src/server/discovery/syntax/lower.ts'
import type { Decl, ParsedSyntaxFile, Stmt } from '../src/server/discovery/syntax/polyglot-ir.ts'
import { RUST_SYNTAX_SPEC } from '../src/server/discovery/syntax/specs/rust.ts'

// ---- direct lowering over the pinned grammar (createRequire keeps typecheck independent of node_modules) ----------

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

const fn = (decls: readonly Decl[], name: string): Extract<Decl, { kind: 'function' }> => {
  const d = decls.find(x => x.kind === 'function' && x.name === name)
  assert.ok(d?.kind === 'function', `no function ${name}`)
  return d
}
const kinds = (ss: readonly Stmt[]): string[] =>
  ss.map(s => (s.kind === 'opaque' ? `opaque:${s.grammarType}` : s.kind))

describe('Rust syntax spec lowering', () => {
  it('lowers impl methods into a class-form type named by the implemented type, traits as interfaces', () => {
    const sf = lower(
      [
        'pub struct UserService { db: Pool }',
        'impl UserService {',
        '    pub async fn remove(&self, id: i32) -> Result<(), E> { Ok(()) }',
        '}',
        'impl<T> Store for Cache<T> { fn get(&self) -> T { todo!() } }',
        'trait Store { fn get(&self) -> T; }',
        'mod nested { pub fn inner() {} }',
      ].join('\n'),
    )
    const types = sf.decls.flatMap(d => (d.kind === 'type' ? [`${d.form}:${d.name}`] : []))
    assert.deepEqual(types, [
      'struct:UserService',
      'class:UserService',
      'class:Cache<T>',
      'interface:Store',
      'module:nested',
    ])
    const impl = sf.decls[1]
    assert.ok(impl?.kind === 'type')
    const remove = fn(impl.members, 'remove')
    assert.deepEqual(remove.modifiers, ['pub', 'async'])
    assert.deepEqual(
      remove.params.map(p => p.name),
      ['self', 'id'],
    )
    const trait = sf.decls[3]
    assert.ok(trait?.kind === 'type')
    assert.equal(fn(trait.members, 'get').body, null, 'a bodiless trait fn is a signature')
  })

  it('lowers an early-exit guard, a match if-chain with opaque pattern labels, and isolates closures', () => {
    const sf = lower(
      [
        '#[get("/users")]',
        'pub async fn handler(user: User) -> Result<Json<V>, APIError> {',
        '    if !user.is_server_owner() {',
        '        return Err(APIError::Forbidden("no".to_string()));',
        '    }',
        '    let level = match user.role {',
        '        Role::Admin | Role::Owner => { audit(); 2 }',
        '        _ => return Err(APIError::Forbidden(String::new())),',
        '    };',
        '    let Some(org) = lookup() else { return Err(APIError::NotFound) };',
        '    let check = |u: &User| { if !u.is_admin() { return false; } true };',
        '    // if !user.is_admin() { return Err(x) }',
        '    tracing::info!("if !user.is_admin() {{ return Err(x) }}");',
        '    Ok(Json(v))',
        '}',
      ].join('\n'),
    )
    assert.deepEqual(
      kinds(sf.topLevel),
      ['opaque:attribute_item'],
      'a sibling #[...] attribute stays opaque',
    )
    const body = fn(sf.decls, 'handler').body ?? []
    assert.deepEqual(kinds(body), ['if', 'if', 'assign', 'assign', 'expr', 'expr'])
    const [guard, arm1, letElse, closure] = body
    assert.ok(guard?.kind === 'if' && guard.test.kind === 'unary' && guard.test.op === '!')
    assert.deepEqual(kinds(guard.then), ['return'])
    assert.ok(arm1?.kind === 'if' && arm1.test.kind === 'binary')
    assert.equal(arm1.test.right.kind === 'opaque' && arm1.test.right.grammarType, 'match_pattern')
    assert.deepEqual(kinds(arm1.then), ['expr', 'expr'], 'a block arm runs its statements')
    const arm2 = arm1.otherwise[0]
    assert.ok(arm2?.kind === 'if' && arm2.test.kind === 'binary')
    assert.equal(arm2.test.left, arm1.test.left, 'every arm tests the one subject')
    assert.deepEqual(kinds(arm2.then), ['return'], 'a `return` arm lowers as a return statement')
    assert.deepEqual(arm2.otherwise, [], 'an exhaustive match never throws when unmatched')
    assert.ok(letElse?.kind === 'assign')
    assert.equal(
      letElse.targets[0]?.kind === 'opaque' && letElse.targets[0].grammarType,
      'tuple_struct_pattern',
    )
    assert.ok(closure?.kind === 'assign' && closure.value.kind === 'func')
    assert.deepEqual(
      kinds(closure.value.body),
      ['if', 'expr'],
      "a closure's `if` stays inside the closure",
    )
    const macro = body[4]
    assert.ok(macro?.kind === 'expr' && macro.expr.kind === 'call')
    assert.deepEqual(macro.expr.args, [], 'a macro token tree is unparsed input: no arguments')
  })
})

// ---- extractPolicyModel over a worker-parsed `.rs` fixture ---------------------------------------------------------

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

const HANDLERS = 'src/api/handlers/users.rs'
const FORBID = '        return Err(APIError::Forbidden("forbidden".to_string()));'
const FIXTURE: Readonly<Record<string, readonly string[]>> = {
  [HANDLERS]: [
    'use axum::{extract::State, Json};',
    'use crate::errors::APIError;',
    '',
    '#[utoipa::path(delete, path = "/api/v1/users/{id}")]',
    'pub async fn delete_user(session: Session, id: i32) -> Result<Json<()>, APIError> {',
    '    let user = session.user()?;',
    '    if !user.is_server_owner() {',
    FORBID,
    '    }',
    '    repo::remove_row(id).await?;',
    '    Ok(Json(()))',
    '}',
    '',
    'pub async fn update_user_role(session: Session, id: i32) -> Result<Json<()>, APIError> {',
    '    let user = session.user()?;',
    '    match user.role {',
    '        Role::Admin | Role::Owner => {}',
    '        _ => return Err(APIError::Forbidden("forbidden".to_string())),',
    '    }',
    '    repo::set_level(id).await?;',
    '    Ok(Json(()))',
    '}',
    '',
    'pub async fn list_users(session: Session) -> Result<Json<Vec<User>>, APIError> {',
    '    Ok(Json(repo::rows().await?))',
    '}',
    '',
    'pub async fn delete_user_closure(session: Session, id: i32) -> Result<Json<()>, APIError> {',
    '    let check = |u: &User| -> Result<(), APIError> {',
    '        if !u.is_server_owner() {',
    '            return Err(APIError::Forbidden("forbidden".to_string()));',
    '        }',
    '        Ok(())',
    '    };',
    '    repo::remove_row(id).await?;',
    '    Ok(Json(()))',
    '}',
    '',
    'pub async fn delete_user_text(session: Session, id: i32) -> Result<Json<()>, APIError> {',
    '    // if !user.is_server_owner() { return Err(APIError::Forbidden) }',
    '    let note = "if !user.is_server_owner() { return Err(APIError::Forbidden) }";',
    '    repo::remove_row(id).await?;',
    '    Ok(Json(()))',
    '}',
    '',
    'pub async fn delete_user_logged(session: Session, id: i32) -> Result<Json<()>, APIError> {',
    '    let user = session.user()?;',
    '    if !user.is_server_owner() {',
    '        tracing::warn!("not an owner");',
    '    }',
    '    repo::remove_row(id).await?;',
    '    Ok(Json(()))',
    '}',
    '',
    'pub async fn delete_org_member(session: Session, org: Org) -> Result<Json<()>, APIError> {',
    '    let user = session.user()?;',
    '    if !user.is_owner_of(&org) {',
    FORBID,
    '    }',
    '    Ok(Json(()))',
    '}',
    '',
    'pub async fn update_user_role_open(session: Session, id: i32) -> Result<Json<()>, APIError> {',
    '    let user = session.user()?;',
    '    match user.role {',
    '        Role::Guest => return Err(APIError::Forbidden("forbidden".to_string())),',
    '        _ => {}',
    '    }',
    '    Ok(Json(()))',
    '}',
  ],
}

function rustModel(): PolicyModel {
  const root = mkdtempSync(join(tmpdir(), 'kovo-polyglot-rust-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(FIXTURE)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return extractPolicyModel({ repoRoot: root, env: {} })
}

describe('extractPolicyModel on Rust handlers', () => {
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

  it('parses .rs through the grammar worker (never unsupported_language)', () => {
    const coverage = modelOf().syntaxCoverage
    assert.equal(coverage.parsed, 1, JSON.stringify(coverage))
    assert.equal(coverage['unparsed.unsupported_language'], 0, JSON.stringify(coverage))
    assert.equal(coverage['unparsed.parse_fault'], 0, JSON.stringify(coverage))
  })

  it('binds the early-exit predicate guard and the role match guard to their handlers', () => {
    assert.deepEqual(roles('delete_user'), ['owner'])
    assert.deepEqual(roles('update_user_role'), ['admin', 'owner'])
  })

  it('leaves closure-only, comment / string-only, non-exiting, value-argument and wildcard-grant shapes unguarded', () => {
    for (const symbol of [
      'list_users',
      'delete_user_closure',
      'delete_user_text',
      'delete_user_logged',
      'delete_org_member',
      'update_user_role_open',
    ]) {
      assert.deepEqual(roles(symbol), [], symbol)
    }
  })
})

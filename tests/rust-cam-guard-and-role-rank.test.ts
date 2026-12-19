/**
 * Rust guard-anchor declaration view and soft redirect rank soundness:
 *   (a) Rust `pub fn` / `pub async fn` / `pub(crate) async fn` handler anchors verify through the polyglot linkage and the
 *       parameter-bound verifier, while a no-deny inline guard, a discarded `Result` and a `return Ok(..)` mismatch arm
 *       fail closed (Rust denies only by a propagated `Err`);
 *   (b) a non-following member `302` never pairs against an owner `200` once the owner was itself redirected away on the
 *       same request (a followed landing, not a role-exclusive page);
 *   (c) a redirect-only reverse witness never inverts a declared, `403`-backed strict order, while a hard reverse `403`
 *       (or an undeclared side) still vetoes.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

import { createPersonaRankPort } from '../src/server/core/auth/persona-rank.ts'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import {
  languageOf,
  verifyDefinition,
} from '../src/server/discovery/audit/cam-guard-param-bound.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  type SequentialDenialExchange,
  recordSequential,
} from './helpers/live-denial-sequential.ts'

const FILES: Readonly<Record<string, readonly string[]>> = {
  'src/api/files.rs': [
    'pub async fn delete_file(user: User) -> Result<HttpResponse, ApiError> { // @inline-decl',
    '    if !user.is_admin() { // @inline-guard',
    '        return Err(ApiError::Forbidden);',
    '    }',
    '    Ok(HttpResponse::NoContent().finish())',
    '}',
    'pub fn purge(user: User) -> Result<HttpResponse, ApiError> { // @cmp-decl',
    '    if user.role != "admin" {',
    '        return Err(ApiError::Forbidden);',
    '    }',
    '    Ok(HttpResponse::NoContent().finish())',
    '}',
    'pub(crate) async fn leaky(user: User) -> Result<HttpResponse, ApiError> { // @leaky-decl',
    '    if user.role != "admin" { // @leaky-guard',
    '        log::info!("denied");',
    '    }',
    '    Ok(HttpResponse::NoContent().finish())',
    '}',
    'pub fn require_role(user: &User, role: &str) -> Result<(), ApiError> {',
    '    if user.role != role {',
    '        return Err(ApiError::Forbidden);',
    '    }',
    '    Ok(())',
    '}',
    'pub async fn wipe(user: User) -> Result<HttpResponse, ApiError> { // @param-decl',
    '    require_role(&user, "admin")?; // @param-call',
    '    Ok(HttpResponse::NoContent().finish())',
    '}',
    'pub async fn dropped(user: User) -> Result<HttpResponse, ApiError> { // @dropped-decl',
    '    let _ = require_role(&user, "admin");',
    '    Ok(HttpResponse::NoContent().finish())',
    '}',
    'pub async fn bare(user: User) -> Result<HttpResponse, ApiError> { // @bare-decl',
    '    require_role(&user, "admin");',
    '    Ok(HttpResponse::NoContent().finish())',
    '}',
    'pub fn lenient_role(user: &User, role: &str) -> Result<(), ApiError> {',
    '    if user.role != role {',
    '        return Ok(());',
    '    }',
    '    Ok(())',
    '}',
    'pub async fn lenient(user: User) -> Result<HttpResponse, ApiError> { // @lenient-decl',
    '    lenient_role(&user, "admin")?;',
    '    Ok(HttpResponse::NoContent().finish())',
    '}',
    'pub fn match_returns_ok(user: User) -> Result<(), ApiError> {',
    '    match user.role { Role::Admin | Role::Owner => {}, _ => return Ok(()) } // @match-ok',
    '    Ok(())',
    '}',
    'pub fn match_after_early_exit(user: User, cached: bool) -> Result<(), ApiError> {',
    '    if cached { return Ok(()); }',
    '    match user.role { Role::Admin | Role::Owner => {}, _ => return Err(ApiError::Forbidden) } // @match-after-exit',
    '    Ok(())',
    '}',
  ],
}

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-rust-cam-guard-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

function anchorOf(marker: string): string {
  for (const [rel, lines] of Object.entries(FILES)) {
    const i = lines.findIndex(l => l.endsWith(`// ${marker}`))
    if (i >= 0) return `${rel}:${i + 1}`
  }
  throw new Error(`marker ${marker}`)
}

describe('Rust guard anchors read declarations through the Rust declaration view', () => {
  const root = repo()
  const verify = (marker: string) =>
    verifyCamGuardAnchor(root, { anchor: anchorOf(marker), operationKey: 'DELETE /api/files' })

  it('maps `.rs` to the rust policy language', () => {
    assert.equal(languageOf('src/api/files.rs'), 'rust')
  })

  it('pub fn / pub async fn handler anchors bind their inline deny guard (declaration or guard line)', () => {
    for (const marker of ['@inline-decl', '@inline-guard', '@cmp-decl']) {
      const v = verify(marker)
      assert.equal(v.verified && v.premise.hostVerified, true, `${marker} ${JSON.stringify(v)}`)
      assert.equal(v.verified && v.requiredRole, 'admin', marker)
    }
  })

  it('a pub(crate) handler whose inline role check never exits fails closed', () => {
    for (const marker of ['@leaky-decl', '@leaky-guard'])
      assert.equal(verify(marker).verified, false, marker)
  })

  it('a Rust role match needs a denying default and must run before a successful return', () => {
    const { rules } = extractPolicyModel({ repoRoot: root, env: {} })
    for (const marker of ['@match-ok', '@match-after-exit']) {
      assert.ok(
        rules.some(r => `${r.file}:${r.line}` === anchorOf(marker)),
        marker,
      )
      assert.equal(verify(marker).verified, false, marker)
    }
  })

  it('a ?-propagated parameter-bound pub fn callee returning Err binds the role', () => {
    for (const marker of ['@param-decl', '@param-call']) {
      const v = verify(marker)
      assert.equal(v.verified && v.premise.hostVerified, true, `${marker} ${JSON.stringify(v)}`)
      assert.equal(v.verified && v.requiredRole, 'admin', marker)
    }
  })

  it('a discarded Result or a callee returning Ok on mismatch never binds the role', () => {
    for (const marker of ['@dropped-decl', '@bare-decl', '@lenient-decl'])
      assert.equal(verify(marker).verified, false, marker)
  })

  it('verifyDefinition reads a Rust `pub fn` head (rejected only when the language is not rust)', () => {
    const lines = FILES['src/api/files.rs']!
    const def = (language: 'rust' | 'go') => ({
      symbol: 'purge',
      rules: [{ line: 8, role: 'admin', language }],
    })
    assert.deepEqual(verifyDefinition(def('rust'), lines), {
      kind: 'verified',
      roles: ['admin'],
      line: 8,
    })
    assert.deepEqual(verifyDefinition(def('go'), lines), { kind: 'rejected', reason: 'name_only' })
  })
})

describe('a redirect-followed owner 200 never pairs against a non-following member 302', () => {
  const ORIGIN = 'http://app.local'
  let n = 0
  const page = (over: Partial<SequentialDenialExchange>): SequentialDenialExchange => ({
    exchangeId: `ex_${(n += 1)}`,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    status: 200,
    credKey: 'principal_a_user',
    tenant: 'acme',
    requestHeaders: { accept: 'text/html', cookie: 'sid=u' },
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<html><body>home</body></html>',
    ...over,
  })
  const redirect = (credKey: string) =>
    page({
      credKey,
      status: 302,
      requestHeaders: { accept: 'text/html', cookie: `sid=${credKey}` },
      responseHeaders: { location: '/dashboard' },
      responseBody: '',
    })

  it('records the page denial while the owner was never redirected (control)', () => {
    const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
    recordSequential(ledger, page({}))
    recordSequential(ledger, redirect('principal_a'))
    assert.equal(ledger.pairsRecorded, 1)
    assert.equal(ledger.pairs()[0]?.kind, 'page_denial')
  })

  it('refutes it once the owner itself was redirected away on the same request (either order)', () => {
    for (const ownerRedirectFirst of [true, false]) {
      const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
      if (ownerRedirectFirst) recordSequential(ledger, redirect('principal_a_user'))
      recordSequential(ledger, page({}))
      recordSequential(ledger, redirect('principal_a'))
      if (!ownerRedirectFirst) recordSequential(ledger, redirect('principal_a_user'))
      assert.equal(ledger.pairsRecorded, 0, `ownerRedirectFirst=${ownerRedirectFirst}`)
      assert.equal(ledger.witnesses().length, 0)
    }
  })

  it('keeps a hard member 403 against the same redirected owner', () => {
    const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
    recordSequential(ledger, redirect('principal_a_user'))
    recordSequential(ledger, page({}))
    recordSequential(
      ledger,
      page({
        credKey: 'principal_a',
        status: 403,
        requestHeaders: { accept: 'text/html', cookie: 'sid=a' },
      }),
    )
    assert.equal(ledger.pairsRecorded, 1)
  })

  it('never indexes an unauthenticated principal, including the ledger-local `none` spelling', () => {
    for (const anon of ['none', ' NONE ', 'anon', 'anonymous', 'unauthenticated', '']) {
      for (const side of ['owner', 'member'] as const) {
        const ledger = new LiveRoleDenialLedger({ custodyOf: () => [] })
        recordSequential(ledger, page(side === 'owner' ? { credKey: anon } : {}))
        recordSequential(ledger, redirect(side === 'member' ? anon : 'principal_a'))
        assert.equal(ledger.pairsRecorded, 0, `${side}=${JSON.stringify(anon)}`)
        assert.equal(ledger.witnesses().length, 0)
      }
    }
  })
})

describe('a redirect-only reverse witness never inverts a declared 403-backed order', () => {
  const ROLES: Readonly<Record<string, string | null>> = {
    admin: 'admin',
    user: 'member',
    opaque: null,
  }
  const w = (owner: string, member: string, status: number, path: string) => ({
    tenant: 't1',
    origin: 'http://app.local',
    method: 'GET',
    pathAndQuery: path,
    ownerExchange: { persona: owner },
    memberExchange: { persona: member, status },
  })
  const rank = (witnesses: ReturnType<typeof w>[]) =>
    createPersonaRankPort({ roleOf: p => ROLES[p] ?? null, witnesses })

  it('admin outranks user despite a reverse GET / 302 witness when a 403 witness backs it', () => {
    const port = rank([w('admin', 'user', 403, '/admin/users'), w('user', 'admin', 302, '/')])
    assert.equal(port.outranks('admin', 'user', 't1'), true)
    assert.equal(port.outranks('user', 'admin', 't1'), false)
  })

  it('a hard reverse 403 still vetoes the pair', () => {
    const port = rank([w('admin', 'user', 403, '/admin/users'), w('user', 'admin', 403, '/me')])
    assert.equal(port.outranks('admin', 'user', 't1'), false)
    assert.equal(port.outranks('user', 'admin', 't1'), false)
  })

  it('a soft reverse redirect still vetoes without 403 backing or a declared strict order', () => {
    const redirectOnly = rank([w('admin', 'user', 302, '/admin'), w('user', 'admin', 302, '/')])
    assert.equal(redirectOnly.outranks('admin', 'user', 't1'), false)
    const undeclared = rank([w('opaque', 'user', 403, '/x'), w('user', 'opaque', 302, '/')])
    assert.equal(undeclared.outranks('opaque', 'user', 't1'), false)
    const inverted = rank([w('user', 'admin', 403, '/x'), w('admin', 'user', 302, '/')])
    assert.equal(inverted.outranks('user', 'admin', 't1'), false)
  })

  it('a reverse witness of unknown status stays a hard veto', () => {
    const port = createPersonaRankPort({
      roleOf: p => ROLES[p] ?? null,
      witnesses: [
        w('admin', 'user', 403, '/admin/users'),
        { ...w('user', 'admin', 302, '/'), memberExchange: { persona: 'admin' } },
      ],
    })
    assert.equal(port.outranks('admin', 'user', 't1'), false)
  })
})

/**
 * Rust role `match` guards are allow sets (hermetic, <5s): a `match` whose granting arms also admit a non-privileged
 * role (`Role::Admin => {}, Role::Member => {}, _ => return Err(..)`) lets a member through, so it must yield no role
 * premise at all (as `allowSetRoles` vetoes a mixed list) rather than a host-verified `admin` premise with the member
 * arm silently dropped. Clean twin: an all-privileged `Role::Admin | Role::Owner` match keeps verifying.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { extractPolicyModel } from '../src/server/discovery/audit/policy-model-extractor.ts'

const REL = 'src/api/handlers/users.rs'
const DENY = '_ => return Err(APIError::Forbidden("forbidden".to_string()))'
const LINES: readonly string[] = [
  'use axum::{extract::State, Json};',
  'use crate::errors::APIError;',
  '',
  '#[utoipa::path(patch, path = "/api/v1/users/{id}/role")]',
  'pub async fn update_user_role(session: Session, id: i32) -> Result<Json<()>, APIError> {',
  '    let user = session.user()?;',
  `    match user.role { Role::Admin | Role::Owner => {}, ${DENY} } // @privileged-match`,
  '    repo::set_level(id).await?;',
  '    Ok(Json(()))',
  '}',
  '',
  '#[utoipa::path(patch, path = "/api/v1/users/{id}/note")]',
  'pub async fn update_user_note(session: Session, id: i32) -> Result<Json<()>, APIError> {',
  '    let user = session.user()?;',
  `    match user.role { Role::Admin => {}, Role::Member => {}, ${DENY} } // @mixed-match`,
  '    repo::set_note(id).await?;',
  '    Ok(Json(()))',
  '}',
]

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'rust-mixed-match-'))
  roots.push(root)
  mkdirSync(dirname(join(root, REL)), { recursive: true })
  writeFileSync(join(root, REL), `${LINES.join('\n')}\n`)
  return root
}

const lineOf = (marker: string): number => {
  const i = LINES.findIndex(l => l.includes(`// ${marker}`))
  assert.ok(i >= 0, marker)
  return i + 1
}

describe('Rust role match guards are all-privileged allow sets', () => {
  const root = repo()
  const rolesOf = (symbol: string): string[] => {
    const model = extractPolicyModel({ repoRoot: root, env: {} })
    return [
      ...new Set(model.rules.filter(r => r.enclosingSymbol === symbol).map(r => r.role)),
    ].sort()
  }
  const verify = (marker: string, path: string) =>
    verifyCamGuardAnchor(root, {
      anchor: `${REL}:${lineOf(marker)}`,
      operationKey: `PATCH ${path}`,
    })

  it('clean twin: an all-privileged match keeps its roles and host-verifies', () => {
    assert.deepEqual(rolesOf('update_user_role'), ['admin', 'owner'])
    const v = verify('@privileged-match', '/api/v1/users/{id}/role')
    assert.equal(v.verified, true, JSON.stringify(v))
  })

  it('a match granting a non-privileged role yields no role premise', () => {
    assert.deepEqual(rolesOf('update_user_note'), [])
    const v = verify('@mixed-match', '/api/v1/users/{id}/note')
    assert.equal(v.verified, false, `mixed-tier allow set verified: ${JSON.stringify(v)}`)
  })
})

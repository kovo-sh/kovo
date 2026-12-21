// @kernel
/**
 * BL-TIER0-BUGS S3: a root-level (`k === 1`) plain lowercase hyphenated deployment mount word
 * (`/app-context-root/docs.html -> 302`) is not a bare-object id, so it never vetoes a probe on
 * `/app-context-root/api/v1/items/10`. Deep (`k >= 2`) opaque tokens and root tokens carrying a digit or an uppercase
 * letter stay candidate grants. Corpus pin: `r305-bl-tier0-s3-bare-object-action-get-mount-prefix-fp` (reject).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { bareObjectActionGet } from '../src/server/kernel/support/bare-object-action-get.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

function redirectGet(path: string, probe: string): boolean {
  const x: TenancyCanaryExchange = {
    exchangeId: 'g',
    seq: 1,
    origin: 'http://127.0.0.1:4410',
    method: 'GET',
    path,
    status: 302,
    actorPersona: 'org_a_owner',
    actorTenant: 'tenant-a',
    responseHeaders: { location: '/' },
    responseBody: '',
  }
  const f = buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!
  return bareObjectActionGet(x, f, probe, () => x.responseBody ?? null)
}

describe('BL-TIER0 S3: root-level mount-prefix guard', () => {
  it('a root-level plain hyphenated mount word never vetoes a probe under the same mount', () => {
    assert.equal(
      redirectGet('/app-context-root/docs.html', '/app-context-root/api/v1/items/10'),
      false,
    )
    assert.equal(
      redirectGet('/app-context-root/login?next=1', '/app-context-root/api/v1/items/10'),
      false,
    )
  })

  it('clean twin: a deep (k >= 2) opaque token still vetoes', () => {
    assert.equal(redirectGet('/docs/long-opaque-token/share', '/docs/long-opaque-token/view'), true)
  })

  it('clean twin: a root-level token with digits still vetoes', () => {
    assert.equal(redirectGet('/a1b2c3d4e5f67890/share', '/a1b2c3d4e5f67890/docs/9'), true)
  })

  it('clean twin: a root-level token with uppercase letters still vetoes (raw case, not the folded segment)', () => {
    assert.equal(redirectGet('/OrgTokenAlphaBravo/share', '/OrgTokenAlphaBravo/docs/9'), true)
    assert.equal(redirectGet('/Team-Alpha-Workspace/share', '/Team-Alpha-Workspace/docs/9'), true)
  })

  it('clean twin: a root-level token with `_`, `@` or `.` still vetoes', () => {
    assert.equal(redirectGet('/team_alpha_workspace/share', '/team_alpha_workspace/docs/9'), true)
    assert.equal(redirectGet('/a@b/share', '/a@b/docs/9'), true)
    assert.equal(redirectGet('/team-alpha.workspace/share', '/team-alpha.workspace/docs/9'), true)
  })
})

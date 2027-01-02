// @kernel
/**
 * BL-TIER0-BUGS S3 / pmr-4f72fb9a7662: a root-level (`k === 1`) id-shaped segment stays a candidate target whatever its
 * spelling. A plain lowercase hyphenated root segment (`/app-context-root/...`, `/team-alpha-workspace/...`) is a
 * deployment mount prefix and a tenant slug alike; no wire fact tells them apart, so an acknowledged bare `GET` action
 * on it fails closed as a candidate grant. Corpus pins: `r305-bl-tier0-s3-bare-object-action-get-mount-prefix-fp`,
 * `r305-pmr-bare-get-root-slug-4f72fb9a7662-fp` (reject).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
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
  return bareObjectActionGet(x, f, probe, () => x.responseBody ?? null, { kind: 'none' })
}

describe('BL-TIER0 S3: a root-level segment is never dropped on spelling alone', () => {
  it('a root-level lowercase hyphenated tenant slug still vetoes (pmr-4f72fb9a7662)', () => {
    assert.equal(
      redirectGet('/team-alpha-workspace/setpublic', '/team-alpha-workspace/docs/9'),
      true,
    )
    assert.equal(
      redirectGet('/team-alpha-workspace/addmember?next=1', '/team-alpha-workspace/docs/9'),
      true,
    )
  })

  it('a root-level lowercase hyphenated mount word fails closed the same way (no wire proof it is shared)', () => {
    assert.equal(
      redirectGet('/app-context-root/docs.html', '/app-context-root/api/v1/items/10'),
      true,
    )
    assert.equal(
      redirectGet('/app-context-root/login?next=1', '/app-context-root/api/v1/items/10'),
      true,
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

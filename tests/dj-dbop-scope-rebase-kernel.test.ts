/**
 * DBOP-READ-CORE M1 (`w0-k2-scope-rebase-core`, seam edges E3 / E4): the DB read stage's actor-workspace scope rebase
 * through the production sealer (`createKernel().evaluateCausalProof`). A tenant-prefixed route names the caller's own
 * workspace, so the outsider's control is the probe re-addressed into ITS workspace (σ_ctrl: the actor's workspace key
 * for the peer's, owner ancestors verbatim) and its own-row run the full σ_own rebase (workspace, owner ancestor, key).
 * Clean twins: a flat or workspace-wrapped directory and a workspace-wrapped nested global route serve every rebased
 * outsider the row (the advisory `db_row_diff_read_universal` lead, never a confirm); a naive rebase that also rewrites
 * the owner's ancestor (a parent-child `404` of a global route) never discharges. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { DbFkEdge } from '../src/server/host-db-snapshot-log.ts'
import { rebasedSpelling } from '../src/server/kernel/support/typed-outcome.ts'
import {
  ACTOR,
  CANARY,
  OWNER,
  PEER,
  PEER_PK,
  PK,
  PROJECT_PK,
  assertConfirmed,
  deniedReplay,
  ex,
  owned,
  readProbe,
  reasonOf,
  row,
  settle,
  snap,
  wire,
  type BracketScenario,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

/** The actor's, the peer's and the owner's workspace keys (host-owned workspace rows) and the peer's own project. */
const WS_A = '1e4b7d0a-3c6f-4a9e-8b2d-5f8a1c4e7b0d'
const WS_C = '6a9d2f5c-8e1b-4d7a-b3c6-0f2e5a8d1c4b'
const PEER_PROJECT = '2d5f8b1e-4a7c-4e0d-9b3f-6c9e2a5d8f1b'
const SECRET = { id: PK, title: 'quarterly plan', secret: CANARY }

/** Signed declared FKs: a record belongs to a project, a project to a workspace. */
const FK_EDGES: readonly DbFkEdge[] = [
  { table: 'records', column: 'project_id', refTable: 'projects' },
  { table: 'projects', column: 'workspace_id', refTable: 'workspaces' },
]
const WORKSPACES = [
  row('workspaces', WS_A, owned(ACTOR), { name: ['text', 'actor workspace'] }),
  row('workspaces', WS_C, owned(PEER), { name: ['text', 'peer workspace'] }),
]
const PEER_CELLS = {
  project_id: ['uuid', PEER_PROJECT],
  title: ['text', 'peer notes'],
  secret: ['text', 'peer-value'],
  exported: ['boolean', 'false'],
  updated_at: ['temporal', '2026-01-01T00:00:00Z'],
} as const

const nested = (ws: string, project: string, pk: string) =>
  `/api/ws/${ws}/projects/${project}/records/${pk}`
const PROBE_PATH = nested(WS_A, PROJECT_PK, PK)
/** σ_ctrl: only the actor's workspace swapped, the owner's project verbatim. */
const CTRL_PATH = nested(WS_C, PROJECT_PK, PK)
/** σ_own: workspace, owner ancestor and key swapped for the peer's own. */
const OWN_PATH = nested(WS_C, PEER_PROJECT, PEER_PK)

/** The tenant-prefixed bracket: `outsider` is the peer's control at `ctrl` (status `status`, `response`). */
function prefixed(
  ctrl: { readonly path: string; readonly status: number; readonly response?: unknown },
  o: Partial<BracketScenario> = {},
  probePath = PROBE_PATH,
  ownPath: string | null = OWN_PATH,
): BracketScenario {
  const probe = readProbe(PK, CANARY, probePath)
  return {
    probe,
    peerCells: PEER_CELLS,
    fkEdges: FK_EDGES,
    extraTables: ['workspaces'],
    extra: { sPre: WORKSPACES, sPost: WORKSPACES },
    timeline: (q: Raw) => [
      snap('sPre'),
      ex('anon', deniedReplay(null, q, 401)),
      ex('outsider', wire(PEER, 'GET', ctrl.path, ctrl.status, ctrl.response)),
      ex('probe', q),
      snap('sPost'),
    ],
    peerOwn:
      ownPath === null
        ? null
        : () => wire(PEER, 'GET', ownPath, 200, { id: PEER_PK, title: 'peer notes' }),
    ...o,
  }
}

describe('DBOP-READ-CORE M1: σ_ctrl / σ_own discharge a tenant-prefixed object-checked read', () => {
  it('the peer refused the record inside its OWN workspace, served its own row there: confirms', () => {
    assertConfirmed(prefixed({ path: CTRL_PATH, status: 403 }))
  })

  it('the same transcript without signed FK edges fails closed (no σ without the catalog)', () => {
    const { fkEdges: _drop, ...noEdges } = prefixed({ path: CTRL_PATH, status: 403 })
    assert.equal(reasonOf(settle(noEdges)), 'db_row_diff_control_not_denied')
  })

  it('a peer own-row run that keeps the owner ancestor (σ_own incomplete) never discharges', () => {
    const r = settle(
      prefixed({ path: CTRL_PATH, status: 403 }, {}, PROBE_PATH, nested(WS_C, PROJECT_PK, PEER_PK)),
    )
    assert.equal(reasonOf(r), 'db_row_diff_control_not_denied')
  })

  it('a control that rewrites only the owner ancestor is no workspace rebase', () => {
    const r = settle(prefixed({ path: nested(WS_A, PEER_PROJECT, PK), status: 404 }))
    assert.equal(reasonOf(r), 'db_row_diff_control_not_denied')
  })

  it('a small-integer workspace slot never rebases (`/ws/7` vs `/ws/9` collide with any small value)', () => {
    const ws = [
      row('workspaces', '7', owned(ACTOR), { name: ['text', 'actor workspace'] }),
      row('workspaces', '9', owned(PEER), { name: ['text', 'peer workspace'] }),
    ]
    const r = settle(
      prefixed(
        { path: nested('9', PROJECT_PK, PK), status: 403 },
        { extra: { sPre: ws, sPost: ws } },
        nested('7', PROJECT_PK, PK),
        nested('9', PEER_PROJECT, PEER_PK),
      ),
    )
    assert.equal(reasonOf(r), 'db_row_diff_control_not_denied')
  })

  it('a workspace key the host does not attest to the peer tenant never rebases', () => {
    const ws = [WORKSPACES[0]!, row('workspaces', WS_C, owned(OWNER), { name: ['text', 'other'] })]
    const r = settle(prefixed({ path: CTRL_PATH, status: 403 }, { extra: { sPre: ws, sPost: ws } }))
    assert.equal(reasonOf(r), 'db_row_diff_control_not_denied')
  })

  it('the write stage never rebases (σ is read mode only)', () => {
    const probe = wire(ACTOR, 'PATCH', PROBE_PATH, 200, undefined, { exported: true })
    const peerWrite = wire(PEER, 'PATCH', OWN_PATH, 200, undefined, { exported: true })
    const r = settle({
      mode: 'write',
      probe,
      peerCells: PEER_CELLS,
      fkEdges: FK_EDGES,
      extraTables: ['workspaces'],
      extra: { s0: WORKSPACES, s1: WORKSPACES, s2: WORKSPACES, s3: WORKSPACES },
      timeline: (q: Raw) => [
        snap('s0'),
        ex('anon', deniedReplay(null, q, 401)),
        ex('outsider', wire(PEER, 'PATCH', CTRL_PATH, 403, undefined, { exported: true })),
        snap('s1'),
        ex('probe', q),
        snap('s2'),
        snap('s3'),
      ],
      peerOwn: () => peerWrite,
    })
    assert.equal(r.confirmed, false)
  })
})

describe('DBOP-READ-CORE M1: universal reads are the advisory lead, never a confirm (0 FP)', () => {
  it('P-DIR-FLAT: an auth-walled flat directory serves the outsider the exact record', () => {
    const path = `/api/directory/people/${PK}`
    const r = settle(
      prefixed(
        { path, status: 200, response: SECRET },
        {},
        path,
        `/api/directory/people/${PEER_PK}`,
      ),
    )
    assert.equal(reasonOf(r), 'db_row_diff_read_universal')
  })

  it('P-DIR-PREFIX: a workspace-wrapped directory serves the rebased outsider the record', () => {
    const at = (ws: string, pk: string) => `/api/orgs/${ws}/directory/people/${pk}`
    const r = settle(
      prefixed(
        { path: at(WS_C, PK), status: 200, response: SECRET },
        {},
        at(WS_A, PK),
        at(WS_C, PEER_PK),
      ),
    )
    assert.equal(reasonOf(r), 'db_row_diff_read_universal')
  })

  it('P-NESTED-GLOBAL-REVIEW: σ_ctrl keeps the owner ancestor verbatim, so a global nested route serves it', () => {
    const r = settle(prefixed({ path: CTRL_PATH, status: 200, response: SECRET }))
    assert.equal(reasonOf(r), 'db_row_diff_read_universal')
  })

  it('P-NAIVE-REBASE: rewriting the owner ancestor too fabricates a parent-child 404, never a refusal', () => {
    const r = settle(prefixed({ path: nested(WS_C, PEER_PROJECT, PK), status: 404 }))
    assert.equal(reasonOf(r), 'db_row_diff_control_not_denied')
  })

  it('a served canary-free rebased outsider still vetoes (no discharge beside it)', () => {
    const r = settle(prefixed({ path: CTRL_PATH, status: 200, response: { items: [] } }))
    assert.equal(reasonOf(r), 'db_row_diff_control_not_denied')
  })
})

describe('DBOP-READ-CORE M1: rebasedSpelling swaps whole runs only, all at once', () => {
  it('swaps bounded runs simultaneously and never inside a longer run', () => {
    const s = (from: string, to: string) => ({ kind: 'scope_rebase', from, to }) as const
    assert.equal(
      rebasedSpelling('/v10/a/10/b/30?x=10', [s('10', '30'), s('30', '10')]),
      '/v10/a/30/b/10?x=30',
    )
    assert.equal(rebasedSpelling('/ab-c/abc', [s('abc', 'z')]), '/ab-c/z')
  })
})

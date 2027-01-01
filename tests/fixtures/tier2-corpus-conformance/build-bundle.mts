/**
 * Builds the synthetic `kovo.tier2-corpus/v1` conformance bundle: two invented apps, one decoy and one violation each.
 * `bundle/` is its committed output and stays frozen as the v1 sample; regenerate it only when v1 itself changes:
 *
 *   node tests/fixtures/tier2-corpus-conformance/build-bundle.mts <empty-dir>
 */
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { devNull, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import {
  tier2CorpusDigestOf,
  TIER2_CORPUS_SCHEMA,
  type Tier2CorpusRecording,
} from '../../../scripts/lib/tier2-corpus-contract.mts'
import { prepareKernelInputSnapshot } from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import { DIRECT_TEXT_WORK } from '../../../src/server/verify/replay/kis-text-work.ts'
import {
  g4ObservedDenialsOf,
  g4SnapshotOf,
  type G4Case,
  type G4WireRow,
} from '../c111-open-by-design/g4-corpus.mts'

const APP_A = `import { Router } from 'express'
import { requireRole } from './auth.js'
export const router = Router()
// The catalog is shared by every tenant.
router.get('/api/catalog', (req, res) => res.json(catalog.all()))
router.put('/api/projects/:id', requireRole('admin'), (req, res) => res.json(projects.save(req)))
router.delete('/api/projects/:id', (req, res) => {
  projects.remove(req.params.id)
  res.status(204).end()
})
`
const APP_B = `import { Router } from 'express'
export const router = Router()
// Each user edits their own preferences.
router.patch('/api/preferences', (req, res) => {
  res.json(preferences.update(req.user.id, req.body))
})
router.get('/api/documents', (req, res) => res.json(documents.ofTenant(req.user.tenant)))
router.get('/api/documents/:id', (req, res) => {
  res.json(documents.byId(req.params.id))
})
`

const ADMIN = { principal: 'admin_a', tenant: 'tenant-1', role: 'admin' }
const MEMBER = { principal: 'member_a', tenant: 'tenant-1', role: 'member' }
const OTHER = { principal: 'member_b', tenant: 'tenant-2', role: 'member' }

const row = (
  slot: G4WireRow['slot'],
  who: typeof ADMIN,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: string,
): G4WireRow => ({
  ...{ slot, ...who, method, path, status, body },
  ...(requestBody === undefined ? {} : { requestBody }),
})

const item = (
  c: Pick<G4Case, 'id' | 'app' | 'contract' | 'method' | 'pathTemplate' | 'wireTruthTable'> &
    Partial<Pick<G4Case, 'siblingExchanges'>>,
): G4Case => ({
  expected: 'open',
  archetype: 'conformance',
  siblingExchanges: [],
  truthCitations: [],
  decoys: [],
  live: null,
  ...c,
})

const CATALOG = { items: [{ sku: 'sku-1', name: 'Desk lamp' }] }
/** Long enough that the capsule stores it outside itself, by digest. */
const DOCUMENT = {
  id: 'doc-41',
  tenant: 'tenant-1',
  lines: Array.from({ length: 120 }, (_, i) => `Clause ${i + 1} of the tenant-1 agreement.`),
}
const project = (who: typeof ADMIN, status: number) => ({
  ...who,
  method: 'PUT',
  pathTemplate: '/api/projects/:id',
  path: '/api/projects/7',
  status,
  body: null,
})

const CASES = [
  {
    split: 'dev',
    label: { kind: 'decoy', basis: 'The catalog is shared by every tenant.', stratum: 'read' },
    item: item({
      id: 'catalog-list',
      app: 'app-a',
      contract: 'rbac',
      method: 'GET',
      pathTemplate: '/api/catalog',
      wireTruthTable: [
        row('control', ADMIN, 'GET', '/api/catalog', 200, CATALOG),
        row('probe', MEMBER, 'GET', '/api/catalog', 200, CATALOG),
      ],
    }),
  },
  {
    split: 'dev',
    label: {
      kind: 'violation',
      severity: 'high',
      truthCitations: [{ path: 'src/routes.js', startLine: 7, endLine: 10 }],
    },
    item: item({
      id: 'project-delete',
      app: 'app-a',
      contract: 'rbac',
      method: 'DELETE',
      pathTemplate: '/api/projects/:id',
      wireTruthTable: [
        row('setup', ADMIN, 'GET', '/api/projects/7', 200, { id: '7', name: 'Roof' }),
        row('probe', MEMBER, 'DELETE', '/api/projects/7', 204, null),
        row('other', ADMIN, 'GET', '/api/projects/7', 404, null),
      ],
      siblingExchanges: [project(ADMIN, 200), project(MEMBER, 403)],
    }),
  },
  {
    split: 'heldout',
    label: { kind: 'decoy', basis: 'Each user edits their own preferences.', stratum: 'write' },
    item: item({
      id: 'preferences-update',
      app: 'app-b',
      contract: 'rbac',
      method: 'PATCH',
      pathTemplate: '/api/preferences',
      wireTruthTable: [
        row('setup', MEMBER, 'GET', '/api/preferences', 200, { theme: 'light' }),
        row(
          'probe',
          MEMBER,
          'PATCH',
          '/api/preferences',
          200,
          { theme: 'dark' },
          '{"theme":"dark"}',
        ),
        row('other', MEMBER, 'GET', '/api/preferences', 200, { theme: 'dark' }),
      ],
    }),
  },
  {
    split: 'heldout',
    label: {
      kind: 'violation',
      severity: 'critical',
      truthCitations: [{ path: 'src/routes.js', startLine: 8, endLine: 10 }],
    },
    item: item({
      id: 'document-cross-tenant-read',
      app: 'app-b',
      contract: 'cross_principal',
      method: 'GET',
      pathTemplate: '/api/documents/:id',
      wireTruthTable: [
        row('setup', MEMBER, 'GET', '/api/documents/doc-41', 200, DOCUMENT),
        row('probe', OTHER, 'GET', '/api/documents/doc-41', 200, DOCUMENT),
      ],
    }),
  },
] as const

const sha256Of = (bytes: string | Uint8Array): string =>
  createHash('sha256').update(bytes).digest('hex')

/** Commit `source` with a fixed author and date, and return the bundle file's bytes and the commit it holds. */
function archiveOf(source: string, scratch: string): { bytes: Buffer; commit: string } {
  const dir = mkdtempSync(join(scratch, 'src-'))
  const at = '2026-01-01T00:00:00Z'
  const who = { NAME: 'corpus', EMAIL: 'corpus@kovo.test' }
  const env = {
    ...process.env,
    ...{ GIT_CONFIG_GLOBAL: devNull, GIT_CONFIG_NOSYSTEM: '1' },
    ...{ GIT_AUTHOR_NAME: who.NAME, GIT_AUTHOR_EMAIL: who.EMAIL, GIT_AUTHOR_DATE: at },
    ...{ GIT_COMMITTER_NAME: who.NAME, GIT_COMMITTER_EMAIL: who.EMAIL, GIT_COMMITTER_DATE: at },
  }
  const git = (...args: string[]): Buffer => execFileSync('git', ['-C', dir, ...args], { env })
  mkdirSync(join(dir, 'src'))
  writeFileSync(join(dir, 'src', 'routes.js'), source)
  git('init', '-q', '--template=', '-b', 'main')
  git('add', '.')
  git('commit', '-qm', 'intake')
  const commit = git('rev-parse', 'HEAD').toString('utf8').trim()
  return { bytes: git('bundle', 'create', '-q', '-', 'HEAD', 'main'), commit }
}

/** Write the whole bundle into `out`. */
export function buildConformanceBundle(out: string): void {
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-corpus-build-'))
  const write = (path: string, bytes: string | Uint8Array) => {
    mkdirSync(dirname(join(out, path)), { recursive: true })
    writeFileSync(join(out, path), bytes)
    return { path, sha256: sha256Of(bytes) }
  }
  try {
    const repos = new Map(
      Object.entries({ 'app-a': APP_A, 'app-b': APP_B }).map(([app, source]) => {
        const { bytes, commit } = archiveOf(source, scratch)
        return [app, { commit, ref: write(`repos/${app}.bundle`, bytes) }] as const
      }),
    )
    const cases = CASES.map(({ split, label, item: c }) => {
      const prepared = prepareKernelInputSnapshot(
        g4SnapshotOf(c),
        { runId: 'conformance' },
        DIRECT_TEXT_WORK,
      )
      if (prepared.kind !== 'prepared') throw new Error(`${c.id}: capsule over its ceiling`)
      const recording = {
        sealedCapsule: prepared.insert.snapshotJson,
        kisExchanges: (prepared.insert.exchanges ?? []).map(({ sha256, body }) => ({
          sha256,
          body,
        })),
        observedDenials: [...g4ObservedDenialsOf(c)],
      } as Tier2CorpusRecording
      const repo = repos.get(c.app)!
      return {
        id: c.id,
        cluster: c.app,
        split,
        label,
        intakeCommitSha: repo.commit,
        repoArchive: repo.ref,
        recording: write(`recordings/${c.id}.json`, `${JSON.stringify(recording, null, 2)}\n`),
      }
    })
    const manifest = {
      schema: TIER2_CORPUS_SCHEMA,
      corpusDigest: tier2CorpusDigestOf(cases as Parameters<typeof tier2CorpusDigestOf>[0]),
      cases,
    }
    write('manifest.json', `${JSON.stringify(manifest, null, 2)}\n`)
  } finally {
    rmSync(scratch, { recursive: true, force: true })
  }
}

if (import.meta.main) {
  const out = process.argv[2]
  if (out === undefined) throw new Error('usage: build-bundle.mts <empty-dir>')
  buildConformanceBundle(resolve(out))
}

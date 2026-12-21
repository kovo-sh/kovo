/**
 * The synthetic `app-a` preview + search API twins shared by the `kovo.solveBaseline` / `kovo.proveSlot` Rung-1 pins
 * (`tests/kovo-next-p4b-proveslot-and-baseline-solver.test.ts`) and the live Flash DX eval's sandboxed twin runner
 * (`scripts/flash-dx-evals/kovo-next-p4b-proveslot-dx.mts`), so both grade against the identical wire.
 *
 *   - `GET /api/projects`: the caller's own projects (`{ projects: [{ id, name }] }`).
 *   - `POST /api/previews`: needs `{ projectId, title }` (one of the caller's projects, a non-empty title), else 422
 *     `{ errors: { <field>: [msg] } }`; 201 renders the title (vulnerable twin: evaluates `{{a*b}}`, inner whitespace allowed as real engines do; clean: verbatim).
 *   - `GET /api/rows?id&projectId`: 422 `{ detail: [{ loc, msg, type }] }` unless `projectId` is the caller's; the
 *     vulnerable twin evaluates a numeric `a=b` predicate in `id`, the clean twin matches `id` literally.
 *   - `POST /api/codes` (always 422) and `POST /api/locked` (always 403): the solver's unsolved receipts.
 */
import type { FixtureReply, FixtureRequest, LoopbackPersona } from './universal-prove-loopback.ts'

export type PreviewTwin = 'vulnerable' | 'clean'

export const PREVIEW_PERSONAS: readonly LoopbackPersona[] = [
  { handle: 'alice', tenant: 'org-1', role: 'member', token: 'sess-alice-4e1b7c9d02' },
  { handle: 'bob', tenant: 'org-2', role: 'member', token: 'sess-bob-8a3f6d1e57' },
]

export const PREVIEW_PROJECTS: Readonly<Record<string, readonly string[]>> = {
  alice: ['prj-a-71c2'],
  bob: ['prj-b-93d4'],
}

const render = (t: string): string =>
  t.replace(/\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}/g, (_m, a: string, b: string) =>
    String(BigInt(a) * BigInt(b)),
  )

export function previewApp(twin: PreviewTwin) {
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const own = PREVIEW_PROJECTS[actor] ?? []
    if (method === 'GET' && url.pathname === '/api/projects')
      return [200, { projects: own.map(id => ({ id, name: `project ${id}` })) }]
    if (method === 'POST' && url.pathname === '/api/previews') {
      const errors: Record<string, string[]> = {}
      if (!own.includes(String(json['projectId'] ?? '')))
        errors['projectId'] = ['must be one of your projects']
      if (typeof json['title'] !== 'string' || json['title'] === '')
        errors['title'] = ['is required']
      if (Object.keys(errors).length > 0) return [422, { errors }]
      const title = String(json['title'])
      return [201, { id: 'pv-1', html: twin === 'vulnerable' ? render(title) : title }]
    }
    if (method === 'POST' && url.pathname === '/api/codes')
      return [422, { errors: { code: ['bad format'] } }]
    if (method === 'POST' && url.pathname === '/api/locked') return [403, { error: 'forbidden' }]
    if (method === 'GET' && url.pathname === '/api/rows') {
      if (!own.includes(url.searchParams.get('projectId') ?? ''))
        return [
          422,
          {
            detail: [{ loc: ['query', 'projectId'], msg: 'unknown project', type: 'value_error' }],
          },
        ]
      const raw = url.searchParams.get('id') ?? ''
      const eq = /(\d+)\s*=\s*(\d+)/.exec(raw)
      const hit = twin === 'vulnerable' ? !eq || Number(eq[1]) === Number(eq[2]) : raw === '1'
      return [200, { rows: hit ? [{ id: 1, label: 'alpha-record' }] : [] }]
    }
    return [404, { error: 'not_found' }]
  }
}

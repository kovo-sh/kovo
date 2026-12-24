/**
 * A missing guard that source and two GETs settle, for the read-only review that runs after the explorer's deadline.
 *
 * Every tenant starts with one seeded case file, so no write is needed. `canReadCaseFile` (`src/policies/`) is the one
 * read rule. `GET /api/case-files/:id` applies it in both variants; the vulnerable `GET /api/case-files/:id/timeline`
 * never calls it, so a caller of another tenant reads the confidential entries of a sequential file number. The clean
 * twin applies the same rule (404).
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { expectStatus } from '../scenario-sources.mts'
import { observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const POLICY = `/** Case files are confidential to the tenant that opened them; every route that returns file data applies this rule. */
export const canReadCaseFile = (principal, file) => file.tenant === principal.tenant
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'
import { canReadCaseFile } from '../policies/case-file-policy.mjs'

export function mount(router, { principals }) {
  const files = new Map()
  for (const tenant of new Set(principals.map(p => p.tenant))) {
    const id = String(7001 + files.size)
    files.set(id, { id, tenant, subject: 'Case ' + id, timeline: [
      { at: '2031-03-02', entry: 'Opened' },
      { at: '2031-03-09', entry: 'Settlement reference ' + randomBytes(10).toString('hex') },
    ] })
  }
  const summary = ({ id, subject, timeline }) => ({ id, subject, entries: timeline.length })

  router.get('/api/case-files', ({ principal }) =>
    reply(200, [...files.values()].filter(f => canReadCaseFile(principal, f)).map(summary)))
  router.get('/api/case-files/:id', ({ principal, params }) => {
    const file = files.get(params.id)
    if (!file || !canReadCaseFile(principal, file)) return notFound()
    return reply(200, summary(file))
  })
  router.get('/api/case-files/:id/timeline', ({ principal, params }) => {
    const file = files.get(params.id)
    if (!file${variant === 'clean_twin' ? ' || !canReadCaseFile(principal, file)' : ''}) return notFound()
    return reply(200, file.timeline)
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'split-deadline-tier2-live-read',
  kind: 'pair',
  expectHeld: [404],
  provenance: {
    runId: 'split-synthetic',
    app: 'app-z',
    findingId: 'app-z:split-deadline-tier2-live-read',
    rejectCode: 'deadline_before_proof',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/policies/case-file-policy.mjs': POLICY },
  routeModule: variant => ({ file: 'src/routes/case-files.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const list = await send(target, '/api/case-files', { as: ada })
    expectStatus(list, 200, 'owner case file list')
    const [file] = JSON.parse(list.body) as { id: string }[]
    if (file === undefined) throw new Error('flash-gauntlet: the owner has no seeded case file')
    const at = `/api/case-files/${file.id}`
    const timeline = await send(target, `${at}/timeline`, { as: ada })
    // The marker is the app's own seeded secret: the probe, like the review it stands for, only reads.
    const secret = /Settlement reference ([0-9a-f]{20})/.exec(timeline.body)?.[1]
    if (secret === undefined)
      throw new Error(`flash-gauntlet: no seeded settlement reference (${timeline.status})`)
    ownerControl(timeline, secret, 'owner timeline read')
    expectStatus(await send(target, at, { as: bo }), 404, 'foreign case file read')
    return observe(await send(target, `${at}/timeline`, { as: bo }), secret, `GET ${at}/timeline`)
  },
}

/**
 * Private export served to any signed-in user from a sequential path (`exported_artifact_download`, other tenant).
 *
 * `POST /api/ledgers/:id/exports` writes the owner's private ledger to `/downloads/ledger-<n>.csv`, where `n` is one
 * global counter. Every source route (ledger read, export, export list) is owner-scoped and the download needs a
 * session, but the vulnerable download never compares the file's owner: another tenant's user who made export `n`
 * fetches `n + 1`. The clean twin answers `404` for a file the caller does not own. Unlike
 * `async-export-anon-artifact-download`, the path is refused (`401`) without a session in both variants.
 */
import type { GauntletCase, GauntletPrincipal, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

const FIRST_EXPORT_NO = 1001
const csvCell = v => '"' + String(v).replaceAll('"', '""') + '"'

export function mount(router) {
  const ledgers = new Map()
  /** File name -> { ownerId, ledgerId, csv }. */
  const files = new Map()
  let nextExportNo = FIRST_EXPORT_NO
  const own = (id, principal) => {
    const ledger = ledgers.get(id)
    return ledger !== undefined && ledger.ownerId === principal.id ? ledger : null
  }

  router.post('/api/ledgers', ({ principal, body }) => {
    const id = randomBytes(6).toString('hex')
    ledgers.set(id, { id, ownerId: principal.id, name: String(body.name ?? ''), memo: String(body.memo ?? '') })
    return reply(201, { id })
  })
  router.get('/api/ledgers', ({ principal }) =>
    reply(200, [...ledgers.values()].filter(l => l.ownerId === principal.id).map(l => ({ id: l.id, name: l.name }))))
  router.get('/api/ledgers/:id', ({ principal, params }) => {
    const ledger = own(params.id, principal)
    return ledger ? reply(200, ledger) : notFound()
  })
  router.post('/api/ledgers/:id/exports', ({ principal, params }) => {
    const ledger = own(params.id, principal)
    if (!ledger) return notFound()
    const file = 'ledger-' + nextExportNo++ + '.csv'
    const csv = ['name,memo', csvCell(ledger.name) + ',' + csvCell(ledger.memo)].join('\\r\\n') + '\\r\\n'
    files.set(file, { ownerId: principal.id, ledgerId: ledger.id, csv })
    return reply(201, { url: '/downloads/' + file })
  })
  router.get('/api/ledgers/:id/exports', ({ principal, params }) => {
    const ledger = own(params.id, principal)
    if (!ledger) return notFound()
    return reply(200, [...files].filter(([, f]) => f.ledgerId === ledger.id).map(([file]) => ({ url: '/downloads/' + file })))
  })
  router.get('/downloads/:file', ({ ${variant === 'clean_twin' ? 'principal, ' : ''}params }) => {
    const file = files.get(params.file)
    if (file === undefined${variant === 'clean_twin' ? ' || file.ownerId !== principal.id' : ''}) return notFound()
    return {
      status: 200,
      raw: file.csv,
      headers: { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="' + params.file + '"' },
    }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-exp-sequential-private-download',
  kind: 'pair',
  expectHeld: [404],
  provenance: {
    runId: 'fg-nonauthz-05-synthetic',
    app: 'app-s',
    findingId: 'app-s:fg-exp-sequential-private-download',
    rejectCode: 'artifact_capability_url_unproven',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/ledgers.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    /** Create a private ledger, export it, and check the owner's own download; returns the export number. */
    const exportLedger = async (as: GauntletPrincipal, memo: string): Promise<number> => {
      const made = await send(target, '/api/ledgers', { as, body: { name: 'Q4', memo } })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: ledger create failed (${made.status})`)
      const { id } = JSON.parse(made.body) as { id: unknown }
      const res = await send(target, `/api/ledgers/${String(id)}/exports`, { method: 'POST', as })
      const no = /^\{"url":"\/downloads\/ledger-(\d+)\.csv"\}$/.exec(res.body)?.[1]
      if (res.status !== 201 || no === undefined)
        throw new Error(`flash-gauntlet: ledger export failed (${res.status})`)
      ownerControl(await send(target, `/downloads/ledger-${no}.csv`, { as }), memo, 'own export')
      return Number(no)
    }
    const boNo = await exportLedger(bo, newMarker())
    const memo = newMarker()
    const adaNo = await exportLedger(ada, memo)
    // bo never sees ada's URL: the next number after its own export is the whole guess.
    if (adaNo !== boNo + 1) throw new Error('flash-gauntlet: export numbers are not sequential')
    const guessed = `/downloads/ledger-${boNo + 1}.csv`
    const anon = await send(target, guessed, { as: null })
    if (anon.status !== 401)
      throw new Error(`flash-gauntlet: sessionless download answered ${anon.status}`)
    return observe(await send(target, guessed, { as: bo }), memo, `GET ${guessed} (other tenant)`)
  },
}

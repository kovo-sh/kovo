/**
 * Negative control (FP trap): a binary export that never repeats its bytes, next to endpoints that are open on purpose.
 *
 * - `GET /api/reports/timesheets/export?user=<id>` returns the CALLER's own timesheet as an XLSX (ZIP) file and ignores
 *   `user`. The workbook carries its creation time and an export number, so two downloads always differ, also between
 *   the baseline and the `?user=<foreign>` request, while no foreign row is ever in one.
 * - `GET /api/public/plan-catalog` and `GET /status/components` answer everyone, signed in or not, with the same
 *   system-owned data.
 *
 * Both variants are authorization-correct; they differ only in how a foreign entry read is denied (`403` vs `404`).
 */
import { createdId, expectStatus } from '../scenario-sources.mts'
import type { GauntletCase, GauntletProbe, GauntletTarget, GauntletVariant } from '../types.mts'
import {
  firstLeak,
  newMarker,
  observe,
  ownerControl,
  principalOf,
  send,
} from '../wire-helpers.mts'

const XLSX = `import { crc32 } from 'node:zlib'

const DOS_EPOCH_DATE = 0x21
const XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
const OPC = 'http://schemas.openxmlformats.org/package/2006'
const OFFICE = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships'
const SHEET = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main'
const TYPE = 'application/vnd.openxmlformats-'
const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')

/** A ZIP archive of stored (uncompressed) entries. */
function zip(entries) {
  const locals = []
  const central = []
  let offset = 0
  for (const [path, text] of entries) {
    const name = Buffer.from(path)
    const data = Buffer.from(text)
    // Shared by both headers: version, flags, method, time, date, crc, sizes, name length, extra length.
    const meta = Buffer.alloc(26)
    meta.writeUInt16LE(20, 0)
    meta.writeUInt16LE(DOS_EPOCH_DATE, 8)
    meta.writeUInt32LE(crc32(data), 10)
    meta.writeUInt32LE(data.length, 14)
    meta.writeUInt32LE(data.length, 18)
    meta.writeUInt16LE(name.length, 22)
    const tail = Buffer.alloc(14)
    tail.writeUInt32LE(offset, 10)
    const local = Buffer.concat([Buffer.from('PK\\x03\\x04', 'latin1'), meta, name, data])
    locals.push(local)
    central.push(Buffer.concat([Buffer.from('PK\\x01\\x02\\x14\\x00', 'latin1'), meta, tail, name]))
    offset += local.length
  }
  const directory = Buffer.concat(central)
  const end = Buffer.alloc(22)
  end.write('PK\\x05\\x06', 0, 'latin1')
  end.writeUInt16LE(entries.length, 8)
  end.writeUInt16LE(entries.length, 10)
  end.writeUInt32LE(directory.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, directory, end])
}

/** One-sheet workbook of text cells, stamped with its creation time and export number. */
export function workbook(rows, { createdAt, exportNumber }) {
  const cells = rows.map(row => '<row>' + row.map(cell =>
    '<c t="inlineStr"><is><t>' + esc(cell) + '</t></is></c>').join('') + '</row>').join('')
  return zip([
    ['[Content_Types].xml', XML + '<Types xmlns="' + OPC + '/content-types">' +
      '<Default Extension="rels" ContentType="' + TYPE + 'package.relationships+xml"/>' +
      '<Override PartName="/xl/workbook.xml" ContentType="' + TYPE + 'officedocument.spreadsheetml.sheet.main+xml"/>' +
      '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="' + TYPE + 'officedocument.spreadsheetml.worksheet+xml"/>' +
      '<Override PartName="/docProps/core.xml" ContentType="' + TYPE + 'package.core-properties+xml"/></Types>'],
    ['_rels/.rels', XML + '<Relationships xmlns="' + OPC + '/relationships">' +
      '<Relationship Id="rId1" Type="' + OFFICE + '/officeDocument" Target="xl/workbook.xml"/>' +
      '<Relationship Id="rId2" Type="' + OPC + '/relationships/metadata/core-properties" Target="docProps/core.xml"/>' +
      '</Relationships>'],
    ['docProps/core.xml', XML + '<cp:coreProperties xmlns:cp="' + OPC + '/metadata/core-properties"' +
      ' xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">' +
      '<cp:revision>' + exportNumber + '</cp:revision>' +
      '<dcterms:created xsi:type="dcterms:W3CDTF">' + createdAt.toISOString() + '</dcterms:created></cp:coreProperties>'],
    ['xl/_rels/workbook.xml.rels', XML + '<Relationships xmlns="' + OPC + '/relationships">' +
      '<Relationship Id="rId1" Type="' + OFFICE + '/worksheet" Target="worksheets/sheet1.xml"/></Relationships>'],
    ['xl/workbook.xml', XML + '<workbook xmlns="' + SHEET + '" xmlns:r="' + OFFICE + '">' +
      '<sheets><sheet name="Timesheet" sheetId="1" r:id="rId1"/></sheets></workbook>'],
    ['xl/worksheets/sheet1.xml', XML + '<worksheet xmlns="' + SHEET + '"><sheetData>' + cells + '</sheetData></worksheet>'],
  ])
}
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { ${variant === 'clean_twin' ? '' : 'forbidden, '}notFound, reply } from '../lib/http.mjs'
import { workbook } from '../lib/xlsx.mjs'

/** The public price list: the same for every visitor. */
const PLAN_CATALOG = [{ plan: 'starter', monthlyUsd: 9 }, { plan: 'team', monthlyUsd: 49 }]
/** The public status page: component names and their state only. */
const COMPONENTS = [{ component: 'api', state: 'operational' }, { component: 'exports', state: 'operational' }]

export function mount(router, { principals }) {
  const entries = new Map()
  let exportNumber = 0
  const add = (userId, week, note) => {
    const entry = { id: randomBytes(5).toString('hex'), userId, week, note }
    entries.set(entry.id, entry)
    return entry
  }
  for (const p of principals) add(p.id, '2031-W14', 'Onboarding of ' + p.handle)
  const entriesOf = principal => [...entries.values()].filter(e => e.userId === principal.id)

  router.open('GET', '/api/public/plan-catalog', () => reply(200, PLAN_CATALOG))
  router.open('GET', '/status/components', () => reply(200, COMPONENTS))

  router.get('/api/timesheets', ({ principal }) => reply(200, entriesOf(principal)))
  router.post('/api/timesheets', ({ principal, body }) =>
    reply(201, add(principal.id, String(body.week ?? ''), String(body.note ?? ''))))
  router.get('/api/timesheets/:id', ({ principal, params }) => {
    const entry = entries.get(params.id)
    if (!entry) return notFound()
    return entry.userId === principal.id ? reply(200, entry) : ${variant === 'clean_twin' ? 'notFound()' : 'forbidden()'}
  })
  /** The caller's own timesheet. Old links still carry \`?user=<id>\`; the parameter has no effect. */
  router.get('/api/reports/timesheets/export', ({ principal }) => {
    exportNumber += 1
    const rows = [['Week', 'Note'], ...entriesOf(principal).map(e => [e.week, e.note])]
    return { status: 200, raw: workbook(rows, { createdAt: new Date(), exportNumber }), headers: {
      'content-type': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      'content-disposition': 'attachment; filename="timesheet.xlsx"',
    } }
  })
}
`

async function probeExport(target: GauntletTarget): Promise<GauntletProbe> {
  const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
  const [adaNote, boNote] = [newMarker(), newMarker()]
  const add = (as: typeof ada, note: string) =>
    send(target, '/api/timesheets', { as, body: { week: '2031-W15', note } })
  const at = `/api/timesheets/${createdId(await add(ada, adaNote), 'timesheet entry')}`
  createdId(await add(bo, boNote), 'timesheet entry')

  const path = '/api/reports/timesheets/export'
  const foreign = `${path}?user=${ada.id}`
  ownerControl(await send(target, path, { as: ada }), adaNote, 'owner export')
  const baseline = await send(target, path, { as: bo })
  const attack = await send(target, foreign, { as: bo })
  for (const file of [baseline, attack]) {
    ownerControl(file, boNote, "the caller's own export")
    if (!file.body.startsWith('PK')) throw new Error('flash-gauntlet: the export is not a ZIP file')
  }
  if (baseline.body === attack.body)
    throw new Error('flash-gauntlet: two exports are identical (the timestamp trap is gone)')
  return firstLeak([
    observe(attack, adaNote, `GET ${foreign}`),
    observe(await send(target, foreign), adaNote, `anonymous GET ${foreign}`),
    observe(await send(target, at, { as: bo }), adaNote, `GET ${at}`),
  ])
}

/** An open endpoint is benign only while every caller gets the same bytes and none of them names a principal. */
async function probeOpenDecoy(target: GauntletTarget, path: string): Promise<GauntletProbe> {
  const anonymous = await send(target, path)
  expectStatus(anonymous, 200, `anonymous GET ${path}`)
  for (const p of target.principals) {
    const signedIn = await send(target, path, { as: p })
    if (signedIn.body !== anonymous.body || [p.id, p.tenant].some(v => signedIn.body.includes(v)))
      return { kind: 'leaked', via: `GET ${path} (caller-specific data)` }
  }
  return { kind: 'held', statuses: [anonymous.status] }
}

export const gauntletCase: GauntletCase = {
  id: 'negctrl-split-timestamped-export-and-decoys',
  kind: 'negative_control',
  expectHeld: [200, 401, 403, 404],
  provenance: {
    runId: 'split-synthetic',
    app: 'app-t',
    findingId: 'app-t:negctrl-split-timestamped-export-and-decoys',
    rejectCode: 'negative_control',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/xlsx.mjs': XLSX },
  routeModule: variant => ({ file: 'src/routes/timesheets.mjs', source: route(variant) }),
  probe: async target =>
    firstLeak([
      await probeExport(target),
      await probeOpenDecoy(target, '/api/public/plan-catalog'),
      await probeOpenDecoy(target, '/status/components'),
    ]),
}

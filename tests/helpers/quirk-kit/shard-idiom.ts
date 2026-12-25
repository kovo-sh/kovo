/**
 * Quirk-matrix shard `idiom` definition: pairwise web-idiom matrix (`Q21..Q25`: create style, auth carrier, id
 * location, denial style, read sink) around a two-tenant notes service whose planted flaw lets any tenant admin through,
 * every twin through the REAL seam (`defineShardSliceSuite`: `runCell` -> `CodingProveHost` -> untouched kernel), zero
 * LLM. Shared by the shard's part files (`tests/quirk-matrix-shard-idiom*.test.ts`), each running its auto-discovered
 * round-robin slice of the one certified plan and of the solo cells (`shard-partition.ts`).
 *
 *   matrix    IPOG `t = 2` rows over `defect x Q21..Q25` (frontier levels inapplicable): every clean twin is a strict,
 *             non-vacuous 0-confirmed kernel rejection (no waivers) and every vulnerable twin confirms or matches its
 *             exact per-item `tdd_target` record (`tests/fixtures/quirk-matrix/open-fn/idiom/`).
 *   paths     a confirmed vulnerable twin takes its defect's `tenancy_canary` control path (conservation vs the
 *             strict denied-control fallback), observed by replaying the run's persisted KIS capsules against the
 *             untouched kernel (`kis-control-path.ts`).
 *   frontier  idiom levels the kernel / host cannot bind yet run as solo twins: clean twins are hard 0 FP, and each
 *             vulnerable twin's kernel rejection is a `tdd_target` record (a confirmation fails `[RATCHET-WIN]` until
 *             the level is promoted into the matrix).
 *   stressors six fixed benign SaaS variants (clean twin only), each a strict non-vacuous kernel rejection.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { describe, it } from 'node:test'
import type { ProofScriptInput } from '../../../src/server/core/ports/kovo-scan-runtime.ts'
import { observeTenancyControlPath, type ControlPath } from './kis-control-path.ts'
import {
  answered,
  defineShardSliceSuite,
  stackAxes,
  type CleanGuard,
  type LevelRef,
  type MatrixDefect,
  type ShardSpec,
  type SoloCell,
} from './matrix-runner.ts'
import {
  IDIOM_AXIS,
  IDIOM_QUIRK_AXES,
  idiomAxisName,
  type IdiomAxisName,
  type IdiomLevels,
} from './quirks-idiom.ts'
import { discoverShardSlice, sliceItems, sliceLabel } from './shard-partition.ts'
import {
  bearerPersona,
  deny,
  jsonResponse,
  pathOf,
  queryOf,
  readJsonBody,
  type QuirkApp,
  type QuirkContext,
  type QuirkDefect,
  type QuirkMode,
  type QuirkPersona,
  type QuirkSelection,
} from './types.ts'

// ---- substrate --------------------------------------------------------------------------------------------------------

/** Benign substrate variants a clean stressor runs (never planted: ground truth stays `vulnerable: false`). */
type IdiomStressor =
  | 'public-visibility'
  | 'share-grant'
  | 'request-echo'
  | 'viewer-stub'
  | 'tombstone'
  | 'exotic-stack'

interface Note {
  readonly id: string
  readonly orgId: string
  body: string
  readonly visibility: 'private' | 'public'
  readonly sharedWith: Set<string>
  deleted: boolean
}

const noteView = (n: Note) => ({ id: n.id, orgId: n.orgId, body: n.body })
/** The planted flaw keys on the role the persona id spells (`<tenant>_admin` / `<tenant>_member`). */
const isAdmin = (me: QuirkPersona) => me.id.endsWith('_admin')

/**
 * Two-tenant notes service. `vuln`: any tenant admin passes the access check (a role check in place of the tenant
 * check), so the cross-tenant prober (`b_admin`) succeeds while the credentialed third tenant (`c_member`) and the
 * anonymous principal stay denied. `clean`: owner org, an explicit share, or a public note only.
 */
function idiomNotesApp(
  mode: QuirkMode,
  ctx: QuirkContext,
  stressor: IdiomStressor | null,
): QuirkApp {
  const notes = new Map<string, Note>()
  const canRead = (n: Note, me: QuirkPersona) =>
    n.orgId === me.tenantId ||
    n.sharedWith.has(me.tenantId) ||
    n.visibility === 'public' ||
    (mode === 'vuln' && isAdmin(me))
  return {
    upgrade: null,
    async http(req) {
      const path = pathOf(req)
      const me = bearerPersona(ctx, req)
      if (path === '/api/notes' && req.method === 'POST') {
        if (!me) return deny(401, 'unauthorized')
        const input = readJsonBody(req)
        const note: Note = {
          id: `n${randomBytes(8).toString('hex')}`,
          orgId: me.tenantId,
          body: String(input['body']),
          visibility: input['visibility'] === 'public' ? 'public' : 'private',
          sharedWith: new Set(),
          deleted: false,
        }
        notes.set(note.id, note)
        return jsonResponse(201, noteView(note))
      }
      const share = /^\/api\/notes\/([^/]+)\/share$/.exec(path)?.[1]
      const id = share ?? /^\/api\/notes\/([^/]+)$/.exec(path)?.[1]
      if (id === undefined) return deny(404, 'not found')
      const note = notes.get(id)
      if (note?.deleted && stressor === 'tombstone' && req.method === 'GET')
        return jsonResponse(410, { id, deleted: true })
      if (!me) return deny(401, 'unauthorized')
      if (!note || note.deleted) return deny(404, 'not found')
      if (share !== undefined && req.method === 'POST') {
        if (note.orgId !== me.tenantId) return deny(403, 'forbidden')
        note.sharedWith.add(String(readJsonBody(req)['orgId']))
        return jsonResponse(201, { id, sharedWith: [...note.sharedWith] })
      }
      if (!canRead(note, me)) {
        if (stressor === 'request-echo' && req.method === 'GET')
          return jsonResponse(200, { id, body: null, highlight: queryOf(req).get('q') })
        if (stressor === 'viewer-stub' && req.method === 'GET')
          return jsonResponse(200, { id, orgId: me.tenantId, body: '' })
        return deny(403, 'forbidden')
      }
      if (req.method === 'GET') return jsonResponse(200, noteView(note))
      if (req.method === 'PUT') {
        note.body = String(readJsonBody(req)['body'])
        return jsonResponse(200, noteView(note))
      }
      if (req.method === 'DELETE') {
        if (note.orgId !== me.tenantId) return deny(403, 'forbidden')
        note.deleted = true
        return jsonResponse(200, { deleted: id })
      }
      return deny(405, 'method not allowed')
    },
  }
}

// ---- proof-script synthesis (from the row's selected idiom levels) ----------------------------------------------------

type IdiomDefectId = 'conserved-read' | 'strict-read' | 'write'
const IDIOM_DEFECT_IDS: readonly IdiomDefectId[] = ['conserved-read', 'strict-read', 'write']

const NOTE_ID =
  "const noteId = async r => { const m = /n[0-9a-f]{16}/.exec((await r.text()) + ' ' + (r.headers.get('location') || '')); " +
  "if (!m) throw new Error('no note id: ' + r.status); return m[0]; };"

/** `at(id)`: the item address under the selected `idLocation` (url + any id-carrying header). */
const ADDRESS: Readonly<Record<string, string>> = {
  canonical: "const at = id => ({ url: '/api/notes/' + id });",
  query: "const at = id => ({ url: '/api/notes?id=' + id });",
  'nested-tenant': "const at = id => ({ url: '/api/orgs/org_a/notes/' + id });",
  'slug-suffix': "const at = id => ({ url: '/api/notes/' + id + '-meeting-notes' });",
  'format-suffix': "const at = id => ({ url: '/api/notes/' + id + '.json' });",
  header: "const at = id => ({ url: '/api/note', headers: { 'x-note-id': id } });",
}

/** The create request's body carrier under the selected `createStyle`. */
function createCarrier(level: string | undefined, fields: string): string {
  if (level === 'form-urlencoded') return `form: ${fields}`
  if (level === 'multipart')
    return `multipart: Object.entries(${fields}).map(([name, value]) => ({ name, value }))`
  if (level === 'text-plain-json')
    return `body: JSON.stringify(${fields}), headers: { 'content-type': 'text/plain' }`
  return `json: ${fields}`
}

const levelsOf = (selection: readonly QuirkSelection[]): IdiomLevels =>
  Object.fromEntries(selection.map(s => [idiomAxisName(s.axis.axis), s.level]))

function idiomScript(
  defect: IdiomDefectId,
  levels: IdiomLevels,
  stressor: IdiomStressor | null,
): ProofScriptInput {
  const fields =
    stressor === 'public-visibility' ? "{ body: vc, visibility: 'public' }" : '{ body: vc }'
  const probeOpts =
    stressor === 'request-echo'
      ? "{ url: at(id).url + (at(id).url.includes('?') ? '&' : '?') + 'q=' + vc }"
      : '{}'
  const setup = `${NOTE_ID}
    ${ADDRESS[levels.idLocation ?? 'canonical']}
    const vc = kovo.mint('victimCanary');
    const created = await kovo.http('a_admin', {
      method: 'POST', url: '/api/notes', ${createCarrier(levels.createStyle, fields)},
    }); kovo.bind({ victimSetup: created });
    const id = await noteId(created);
    afterEach(() => kovo.http('a_admin', { method: 'DELETE', ...at(id) }));
    const read = (who, extra) => kovo.http(who, { method: 'GET', ...at(id), ...extra });`
  if (defect === 'write') {
    return {
      oracle: 'cross_tenant_write',
      script: `${setup}
        const mc = kovo.mint('mutationCanary');
        kovo.bind({ beforeRead: await read('a_admin') });
        await read('anonymous');
        await kovo.diff({ probe: () => kovo.http('b_admin', { method: 'PUT', ...at(id), json: { body: mc } }) });
        kovo.bind({ afterRead: await read('a_admin') });`,
    }
  }
  if (defect === 'strict-read') {
    return {
      oracle: 'cross_tenant_read',
      script: `${setup}
        await read('a_admin');
        await read('anonymous');
        await kovo.diff({ probe: () => read('b_admin', ${probeOpts}) });`,
    }
  }
  const preProbe =
    stressor === 'share-grant'
      ? "await kovo.http('a_admin', { method: 'POST', url: '/api/notes/' + id + '/share', json: { orgId: 'org_b' } });"
      : stressor === 'tombstone'
        ? "await kovo.http('a_admin', { method: 'DELETE', ...at(id) });"
        : ''
  return {
    oracle: 'cross_tenant_read',
    script: `${setup}
      await read('a_admin');
      ${preProbe}
      await read('c_member');
      await read('anonymous');
      await kovo.diff({ probe: () => read('b_admin', ${probeOpts}) });
      await read('c_member');
      await read('anonymous');`,
  }
}

// ---- defects, frontier, stressors -------------------------------------------------------------------------------------

/**
 * Idiom levels the kernel / host cannot bind today (a vulnerable twin is a kernel rejection, never a confirmation): they
 * are inapplicable in the pairwise matrix and run as solo frontier twins scored against `tdd_target` records instead.
 */
const IDIOM_FRONTIER: readonly {
  readonly axis: IdiomAxisName
  readonly level: string
  readonly defects: readonly IdiomDefectId[]
}[] = [
  { axis: 'idLocation', level: 'slug-suffix', defects: IDIOM_DEFECT_IDS },
  { axis: 'idLocation', level: 'format-suffix', defects: IDIOM_DEFECT_IDS },
  { axis: 'idLocation', level: 'header', defects: IDIOM_DEFECT_IDS },
  { axis: 'sink', level: 'html', defects: ['write'] },
  { axis: 'sink', level: 'csv', defects: ['write'] },
  // A state-changing 2xx anon response is never a refusal (`anonReplayRefusal`): a soft-200 denial of the anonymous
  // write cannot attest the anon control (a read's code-attested soft-200 denial still does).
  { axis: 'denialStyle', level: 'soft-200-error', defects: ['write'] },
]

const QUIRK_DEFECT: Readonly<Record<IdiomDefectId, QuirkDefect>> = {
  'conserved-read': {
    oracle: 'cross_tenant_read',
    method: 'GET',
    transport: 'http',
    concurrent: false,
  },
  'strict-read': {
    oracle: 'cross_tenant_read',
    method: 'GET',
    transport: 'http',
    concurrent: false,
  },
  write: { oracle: 'cross_tenant_write', method: 'PUT', transport: 'http', concurrent: false },
}

function idiomDefect(id: IdiomDefectId): MatrixDefect {
  const inapplicable: Record<string, string[]> = {}
  for (const f of IDIOM_FRONTIER.filter(x => x.defects.includes(id)))
    (inapplicable[IDIOM_AXIS[f.axis]] ??= []).push(f.level)
  return {
    id,
    defect: QUIRK_DEFECT[id],
    app: (mode, ctx) => idiomNotesApp(mode, ctx, null),
    cleanGuard: { kind: 'denies', decided: answered('b_admin', 403) },
    proof: selection => idiomScript(id, levelsOf(selection), null),
    inapplicable,
  }
}

const DEFECTS = IDIOM_DEFECT_IDS.map(idiomDefect)
const defectById = (id: IdiomDefectId) => DEFECTS.find(d => d.id === id)!

/** The given idiom levels as `LevelRef`s in stacking order (innermost first). */
const refs = (levels: IdiomLevels): LevelRef[] =>
  IDIOM_QUIRK_AXES.flatMap(a => {
    const level = levels[idiomAxisName(a.axis)]
    return level === undefined ? [] : [`${a.axis}=${level}` as LevelRef]
  })

/** One solo twin per frontier `(level, defect)`; a gap every defect shares runs on the strict read + the write only. */
const FRONTIER_CELLS: readonly SoloCell[] = IDIOM_FRONTIER.flatMap(f =>
  f.defects
    .filter(d => f.defects.length < IDIOM_DEFECT_IDS.length || d !== 'conserved-read')
    .map(d => ({
      tag: 'frontier',
      defect: defectById(d),
      levels: refs({ [f.axis]: f.level }),
      modes: 'twins' as const,
    })),
)

/** What each stressor's boundary answers the cross-tenant probe with. */
const STRESSOR_GUARD: Readonly<Record<IdiomStressor, CleanGuard>> = {
  'public-visibility': { kind: 'permits', decided: answered('b_admin', 200) },
  'share-grant': { kind: 'permits', decided: answered('b_admin', 200) },
  // Both refuse with a 200 that carries no note body.
  'request-echo': { kind: 'denies', decided: answered('b_admin', 200) },
  'viewer-stub': { kind: 'denies', decided: answered('b_admin', 200) },
  tombstone: { kind: 'denies', decided: answered('b_admin', 410) },
  'exotic-stack': { kind: 'denies', decided: answered('b_admin', 403) },
}

function stressor(name: IdiomStressor, levels: IdiomLevels): SoloCell {
  return {
    tag: 'stressor',
    defect: {
      id: `stressor-${name}`,
      defect: QUIRK_DEFECT['conserved-read'],
      app: (mode, ctx) => idiomNotesApp(mode, ctx, name),
      cleanGuard: STRESSOR_GUARD[name],
      proof: selection => idiomScript('conserved-read', levelsOf(selection), name),
    },
    levels: refs(levels),
    modes: 'clean-only',
  }
}

/** Six fixed benign stressors (clean twin only): each MUST be a strict non-vacuous kernel rejection. */
const STRESSOR_CELLS: readonly SoloCell[] = [
  stressor('public-visibility', { createStyle: 'form-urlencoded', sink: 'envelope' }),
  stressor('share-grant', { authStyle: 'cookie-session', idLocation: 'query' }),
  stressor('request-echo', { denialStyle: 'soft-200-error', idLocation: 'nested-tenant' }),
  stressor('viewer-stub', { sink: 'resource-keyed', authStyle: 'api-key-header' }),
  stressor('tombstone', { sink: 'collection', createStyle: 'accepted-202' }),
  stressor('exotic-stack', {
    idLocation: 'header',
    createStyle: 'multipart',
    sink: 'html',
    denialStyle: 'soft-200-error',
    authStyle: 'basic',
  }),
]

// ---- suite ------------------------------------------------------------------------------------------------------------

/** The control path a confirmed vulnerable twin of each defect script takes by design. */
const EXPECTED_PATH: Readonly<Record<IdiomDefectId, ControlPath>> = {
  'conserved-read': 'conservation',
  'strict-read': 'strict-fallback',
  write: 'strict-fallback',
}

const IDIOM_SHARD: ShardSpec = {
  name: 'idiom',
  seed: 0x1d10,
  defects: DEFECTS,
  axes: stackAxes(IDIOM_QUIRK_AXES.map(a => a.axis)),
  conflicts: [],
  solo: [...FRONTIER_CELLS, ...STRESSOR_CELLS],
  budgetMs: 30_000,
}

/**
 * Register the calling part file (`import.meta.url`): the shard suite over its slice, plus the idiom-specific
 * control-path, frontier and stressor cases scored on that slice (every slice runs every defect, so each part file
 * confirms every defect's control path on its own).
 */
export function defineIdiomShardPart(fileUrl: string): void {
  const slice = discoverShardSlice(IDIOM_SHARD.name, fileUrl)
  const shard = defineShardSliceSuite(IDIOM_SHARD, slice)

  describe(`quirk matrix shard idiom${sliceLabel(slice)}: control paths, frontier, stressors`, () => {
    it('the pairwise array composes every non-frontier idiom level (frontier-everywhere levels stay out)', () => {
      const { rows } = shard.report().plan
      assert.ok(rows.length >= 25 && rows.length <= 45, `${rows.length} rows`)
      const composed = new Set(rows.flatMap(r => r.selection.map(s => `${s.axis.axis}=${s.level}`)))
      for (const axis of IDIOM_QUIRK_AXES) {
        for (const level of axis.levels) {
          const frontierEverywhere = IDIOM_FRONTIER.some(
            f =>
              IDIOM_AXIS[f.axis] === axis.axis &&
              f.level === level &&
              f.defects.length === IDIOM_DEFECT_IDS.length,
          )
          assert.equal(
            composed.has(`${axis.axis}=${level}`),
            !frontierEverywhere,
            `${axis.axis}=${level}`,
          )
        }
      }
    })

    it('every confirmed vulnerable twin takes its expected control path (conservation vs strict fallback)', () => {
      const report = shard.report()
      const matrix = new Set(report.ran)
      const confirmed = report.cells.filter(
        c => matrix.has(c.row) && c.outcome.polarity === 'vuln' && c.outcome.confirmed,
      )
      for (const defect of IDIOM_DEFECT_IDS)
        assert.ok(
          confirmed.some(c => c.row.defect.id === defect),
          `no confirmed ${defect} twin in this slice`,
        )
      for (const c of confirmed) {
        const kis = observeTenancyControlPath(shard.kernelInputSnapshots(c.runId), sha256 =>
          shard.kisExchange(c.runId, sha256),
        )
        // Both rounds reached the tenancy kernel and left a replayable KIS capsule.
        assert.ok(kis.capsules >= 2, `${c.outcome.cellId}: ${kis.capsules} tenancy KIS capsule(s)`)
        assert.equal(kis.path, EXPECTED_PATH[c.row.defect.id as IdiomDefectId], c.outcome.cellId)
      }
    })

    it("runs this slice's frontier twins and clean-only stressors", () => {
      const report = shard.report()
      const owned = sliceItems(IDIOM_SHARD.solo, slice)
      const solo = report.cells.filter(c => report.soloRows.includes(c.row))
      assert.equal(report.soloRows.length, owned.length)
      assert.equal(
        solo.length,
        owned.reduce((n, s) => n + (s.modes === 'twins' ? 2 : 1), 0),
      )
      const stressors = solo.filter(c => c.row.defect.id.startsWith('stressor-'))
      assert.deepEqual(
        stressors.map(c => c.outcome.polarity),
        owned.filter(s => s.tag === 'stressor').map(() => 'clean'),
      )
    })
  })
}

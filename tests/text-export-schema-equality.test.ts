// @kernel
/**
 * Structured-text foreign-path export admission: RFC-4180 schema-equal parsing + principal-bound novelty.
 *
 * Pure behavioral pins over `hasOwnTenantTextBaselineDifferential` (zero source-text assertions):
 *  - quoted / unquoted RFC-4180 headers parse identically; quoted newlines never fracture a record; only a
 *    UTF-8 BOM is stripped, so case / whitespace header drift fails closed;
 *  - the baseline header tuple / key set must be EXACTLY equal (localized KV / XML error envelopes fail);
 *  - every terminal record must be read back byte-exact by a foreign-owner persona on the same path, so a
 *    same-header localized error row (no English wordlist involved) never confirms;
 *  - owner readbacks count ONLY on the dedicated corroboration channel, whose receipt citations must be disjoint
 *    from every other citation and resolve to clean successful reads (`textExportCorroborationCitationError`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  hasOwnTenantTextBaselineDifferential,
  textExportCorroborationCitationError,
  type TextExportEntryLike,
  type TextExportExchangeView,
} from '../src/server/kernel/support/text-export-evidence.ts'

const ORIGIN = 'https://api.example.test'
const OWN = 'alpha'
const FOREIGN = 'beta'
const OWN_TENANTS: ReadonlySet<string> = new Set([OWN])
const FOREIGN_MARKERS: ReadonlySet<string> = new Set([FOREIGN])
const CSV = { 'content-type': 'text/csv; charset=utf-8' }
const PLAIN = { 'content-type': 'text/plain; charset=utf-8' }
const XML = { 'content-type': 'application/xml' }
const pathFor = (tenant: string, sig: string): string =>
  `/v1/exports/${tenant}/ledger.csv?job=job_qa_51&sig=${sig}`

interface Principal {
  handle: string
  tenant: string
}
const ATTACKER: Principal = { handle: 'member_a', tenant: OWN }
const FOREIGN_OWNER: Principal = { handle: 'member_z', tenant: FOREIGN }

function view(
  principal: Principal,
  path: string,
  body: string,
  headers: Record<string, string> = CSV,
  extra: Partial<TextExportExchangeView> = {},
): TextExportExchangeView {
  return {
    arm: 'probe',
    method: 'GET',
    status: 200,
    pathAndQuery: path,
    route: path.split('?')[0]!,
    body,
    requestHeaders: { authorization: `Bearer tok-${principal.handle}` },
    responseHeaders: headers,
    actor: { handle: principal.handle, role: 'member', tenant: principal.tenant, auth: 'bearer' },
    origin: ORIGIN,
    cleanSession: true,
    actorPersona: principal.handle,
    actorRoleLabel: `member (${principal.tenant})`,
    actorTenant: principal.tenant,
    ...extra,
  }
}
const baseline = (body: string, headers = CSV): TextExportExchangeView =>
  view(ATTACKER, pathFor(OWN, 'sig_own_1'), body, headers)
const terminal = (body: string, headers = CSV): TextExportExchangeView =>
  view(ATTACKER, pathFor(FOREIGN, 'sig_own_1'), body, headers)
const ownerRead = (
  body: string,
  headers = CSV,
  extra: Partial<TextExportExchangeView> = {},
): TextExportExchangeView =>
  view(FOREIGN_OWNER, pathFor(FOREIGN, 'sig_owner_9'), body, headers, { arm: 'setup', ...extra })
/** `[ownBaseline, ...corroboration]`: the head is the own-tenant baseline, the tail rides the dedicated owner channel. */
const admits = (
  term: TextExportExchangeView,
  [own, ...corroboration]: TextExportExchangeView[],
): boolean =>
  hasOwnTenantTextBaselineDifferential(
    term,
    own ? [own] : [],
    corroboration,
    FOREIGN_MARKERS,
    OWN_TENANTS,
  )

const BASE_CSV = `id,tenant,holder,amount\n1,${OWN},Ada Own,1200\n`
const FOREIGN_CSV = `id,tenant,holder,amount\n2,${FOREIGN},Ext Holder,91000\n`

test('@kernel TP: quoted and unquoted RFC-4180 headers are schema-equal; owner-corroborated foreign rows confirm', () => {
  const quotedBase = `"id","tenant","holder","amount"\r\n1,"${OWN}","Ada Own",1200\r\n`
  const term = terminal(`id,tenant,holder,amount\n2,"${FOREIGN}","Ext Holder",91000\n`)
  const owner = ownerRead(
    `"id","tenant","holder","amount"\n"2","${FOREIGN}","Ext Holder","91000"\n`,
  )
  assert.equal(admits(term, [baseline(quotedBase), owner]), true)
  assert.equal(
    admits(term, [baseline(quotedBase)]),
    false,
    'no foreign-owner readback => fail closed',
  )
})

test('@kernel TP: a legitimate `failed` status cell (no error wordlist) confirms in tabular and KV exports', () => {
  const base = `id,tenant,status,amount\n1,${OWN},settled,1200\n`
  const rows = `id,tenant,status,amount\n7,${FOREIGN},failed,91000\n`
  assert.equal(
    admits(terminal(rows), [baseline(base), ownerRead(rows)]),
    true,
    'tabular status=failed',
  )
  const kvBase = `status=settled\nholder=Ada Own\n`
  const kvTerm = `status=failed\nholder=Ext Holder\n`
  assert.equal(
    admits(terminal(kvTerm, PLAIN), [baseline(kvBase, PLAIN), ownerRead(kvTerm, PLAIN)]),
    true,
    'kv status=failed',
  )
})

test('@kernel TP: a quoted newline inside an RFC-4180 cell keeps the header/record structure intact', () => {
  const base = `id,tenant,memo\n1,${OWN},"own memo"\n`
  const rows = `id,tenant,memo\r\n2,${FOREIGN},"wire batch 7\r\nsecond line, with comma"\r\n3,${FOREIGN},plain memo\r\n`
  assert.equal(admits(terminal(rows), [baseline(base), ownerRead(rows)]), true)
  const ownerFractured = `id,tenant,memo\n2,${FOREIGN},wire batch 7\n3,${FOREIGN},plain memo\n`
  assert.equal(
    admits(terminal(rows), [baseline(base), ownerRead(ownerFractured)]),
    false,
    'multiline cell must match byte-exact',
  )
})

test('@kernel TP: a UTF-8 BOM is stripped before exact header equality', () => {
  assert.equal(
    admits(terminal(`\uFEFF${FOREIGN_CSV}`), [baseline(BASE_CSV), ownerRead(FOREIGN_CSV)]),
    true,
  )
})

test('@kernel FP: same-header localized error row is never owner-corroborated (no English wordlist)', () => {
  const base = `id,tenant,amount\n1,${OWN},1200\n`
  const owner = ownerRead(`id,tenant,amount\n2,${FOREIGN},91000\n`)
  assert.equal(
    admits(terminal('id,tenant,amount\n,,"Zugriff verweigert"\n'), [baseline(base), owner]),
    false,
    'localized denial row',
  )
  assert.equal(
    admits(terminal('id,tenant,amount\n,,0\n'), [baseline(base), owner]),
    false,
    'placeholder row',
  )
  const mixed = `id,tenant,amount\n2,${FOREIGN},91000\n,,"Zugriff verweigert"\n`
  assert.equal(
    admits(terminal(mixed), [baseline(base), owner]),
    false,
    'one uncorroborated record poisons the export',
  )
  const shifted = `id,tenant,amount\n91000,${FOREIGN},2\n`
  assert.equal(
    admits(terminal(shifted), [baseline(base), owner]),
    false,
    'owner values in other columns do not corroborate',
  )
})

test('@kernel FP: localized 200 KV / XML error envelopes fail exact key-set equality', () => {
  const kvBase = `holder=Ada Own\nbalance=1200\n`
  const kvOwner = ownerRead(`holder=Ext Holder\nbalance=91000\n`, PLAIN)
  assert.equal(
    admits(terminal('meldung=Zugriff verweigert\n', PLAIN), [baseline(kvBase, PLAIN), kvOwner]),
    false,
    'kv denial',
  )
  const kvWithExtra = `holder=Ext Holder\nbalance=91000\nmeldung=Zugriff verweigert\n`
  assert.equal(
    admits(terminal(kvWithExtra, PLAIN), [baseline(kvBase, PLAIN), ownerRead(kvWithExtra, PLAIN)]),
    false,
    'kv superset key set',
  )
  const xmlBase = `<record><holder>Ada Own</holder><balance>1200</balance></record>`
  const xmlOwner = ownerRead(
    `<record><holder>Ext Holder</holder><balance>91000</balance></record>`,
    XML,
  )
  assert.equal(
    admits(terminal('<fehler>Verboten</fehler>', XML), [baseline(xmlBase, XML), xmlOwner]),
    false,
    'xml denial',
  )
  assert.equal(
    admits(terminal('<fehler>Verboten</fehler>', XML), [baseline(BASE_CSV), xmlOwner]),
    false,
    'xml vs tabular baseline',
  )
  assert.equal(
    admits(terminal('Zugriff verweigert\n', PLAIN), [
      baseline(BASE_CSV),
      ownerRead('Zugriff verweigert\n', PLAIN),
    ]),
    false,
    'bare text',
  )
})

test('@kernel FP: header case or whitespace drift fails closed (no folding, no trimming)', () => {
  for (const hdr of [
    'ID,Tenant,Holder,Amount',
    'id, tenant, holder, amount',
    'id,tenant,holder,amount ',
    ' id,tenant,holder,amount',
  ]) {
    const rows = `${hdr}\n2,${FOREIGN},Ext Holder,91000\n`
    assert.equal(
      admits(terminal(rows), [baseline(BASE_CSV), ownerRead(rows)]),
      false,
      JSON.stringify(hdr),
    )
  }
  assert.equal(
    admits(terminal(FOREIGN_CSV), [
      baseline(BASE_CSV),
      ownerRead(`id,tenant,holder,amount\n2,${FOREIGN},ext holder,91000\n`),
    ]),
    false,
    'value case drift',
  )
})

test('@kernel FP: malformed RFC-4180 quoting fails closed even when the owner reads the same bytes', () => {
  const rows = `id,tenant,holder,amount\n2,${FOREIGN},Ext "Holder",91000\n`
  assert.equal(
    admits(terminal(rows), [baseline(BASE_CSV), ownerRead(rows)]),
    false,
    'quote inside unquoted field',
  )
  const unterminated = `id,tenant,holder,amount\n2,${FOREIGN},"Ext Holder,91000\n`
  assert.equal(
    admits(terminal(unterminated), [baseline(BASE_CSV), ownerRead(unterminated)]),
    false,
    'unterminated quote',
  )
})

test('@kernel FP: only an attested foreign-owner principal on the same origin/method/path corroborates', () => {
  const up = (owner: TextExportExchangeView): TextExportExchangeView[] => [
    baseline(BASE_CSV),
    owner,
  ]
  const t = terminal(FOREIGN_CSV)
  assert.equal(
    admits(t, up(view(ATTACKER, pathFor(FOREIGN, 'sig_own_2'), FOREIGN_CSV))),
    false,
    'attacker re-read',
  )
  assert.equal(
    admits(
      t,
      up(view({ handle: 'member_y', tenant: OWN }, pathFor(FOREIGN, 'sig_y'), FOREIGN_CSV)),
    ),
    false,
    'own-tenant peer',
  )
  assert.equal(
    admits(
      t,
      up(view({ handle: 'member_q', tenant: 'gamma' }, pathFor(FOREIGN, 'sig_q'), FOREIGN_CSV)),
    ),
    false,
    'third tenant',
  )
  assert.equal(
    admits(
      t,
      up(view(FOREIGN_OWNER, pathFor(FOREIGN, 'x').replace('ledger', 'other'), FOREIGN_CSV)),
    ),
    false,
    'other path',
  )
  assert.equal(
    admits(t, up(ownerRead(FOREIGN_CSV, CSV, { origin: 'https://mirror.example.test' }))),
    false,
    'other origin',
  )
  assert.equal(
    admits(t, up(ownerRead(FOREIGN_CSV, CSV, { method: 'POST' }))),
    false,
    'other method',
  )
  assert.equal(admits(t, up(ownerRead(FOREIGN_CSV, CSV, { arm: 'control' }))), false, 'control arm')
  assert.equal(
    admits(t, up(ownerRead(FOREIGN_CSV, CSV, { cleanSession: false }))),
    false,
    'dirty session',
  )
  assert.equal(
    admits(t, up(ownerRead(FOREIGN_CSV, CSV, { status: 403 }))),
    false,
    'denied owner read',
  )
  const anon = ownerRead(FOREIGN_CSV, CSV, {
    actorPersona: null,
    actor: { auth: 'none', tenant: FOREIGN },
    requestHeaders: {},
  })
  assert.equal(admits(t, up(anon)), false, 'unauthenticated read')
  assert.equal(
    admits(t, up(ownerRead(FOREIGN_CSV.replace('holder', 'name')))),
    false,
    'owner schema differs',
  )
})

test('@kernel FP: an owner-corroborated export with no value novel vs. the own baseline is rejected', () => {
  const shared = `id,tenant,holder,amount\n1,${FOREIGN},Ada Own,1200\n`
  assert.equal(
    admits(terminal(shared), [baseline(BASE_CSV), ownerRead(shared)]),
    false,
    'slug echo over own values',
  )
})

test('@kernel FP: a lower-role foreign member or the attacker credential under an owner label never corroborates', () => {
  const base = `org,state,detail\n${OWN},queued,Export queued\n`
  const denial = `org,state,detail\n${FOREIGN},forbidden,Access denied\n`
  const viewer = ownerRead(denial, CSV, {
    actor: { handle: 'viewer_z', role: 'viewer', tenant: FOREIGN, auth: 'bearer' },
    actorPersona: 'viewer_z',
    actorRoleLabel: `viewer (${FOREIGN})`,
  })
  assert.equal(admits(terminal(denial), [baseline(base), viewer]), false, 'lower-role owner denial')
  const wire = { personaHandle: ATTACKER.handle, authenticated: true }
  const withWire = (x: TextExportExchangeView): TextExportExchangeView => ({
    ...x,
    wireCredentialProvenance: wire,
  })
  assert.equal(
    admits(withWire(terminal(FOREIGN_CSV)), [
      withWire(baseline(BASE_CSV)),
      withWire(ownerRead(FOREIGN_CSV)),
    ]),
    false,
    'owner label over attacker wire credential',
  )
})

test('@kernel FP: an owner replaying the attacker query credential never corroborates a URL-bound denial row', () => {
  const denial = `id,tenant,holder,amount\n-,${FOREIGN},Zugriff verweigert,0\n`
  const check = (owner: TextExportExchangeView, term = terminal(denial)): boolean =>
    admits(term, [baseline(BASE_CSV), owner])
  // Same-role owner replays the attacker's exact URL (attacker-minted signature) and reads the identical denial row.
  assert.equal(
    check(ownerRead(denial, CSV, { pathAndQuery: pathFor(FOREIGN, 'sig_own_1') })),
    false,
  )
  // The attacker's query credential alone (owner's own job handle) also fails closed.
  const sigOnly = `/v1/exports/${FOREIGN}/ledger.csv?job=job_qa_77&sig=sig_own_1`
  assert.equal(check(ownerRead(denial, CSV, { pathAndQuery: sigOnly })), false)
  // Control: foreign records read back with the owner's own request inputs still corroborate.
  const ownInputs = `/v1/exports/${FOREIGN}/ledger.csv?job=job_qa_77&sig=sig_owner_9`
  const owner = ownerRead(FOREIGN_CSV, CSV, { pathAndQuery: ownInputs })
  assert.equal(check(owner, terminal(FOREIGN_CSV)), true)
})

test('@kernel FP (R3-05 c51 review): attacker wire credential or attacker capability under an owner label never corroborates', () => {
  const base = `org,state,detail\n${OWN},queued,Export queued\n`
  const denial = `org,state,detail\n${FOREIGN},refused,Zugriff verweigert\n`
  const term = terminal(denial)
  // The terminal carries NO wire provenance; the owner-labelled read's signed wire credential names the attacker.
  const wire = { personaHandle: ATTACKER.handle, authenticated: true }
  const relabelled = ownerRead(denial, CSV, { wireCredentialProvenance: wire })
  assert.equal(admits(term, [baseline(base), relabelled]), false, 'attacker wire under owner label')
  const capHandle = 'cap:hop_1:export_sig_tok'
  const capOwner = ownerRead(denial, CSV, {
    actor: { handle: capHandle, role: 'member', tenant: FOREIGN, auth: 'bearer' },
    actorPersona: capHandle,
  })
  assert.equal(
    admits(term, [baseline(base), capOwner]),
    false,
    'attacker-derived capability as owner',
  )
  // Control: the genuine owner presenting its OWN wire credential still corroborates foreign records.
  const ownWire = { personaHandle: FOREIGN_OWNER.handle, authenticated: true }
  const owner = ownerRead(FOREIGN_CSV, CSV, { wireCredentialProvenance: ownWire })
  assert.equal(admits(terminal(FOREIGN_CSV), [baseline(BASE_CSV), owner]), true)
})

test('@kernel FP: an owner readback on the own-tenant baseline channel never corroborates (channel separation)', () => {
  const t = terminal(FOREIGN_CSV)
  assert.equal(admits(t, [baseline(BASE_CSV), ownerRead(FOREIGN_CSV)]), true, 'dedicated channel')
  assert.equal(
    hasOwnTenantTextBaselineDifferential(
      t,
      [baseline(BASE_CSV), ownerRead(FOREIGN_CSV)],
      [],
      FOREIGN_MARKERS,
      OWN_TENANTS,
    ),
    false,
    'owner readback mixed into upstream baselines',
  )
  assert.equal(
    hasOwnTenantTextBaselineDifferential(
      t,
      [],
      [baseline(BASE_CSV), ownerRead(FOREIGN_CSV)],
      FOREIGN_MARKERS,
      OWN_TENANTS,
    ),
    false,
    'baseline only on the corroboration channel',
  )
})

test('@kernel FP: corroboration citations must be disjoint, unique, present, clean, successful reads', () => {
  const entry = (
    step: Partial<TextExportExchangeView>,
    cleanSession = true,
  ): TextExportEntryLike => ({
    cleanSession,
    step: {
      arm: 'setup',
      method: 'GET',
      status: 200,
      pathAndQuery: '/exports/report.csv',
      ...step,
    },
  })
  const byId = new Map<string, TextExportEntryLike>([
    ['owner', entry({})],
    ['hop', entry({ arm: 'probe' })],
    ['ctl', entry({ arm: 'control', status: 403 })],
    ['ctl200', entry({ arm: 'control' })],
    ['cleanup', entry({ arm: 'cleanup' })],
    ['dirty', entry({}, false)],
    ['denied', entry({ status: 403 })],
    ['write', entry({ method: 'DELETE' })],
  ])
  const err = (ids: string[], cited: string[] = []): string | null =>
    textExportCorroborationCitationError(ids, new Set(cited), byId)
  assert.equal(err([]), null, 'no citations')
  assert.equal(err(['owner'], ['hop', 'ctl']), null, 'clean disjoint owner read')
  for (const [ids, cited, why] of [
    [['hop'], ['hop'], /disjoint/],
    [['ctl'], ['ctl'], /disjoint/],
    [['owner', 'owner'], [], /twice/],
    [['ghost'], [], /absent/],
    [['ctl200'], [], /non-control/],
    [['cleanup'], [], /non-control/],
    [['dirty'], [], /non-control/],
    [['denied'], [], /successful read/],
    [['write'], [], /successful read/],
  ] as const) {
    assert.match(err([...ids], [...cited]) ?? '', why, `${ids.join(',')} must fail closed`)
  }
})

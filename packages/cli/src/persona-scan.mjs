// Test accounts ("personas") as the CLI shows and picks them: the public view of `projectData().personas` and the
// handle/id resolution shared by `kovo persona …` and `kovo scan --persona`. Leaf module: no I/O.
import { createHash } from 'node:crypto'
import { verifyFixes } from './persona-verify-request.mjs'
import { THIS_COMPUTER, canPrint, kovoCommand } from './user-command.mjs'

/**
 * @typedef {{ price: string, status: string, customer: string, subscription: string,
 *   webhooks: 'delivered' | 'failed' | 'pending' | 'none' }} PersonaEntitlement what `kovo persona subscribe` recorded:
 *   the Stripe price and subscription status, their ids, and whether the app accepted the webhooks about it
 * @typedef {{ id: string, handle: string, roleLabel: string, tenantRef: string | null, privilege: string | null,
 *   entitlement: PersonaEntitlement | null, authKind: string, adapter: string | null, originAllowlist: string[],
 *   signInWith: 'email' | 'username' | null, accountKey: string | null, verifyPath: string | null,
 *   verifyPost: string | null, verifyOrigin: string | null, signInVia: string | null, signIn: PersonaSignIn }} PersonaView
 *   `adapter` is the stored login adapter (`browser_session`, `json`, `imported`), null for cookie/bearer/header;
 *   `signInWith` is the name a login persona types into the sign-in field; `accountKey` is a SHA-256 digest of the account
 *   it signs in as (its normalized sign-in email, or its exact username); both are null when the
 *   server holds no sign-in identity for it (cookie, bearer, header and captured-session personas); `verifyPath` is the
 *   path the server checks it on, null for the app root; `verifyPost` is the path of the POST saved with it,
 *   which every plain check sends instead (null for none); `verifyOrigin` is the address that saved request is asked at, null for
 *   the first origin; `signInVia` is `--sign-in-via` as stored (null for the app's own form)
 * @typedef {{ state: 'untested' } | { state: 'working', path: string, accountKeys: string[] }
 *   | { state: 'failing', outcome: string, path: string, origin?: string, status: number | null }} PersonaSignIn the last `kovo persona test` the server
 *   recorded since the persona was added or edited; `origin`: where it asked, when not at the first origin; `accountKeys` are digests of who it signed in as
 *   (`credential:…`: the credential sent, `user:…`: the user id the checked path answered)
 * @typedef {{ handle: string, state: 'untested' | 'failing', outcome: string | null, command: string | null }} NotWorking
 *   `command` is null when the same check would only answer the same: it needs another request ({@link coverageFixes})
 * @typedef {{ duplicates: string[][], unconfirmed: string[], notWorking: NotWorking[] }} PersonaAccounts `duplicates`:
 *   handles that sign in as one account (counted once); `unconfirmed`: handles Kovo cannot tell apart from the others
 *   (no sign-in identity); `notWorking`: handles not counted because their last sign-in check is missing or not `ok`,
 *   each with the command that checks it (never one that repeats a counted account: a check cannot make it count)
 * @typedef {{ kind: 'resolved', personas: PersonaView[] } | { kind: 'unknown', refs: string[] }} PersonaResolution
 * @typedef {'cross_tenant' | 'privilege' | 'entitlement'} PersonaPair
 * @typedef {{ kind: 'covered', pairs: PersonaPair[], notApplicable: PersonaPair[], accounts: PersonaAccounts,
 *     hint: string }
 *   | { kind: 'thin', pairs: PersonaPair[], missing: PersonaPair[], accounts: PersonaAccounts, hint: string }
 * } PersonaCoverage `covered`: `notApplicable` lists the pairs the set shows the app has no use for (`cross_tenant`
 *   when every account shares one tenant and roles cover `privilege`); `hint` says that and any duplicate, unconfirmed
 *   or not working accounts ('' when there is nothing to say)
 * @typedef {{ kind: 'planned', approvedIds: string[], tier: 0 | 1 | 2 | 3 | undefined,
 *     summary: { approved: string[], available: PersonaView[], coverage: PersonaCoverage } }
 *   | { kind: 'usage', message: string, hint: string }} ScanPersonaPlan
 */

/**
 * The secret-free view of one persona the server returned (`PublicPersona`): never credentials, login emails or usernames.
 * @param {any} p @returns {PersonaView}
 */
export function personaView(p) {
  return {
    id: String(p?.id ?? ''),
    handle: String(p?.handle ?? ''),
    roleLabel: String(p?.roleLabel ?? ''),
    tenantRef: typeof p?.tenantRef === 'string' ? p.tenantRef : null,
    privilege: typeof p?.privilege === 'string' ? p.privilege : null,
    entitlement: p?.entitlement ?? null,
    authKind: String(p?.authKind ?? ''),
    adapter: typeof p?.loginConfig?.adapter === 'string' ? p.loginConfig.adapter : null,
    originAllowlist: Array.isArray(p?.originAllowlist) ? p.originAllowlist.map(String) : [],
    ...signInNameOf(p),
    ...savedCheckOf(p),
    signInVia: typeof p?.loginConfig?.signInVia === 'string' ? p.loginConfig.signInVia : null,
    signIn: signInOf(p?.signInCheck, p?.originAllowlist?.[0]),
  }
}

/**
 * The request saved with a persona and its address, as the server reads them (`checkTargetOf`): one saved for an address that is
 * none of the persona's does not apply. @param {any} p @returns {Pick<PersonaView, 'verifyPath' | 'verifyPost' | 'verifyOrigin'>}
 */
function savedCheckOf(p) {
  const { loginConfig, verifyRequest, originAllowlist } = p ?? {}
  const first = originAllowlist?.[0]
  const origin = verifyRequest?.origin ?? loginConfig?.verifyOrigin ?? first
  if (origin !== first && !originAllowlist.includes(origin)) return { verifyPath: null, verifyPost: null, verifyOrigin: null }
  const page = [verifyRequest?.method === 'GET' ? verifyRequest.path : null, loginConfig?.verifyPath, p?.verifyPath]
    .find(path => typeof path === 'string' && path !== '') ?? null
  const post = verifyRequest?.method === 'POST' ? verifyRequest.path : null
  return { verifyPath: page, verifyPost: post, verifyOrigin: origin === first || (page ?? post) === null ? null : origin }
}

/**
 * A new persona's origins, the one it signs in and is checked at first: the server takes the first for both. That is the
 * lab app's own (`app`), and never the lab's API gateway, which shows no page, however the project lists them.
 * @param {any} detail `projectData()` result @param {string[]} named `--origin`, in the user's own order; empty for the
 *   project's first-party origins @param {string | null} app the lab's `data.origin`, null when no lab is at hand
 * @returns {string[]}
 */
export function personaOrigins(detail, named, app) {
  const own = (detail?.assets ?? []).filter(a => !a?.thirdParty && typeof a?.origin === 'string').map(a => a.origin)
  const gateway = detail?.project?.labGateway?.origin
  const rank = origin => (origin === gateway ? 2 : named.length === 0 && origin === app ? 0 : 1)
  return [...new Set(named.length === 0 ? own : named)].sort((a, b) => rank(a) - rank(b))
}

/** The recorded sign-in check (`PersonaSignInCheck`), or `untested`. @param {any} check @param {unknown} first @returns {PersonaSignIn} */
function signInOf(check, first) {
  if (typeof check?.outcome !== 'string') return { state: 'untested' }
  const path = String(check.path ?? '/')
  if (check.outcome !== 'ok') {
    const at = typeof check.origin === 'string' && check.origin !== first ? { origin: check.origin } : {}
    return { state: 'failing', outcome: check.outcome, path, ...at, status: typeof check.status === 'number' ? check.status : null }
  }
  return { state: 'working', path, accountKeys: Array.isArray(check.accountKeys) ? check.accountKeys.map(String) : [] }
}

/**
 * What a login persona signs in with, and the digest of that name (nulls for a persona that types none). An email is
 * compared without case or surrounding whitespace: apps sign `ADA@x.test` in as `ada@x.test`, so the spelling never makes
 * a second account. A username is compared exactly: `Ada` and `ada` may be two users. A persona stored without the kind
 * (a username once had to go in `--email`) signs in by email only when its name has an `@` (`personaSignsInWith` in
 * `src/domain/persona.ts`).
 * @param {any} p @returns {Pick<PersonaView, 'signInWith' | 'accountKey'>}
 */
function signInNameOf(p) {
  const stored = p?.authKind === 'login' ? p?.loginConfig?.email : undefined
  const name = typeof stored === 'string' ? stored.trim() : ''
  if (name === '') return { signInWith: null, accountKey: null }
  const saved = p.loginConfig.signInWith
  const signInWith = saved === 'email' || saved === 'username' ? saved : name.includes('@') ? 'email' : 'username'
  return { signInWith, accountKey: signInWith === 'email' ? emailAccountKey(name) : digest(name) }
}

const digest = (/** @type {string} */ name) => createHash('sha256').update(name).digest('hex')
/** The `accountKey` of whoever signs in with this address. @param {string} email */
export const emailAccountKey = email => digest(email.trim().toLowerCase())

/** @param {any} detail `projectData()` result, or null for a project that does not exist yet @returns {PersonaView[]} */
export function personaViews(detail) {
  return (Array.isArray(detail?.personas) ? detail.personas : []).map(personaView)
}

/**
 * Resolve each `<handle|id>` to one of the project's personas (exact id or handle match), deduplicated in input order.
 * @param {PersonaView[]} personas @param {string[]} refs @returns {PersonaResolution}
 */
export function resolvePersonaRefs(personas, refs) {
  const picked = new Map()
  const unknown = []
  for (const ref of refs) {
    const hit = personas.find(p => p.id === ref || p.handle === ref)
    if (hit === undefined) unknown.push(ref)
    else picked.set(hit.id, hit)
  }
  return unknown.length ? { kind: 'unknown', refs: unknown } : { kind: 'resolved', personas: [...picked.values()] }
}

const COVERAGE_HINT = Object.freeze({
  empty: 'No test accounts: add two in different tenants (three when the app has roles: an admin and a member in '
    + 'one tenant, a member in another) and pass each with --persona.',
  cross_tenant: 'Add a test account in another tenant (kovo persona add --tenant <other-tenant> ...) so Kovo can test '
    + 'cross-tenant access. In an app without tenants: with roles, add an account with a different --privilege in the '
    + 'same --tenant; without roles, give each user its own --tenant.',
  privilege: 'Add a test account with a different --privilege in the same --tenant as an existing one so Kovo can '
    + 'test access between roles.',
  entitlement: 'Every account has a paid plan: add one you do not subscribe (in the same --tenant, or in another when a '
    + 'plan belongs to the whole tenant) so Kovo can test that paid features are closed to free accounts.',
})
const SINGLE_TENANT_NOTE = 'Cross-tenant access is not applicable: every account is in one tenant, as in a single-tenant '
  + 'app with roles or paid plans. If the app has tenants, add a member in another tenant (kovo persona add --tenant <other-tenant> '
  + '...).'

/** The subscription statuses that give an account its paid plan. */
const PAID_STATUSES = Object.freeze(['active', 'trialing'])

/**
 * Whether an account pays, from what `kovo persona subscribe` recorded: `unknown` when the subscription is not active or
 * the app did not accept (or has not yet accepted) the webhooks about it, so the app may not have granted the plan.
 * @param {PersonaView} p @returns {'paid' | 'free' | 'unknown'}
 */
function billingOf({ entitlement }) {
  if (entitlement === null) return 'free'
  const told = entitlement.webhooks !== 'failed' && entitlement.webhooks !== 'pending'
  return told && PAID_STATUSES.includes(entitlement.status) ? 'paid' : 'unknown'
}

/**
 * The pairs a set of distinct accounts forms, and the ones it shows are missing ({@link personaCoverage}).
 * @param {PersonaView[]} accounts
 * @returns {{ pairs: PersonaPair[], missing: PersonaPair[], singleTenant: boolean }}
 */
function pairsOf(accounts) {
  const attributed = accounts.filter(p => p.tenantRef !== null)
  let crossTenant = false
  let privilege = false
  let plansInTenant = false
  attributed.forEach((a, i) => {
    for (const b of attributed.slice(i + 1)) {
      if (a.tenantRef !== b.tenantRef) {
        crossTenant = true
        continue
      }
      if (a.privilege !== null && b.privilege !== null && a.privilege !== b.privilege) privilege = true
      const plans = [billingOf(a), billingOf(b)]
      if (plans.includes('paid') && plans.includes('free')) plansInTenant = true
    }
  })
  const hasRoles = new Set(accounts.map(p => p.privilege).filter(p => p !== null)).size > 1
  const billing = new Set(accounts.map(billingOf))
  const hasPaid = billing.has('paid')
  const entitlement = hasPaid && billing.has('free')
  return {
    pairs: [
      ...(crossTenant ? ['cross_tenant'] : []), ...(privilege ? ['privilege'] : []), ...(entitlement ? ['entitlement'] : []),
    ],
    missing: [
      ...(crossTenant || privilege || plansInTenant ? [] : ['cross_tenant']),
      ...(hasRoles && !privilege ? ['privilege'] : []),
      ...(hasPaid && !entitlement ? ['entitlement'] : []),
    ],
    singleTenant: !crossTenant && (privilege || plansInTenant),
  }
}

/** @type {PersonaPair[]} */
const PAIR_ORDER = ['cross_tenant', 'privilege', 'entitlement']

/**
 * The comparison pairs a persona set covers, from the attested `tenantRef` and `privilege` fields (the topology
 * the lab seeding reports) and the recorded `entitlement` only: `cross_tenant` = two personas with different tenants;
 * `privilege` = two personas in one
 * tenant with different privileges. A persona without a tenant joins no pair, and one without a privilege joins no
 * privilege pair. `privilege` counts as missing only when the set itself shows roles (two different privileges) and
 * no tenant holds two of them. Two roles in one tenant with no second tenant is a single-tenant app with roles: it
 * covers `privilege`, and `cross_tenant` is not applicable. `entitlement` = one paid and one free account, in one tenant
 * (which, like two roles, makes a single-tenant set covered) or in two (an app that bills whole tenants has no other
 * pair); it counts as missing only when the set shows a paid account and no free one. Only accounts whose last sign-in
 * check was `ok` count: a pair that needs an untested or failing account is missing until that account signs in. A pair
 * only a repeated account's tenant or privilege label formed is missing too: that label has no account of its own.
 * Advisory: it never blocks a scan.
 * @param {PersonaView[]} personas @param {string | null} [projectId] the project the check commands name
 * @param {SentKeys} [sent] @param {{ platform: string }} [ctx] the shell those commands are for
 * @returns {PersonaCoverage}
 */
export function personaCoverage(personas, projectId = null, sent = {}, ctx = THIS_COMPUTER) {
  const { duplicates, unconfirmed, distinct, repeated, unconfirmedNote } = distinctAccounts(personas, sent)
  const lost = lostLabels(personas, distinct)
  const notWorking = distinct.flatMap(p => notWorkingOf(p, projectId, ctx))
  const accounts = { duplicates, unconfirmed, notWorking }
  const counted = pairsOf(distinct.filter(p => p.signIn.state === 'working'))
  // What the set covers once every account signs in: the pairs only a sign-in check, not another account, can add.
  const full = pairsOf(distinct)
  const { pairs } = counted
  const pending = full.pairs.filter(pair => !pairs.includes(pair))
  const missing = PAIR_ORDER.filter(pair =>
    pending.includes(pair) || full.missing.includes(pair) || (lost.pairs.includes(pair) && !full.pairs.includes(pair)))
  const said = notes => notes.filter(Boolean).join(' ')
  const [toRun, stuck] = [notWorking.filter(p => p.command !== null), stuckHandles(notWorking)]
  const signInNote = said([
    toRun.length ? `Not counted, because the last sign-in check is missing or not ok: ${toRun.map(p => p.handle).join(', ')}. Run each `
      + "one's command in accounts.notWorking." : '',
    stuck.length ? `Not counted, because the last check could not tell signed in from signed out: ${stuck.join(', ')}. The same `
      + 'check would answer the same. Missing is an endpoint that answers differently signed in, or one that returns the user\'s own '
      + 'id: find it in the app\'s code, and name it with --verify-path, or with --verify when it takes only POST.' : '',
  ])
  if (!missing.length) {
    // A covered set needs no other account: it only says which labels and handles did not count.
    const lostNote = lost.fact && `${lost.fact}: a different user there is optional, the set is already covered.`
    return { kind: 'covered', pairs, notApplicable: counted.singleTenant ? ['cross_tenant'] : [], accounts,
      hint: said([counted.singleTenant ? SINGLE_TENANT_NOTE : '', signInNote, lostNote, ...repeated.map(fact => `${fact}.`), unconfirmedNote]) }
  }
  const toAdd = missing.filter(pair => full.missing.includes(pair)).map(pair => COVERAGE_HINT[pair])
  const hint = personas.length ? said([
    signInNote, lost.fact && `${lost.fact}: add a different user there.`, ...toAdd,
    ...repeated.map(fact => `${fact}: add a different user instead.`), unconfirmedNote,
  ]) : COVERAGE_HINT.empty
  return { kind: 'thin', pairs, missing, accounts, hint }
}

/**
 * The tenant and privilege labels only repeated accounts carry, so counting each account once leaves them without an
 * account: the pairs those labels formed, and a clause naming the labels ('' for none).
 * @param {PersonaView[]} personas @param {PersonaView[]} distinct @returns {{ pairs: PersonaPair[], fact: string }}
 */
function lostLabels(personas, distinct) {
  const tenants = new Set(distinct.map(p => p.tenantRef))
  const roles = new Set(distinct.map(roleKey))
  const dropped = personas.filter(p => !distinct.includes(p))
  const noTenant = dropped.filter(p => p.tenantRef !== null && !tenants.has(p.tenantRef))
  const noRole = dropped.filter(p => p.privilege !== null && !roles.has(roleKey(p)))
  const labels = [...new Set([
    ...noTenant.map(p => `tenant ${p.tenantRef}`),
    ...noRole.filter(p => !noTenant.includes(p)).map(p => `privilege ${p.privilege}`
      + (p.tenantRef === null ? '' : ` in tenant ${p.tenantRef}`)),
  ])]
  if (labels.length === 0) return { pairs: [], fact: '' }
  const formed = pairsOf(personas).pairs
  const lost = /** @type {PersonaPair[]} */ ([...(noTenant.length ? ['cross_tenant'] : []), ...(noRole.length ? ['privilege'] : [])])
  const handles = [...new Set([...noTenant, ...noRole].map(p => p.handle))].join(', ')
  return {
    pairs: lost.filter(pair => formed.includes(pair)),
    fact: `No distinct account has ${labels.join(' or ')} (only ${handles}, already counted under another handle)`,
  }
}

/** A privilege inside its tenant. @param {PersonaView} p */
const roleKey = p => JSON.stringify([p.tenantRef, p.privilege])

/**
 * The entry of a persona coverage does not count (empty when it signs in).
 * @param {PersonaView} p @param {string | null} projectId @param {{ platform: string }} ctx @returns {NotWorking[]}
 */
function notWorkingOf(p, projectId, ctx) {
  // The server sends a saved POST by itself; a path named here would replace it. It sends a saved path by itself too, so one
  // this shell could misread (the tested app may have chosen it) is not named, nor one at another address, which only it knows to be
  // still the project's.
  const isNamed = p.verifyPath !== null && p.verifyPost === null && p.verifyOrigin === null && canPrint(p.verifyPath, ctx)
  const named = isNamed ? ['--verify-path', p.verifyPath] : []
  const command = kovoCommand([...testArgs([p.handle], projectId), ...named], ctx)
  switch (p.signIn.state) {
    case 'working':
      return []
    case 'untested':
      return [{ handle: p.handle, state: 'untested', outcome: null, command }]
    case 'failing':
      return [{ handle: p.handle, state: 'failing', outcome: p.signIn.outcome, command: answersTheSame(p, p.signIn) ? null : command }]
    default:
      throw new Error(`unexpected sign-in state ${JSON.stringify(p.signIn)}`)
  }
}

/** @param {string[]} handles @param {string | null} projectId */
const testArgs = (handles, projectId) => ['persona', 'test', ...handles, ...(projectId === null ? [] : ['--project', projectId])]

/**
 * Whether a plain check would only repeat a failing one: it asked a page that looks alike signed out, or that does not
 * exist, and nothing else is saved with the persona.
 * @param {PersonaView} p @param {Extract<PersonaSignIn, { state: 'failing' }>} signIn
 */
function answersTheSame(p, { outcome, path, origin = null, status }) {
  const undecided = outcome === 'inconclusive' || (outcome === 'failed' && (status === 404 || status === 405))
  const saved = p.verifyPost ?? p.verifyPath
  return undecided && (saved === null || (saved === path && p.verifyOrigin === origin))
}

/** @param {NotWorking[]} notWorking */
const stuckHandles = notWorking => notWorking.filter(p => p.command === null).map(p => p.handle)

/**
 * The commands behind a coverage hint, for the accounts it names: test the ones a check can still settle, and name a
 * better request for the ones it cannot.
 * @param {PersonaCoverage} coverage @param {string} projectId @param {{ platform: string }} [ctx]
 */
export function coverageFixes({ accounts: { notWorking, unconfirmed } }, projectId, ctx = THIS_COMPUTER) {
  const toRun = notWorking.filter(p => p.command !== null).map(p => p.handle)
  const stuck = stuckHandles(notWorking)
  const unnamed = unconfirmed.filter(handle => !toRun.includes(handle) && !stuck.includes(handle))
  return [
    ...(toRun.length ? [{ text: 'Check that these accounts sign in', command: kovoCommand(testArgs(toRun, projectId), ctx) }] : []),
    ...(stuck.length ? verifyFixes(ctx, testArgs(stuck, projectId), 'Check with a page only signed-in users can open') : []),
    ...(unnamed.length ? verifyFixes(ctx, testArgs(unnamed, projectId), 'Check that these are different users, on a path that '
      + 'returns the user\'s own JSON record') : []),
  ]
}

/** What makes two personas one account, by the key they share. @param {string} key */
export function sharedIdentity(key) {
  if (key.startsWith('credential:')) return 'the same credential'
  if (key.startsWith('user:')) return 'the same user id on the checked page'
  return key.startsWith('username:') ? 'one sign-in username' : 'one sign-in email'
}

/**
 * @typedef {Record<string, string>} SentKeys account keys this CLI knows before any sign-in check recorded them, by persona
 *   id: the digest of the token `kovo persona add` has just sent
 * @typedef {{ members: PersonaView[], keys: Set<string>, shared: Set<string>, counted: PersonaView }} AccountGroup the
 *   personas that are one account, the keys two of them share, and the one coverage counts
 */

/** @param {PersonaView} p @param {SentKeys} sent @returns {string[]} */
function accountKeysOf(p, sent) {
  return [
    ...(p.accountKey === null ? [] : [`${p.signInWith}:${p.accountKey}`]),
    ...(p.signIn.state === 'working' ? p.signIn.accountKeys : []),
    ...(sent[p.id] === undefined ? [] : [sent[p.id]]),
  ]
}

/**
 * The personas grouped by account; the counted one is the first that signs in, else the first.
 * @param {PersonaView[]} personas @param {SentKeys} [sent] @returns {AccountGroup[]}
 */
export function accountGroups(personas, sent = {}) {
  /** @type {Omit<AccountGroup, 'counted'>[]} */
  let groups = []
  for (const p of personas) {
    const keys = accountKeysOf(p, sent)
    const same = groups.filter(g => keys.some(key => g.keys.has(key)))
    groups = [...groups.filter(g => !same.includes(g)), {
      members: [...same.flatMap(g => g.members), p],
      keys: new Set([...same.flatMap(g => [...g.keys]), ...keys]),
      shared: new Set([...same.flatMap(g => [...g.shared]), ...keys.filter(key => same.some(g => g.keys.has(key)))]),
    }]
  }
  return groups.map(g => ({ ...g, counted: g.members.find(p => p.signIn.state === 'working') ?? g.members[0] }))
}

/**
 * Which personas are one account: two that share an identity key (the normalized sign-in email, the exact username, the
 * credential Kovo sent or the user id the checked page answered, never a name) are one account however many handles or tenants it is added
 * under; only one of them counts, a working one first. A persona with no sign-in name and no attested user id
 * cannot be told apart (two tokens may be one user's), so a set holding one says so instead of claiming distinct accounts.
 * @param {PersonaView[]} personas @param {SentKeys} sent
 * @returns {{ duplicates: string[][], unconfirmed: string[], distinct: PersonaView[], repeated: string[],
 *   unconfirmedNote: string }} `repeated`: one clause per account with several handles
 */
function distinctAccounts(personas, sent) {
  const groups = accountGroups(personas, sent)
  const repeats = groups.filter(g => g.members.length > 1)
  const handles = (/** @type {{ members: PersonaView[] }} */ g) => g.members.map(p => p.handle)
  const counted = new Set(groups.map(g => g.counted.id))
  const identified = (/** @type {PersonaView} */ p) => accountKeysOf(p, sent).some(key => !key.startsWith('credential:'))
  const unconfirmed = personas.length > 1 ? personas.filter(p => !identified(p)).map(p => p.handle) : []
  const repeated = repeats.map(g => `${handles(g).join(' and ')} sign in as the same account `
    + `(${[...new Set([...g.shared].map(sharedIdentity))].join(', ')}), so coverage counts them once`)
  const unconfirmedNote = unconfirmed.length === 0
    ? ''
    : `Coverage could not confirm that ${unconfirmed.join(', ')} ${unconfirmed.length > 1 ? 'are' : 'is a'} `
      + `distinct account${unconfirmed.length > 1 ? 's' : ''} (no sign-in email, username or user id): make sure each persona is a different user. A check on the page or API that `
      + `answers the signed-in user's own JSON record confirms it.`
  return {
    duplicates: repeats.map(handles), unconfirmed, distinct: personas.filter(p => counted.has(p.id)), repeated, unconfirmedNote,
  }
}

/**
 * `kovo scan --persona …`: the persona ids to approve and the capability tier to request. Signing in needs tier 2 or 3
 * (the server drops personas below tier 2), so personas raise an unset tier to 2 like the dashboard does, and an
 * explicit `--tier 0|1` with personas is refused instead of silently scanning signed out.
 * @param {{ projectId: string | null, detail: any, refs: string[], tier: number | undefined }} input
 * @param {{ platform: string }} [ctx] the shell its commands are for
 * @returns {ScanPersonaPlan}
 */
export function planScanPersonas({ projectId, detail, refs, tier }, ctx = THIS_COMPUTER) {
  const available = personaViews(detail)
  const asTier = /** @type {0 | 1 | 2 | 3 | undefined} */ (tier)
  if (!refs.length) {
    return { kind: 'planned', approvedIds: [], tier: asTier, summary: { approved: [], available, coverage: personaCoverage([], projectId, {}, ctx) } }
  }
  if (projectId === null) {
    return {
      kind: 'usage',
      message: '--persona needs a project that already has test accounts: pass --project <id>, or run kovo scan in the '
        + 'repo of a lab Kovo booted. Add accounts with kovo persona add.',
      hint: 'kovo persona list --json',
    }
  }
  const resolved = resolvePersonaRefs(available, refs)
  if (resolved.kind === 'unknown') {
    const known = available.map(p => p.handle).join(', ') || 'none yet'
    return {
      kind: 'usage',
      message: `Unknown persona ${resolved.refs.join(', ')} in project ${projectId} (its personas: ${known}).`,
      hint: kovoCommand(['persona', 'list', '--project', projectId, '--json'], ctx),
    }
  }
  if (tier === 0 || tier === 1) {
    return {
      kind: 'usage',
      message: `--persona signs in, which needs --tier 2 or 3 (got --tier ${tier}). Drop --tier, or pass --tier 2.`,
      hint: kovoCommand(['scan', '--project', projectId, ...refs.flatMap(r => ['--persona', r]), '--json'], ctx),
    }
  }
  return {
    kind: 'planned',
    approvedIds: resolved.personas.map(p => p.id),
    tier: asTier ?? 2,
    summary: { approved: resolved.personas.map(p => p.handle), available, coverage: personaCoverage(resolved.personas, projectId, {}, ctx) },
  }
}

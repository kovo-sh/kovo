// `kovo persona add --all-lab-accounts`: every test account `.kovo/lab.json` lists, added in one command. The lab file already
// holds each one's address and made-up password, so nobody types or passes one, and no answer shows one.
import { joinAsExistingUser } from './lab-clerk-organizations.mjs'
import { labSupabaseAccounts } from './lab-supabase-config.mjs'
import { readLabSignIn } from './lab-idp.mjs'
import { HANDLE_RE, parsePersonaLabels } from './lab-persona-labels.mjs'
import { readManifestObject } from './lab-repo-config.mjs'
import { SIGN_IN_SERVICES } from './lab-sign-in-services.mjs'
import { mailAccountSecret } from './persona-add-input.mjs'
import { labClerk, loginConfigOf, newPersona, scrub, storedClerkRole, viaSignInProvider } from './persona-add-provider.mjs'
import { personaLab, usage } from './persona-context.mjs'
import { coverageFixes, emailAccountKey, personaCoverage, personaViews } from './persona-scan.mjs'
import { removeEach } from './persona-test-output.mjs'
import { resolveHome, rpcCall } from './rpc.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./persona-scan.mjs').PersonaView} PersonaView
 * @typedef {import('./lab-persona-labels.mjs').PersonaLabels} PersonaLabels
 * @typedef {{ email: string, password: string | null, labels: PersonaLabels }} LabAccount `password`: null for one that signs
 *   in with what the app mails it
 * @typedef {{ email: string, handle: string, tenantRef: string | null, privilege: string | null }} RowPersona
 * @typedef {(RowPersona & { result: 'added' })
 *   | (RowPersona & { result: 'already_there', differs: ('tenant' | 'privilege' | 'role')[] })
 *   | { email: string, handle: string | null, result: 'failed', reason: string }} AccountRow `differs`: what the lab file now says
 *   otherwise of a persona that was there, which stays as it is
 */

const HINT = 'kovo persona add --help'

/**
 * The lab file's accounts, each address once: one that two blocks list signs in as the first of them says, so those that sign in on a
 * page of the lab come first, as in `viaSignInProvider`.
 * @param {string} repo @returns {LabAccount[]}
 */
function readLabAccounts(repo) {
  const file = readManifestObject(repo)
  const signIn = readLabSignIn(repo)
  const supabase = file.kind === 'invalid' ? file : labSupabaseAccounts(file.value)
  if (file.kind === 'invalid') throw new CliError(file.reason, { hint: HINT })
  if (signIn.kind === 'invalid') throw new CliError(signIn.reason, { hint: HINT })
  if (supabase.kind === 'invalid') throw new CliError(supabase.reason, { hint: HINT })
  const viaService = SIGN_IN_SERVICES.flatMap(({ accounts, signInVia }) => {
    const read = accounts(repo)
    if (read.kind === 'invalid') throw new CliError(read.reason, { hint: HINT })
    const via = signInVia(repo)
    return read.accounts.map(account => ({ via, account }))
  })
  const ofServices = (/** @type {'form' | 'sso'} */ wanted) => viaService.flatMap(({ via, account }) => via === wanted ? [account] : [])
  /** @type {Map<string, LabAccount>} */
  const accounts = new Map()
  const { signIn: { accounts: viaProvider = [], mail = [] } = {}, supabase: { accounts: viaSupabase = [] } = {} } = file.value
  // The readers above checked every entry.
  const listed = [...viaProvider, ...mail, ...ofServices('sso'), ...viaSupabase, ...ofServices('form')]
  for (const { email, password = null, persona } of listed) {
    const parsed = parsePersonaLabels(persona)
    if (parsed.kind === 'wrong') throw new CliError(`.kovo/lab.json ${email}${parsed.why}.`, { hint: HINT })
    const key = email.trim().toLowerCase()
    const first = accounts.get(key)
    if (first === undefined) {
      accounts.set(key, { email, password, labels: parsed.labels })
      continue
    }
    for (const name of /** @type {(keyof PersonaLabels)[]} */ (Object.keys(first.labels))) first.labels[name] ??= parsed.labels[name]
  }
  return [...accounts.values()]
}

/** Whether `--all-lab-accounts` has anything to add. @param {string} repo */
export const listsLabAccounts = repo => readLabAccounts(repo).length > 0

/** A handle from an address: what is before the `@`, or all of it when another account has that one. @param {string} email */
const handlesFrom = email => [email.slice(0, email.lastIndexOf('@')), email].map(text =>
  text.toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^[^a-z0-9]+/, '').slice(0, 48).replace(/-+$/, ''))

/**
 * What the lab file now says otherwise of a persona that is there. @param {PersonaLabels} labels @param {PersonaView} persona
 * @returns {('tenant' | 'privilege' | 'role')[]}
 */
function differs({ tenant, privilege, role }, persona) {
  const other = (/** @type {string | null} */ wanted, /** @type {string | null} */ stored) => wanted !== null && wanted !== stored
  return [
    ...(other(tenant, persona.tenantRef) ? [/** @type {const} */ ('tenant')] : []),
    ...(other(privilege, persona.privilege) ? [/** @type {const} */ ('privilege')] : []),
    ...(other(role, persona.roleLabel) ? [/** @type {const} */ ('role')] : []),
  ]
}

/**
 * Add the accounts the project lacks, one after another; one that fails stops none of the others. An account is there when a
 * persona signs in with its address, whatever its handle, and stays as it is.
 * @param {Record<string, any>} flags checked by `checkAddFlags`
 * @param {{ project: import('./persona-context.mjs').PersonaProject, detail: any, origins: string[],
 *   reader: 'terminal' | 'envelope', io: import('./persona-add-input.mjs').SecretIo }} target `detail`: `projectData()`; an envelope
 *   has each reason in its row
 * @param {(status: string, message: string, data: unknown, fixes: import('./persona-test-output.mjs').Fix[]) => number} emit
 */
export async function addLabAccounts(ctx, flags, conn, { project, detail, origins, reader, io }, emit) {
  const home = resolveHome(ctx, flags.dir)
  const lab = await personaLab(ctx, home, project)
  if (lab === null) {
    throw usage('--all-lab-accounts reads .kovo/lab.json of a lab Kovo booted: run it in that lab\'s repo.', 'kovo lab boot --json')
  }
  const accounts = readLabAccounts(lab.repo)
  if (accounts.length === 0) {
    const lists = ['signIn.accounts', 'signIn.mail', 'supabase.accounts', ...SIGN_IN_SERVICES.map(({ accountsAt }) => accountsAt)]
      .map(name => `\`${name}\``)
    throw usage(`.kovo/lab.json lists no accounts: --all-lab-accounts adds those of ${lists.slice(0, -1).join(', ')} and ${lists.at(-1)}. `
      + 'Add any other account by itself.', HINT)
  }
  const before = personaViews(detail)
  const clerk = await labClerk(ctx, home, project)
  const wanted = new Set(accounts.map(a => a.labels.handle))
  const used = new Set(before.map(p => p.handle))
  /** @type {AccountRow[]} */
  const rows = []
  /** Accounts that are new in the Clerk organization of their tenant. @type {string[]} */
  const joined = []
  /** Those that got back the Clerk role they were added with. @type {string[]} */
  const changedRole = []
  /** @returns {Promise<string | null>} why Clerk refused, else null */
  const join = async (/** @type {string} */ email, /** @type {string} */ handle, /** @type {string | null} */ tenant,
    /** @type {string | null} */ privilege, /** @type {string | null} */ clerkRole) => {
    const membership = await joinAsExistingUser(io.fetch, clerk, { email, tenant, privilege, clerkRole })
    if (membership.kind === 'joined') joined.push(handle)
    if (membership.kind === 'changed') changedRole.push(handle)
    return membership.kind === 'failed' ? membership.reason : null
  }
  for (const { email, password, labels } of accounts) {
    const there = before.find(p => p.signInWith === 'email' && p.accountKey === emailAccountKey(email))
    if (there !== undefined) {
      const { handle, tenantRef, privilege } = there
      const refused = await join(email, handle, tenantRef, privilege, storedClerkRole(detail, there.id))
      if (refused !== null) {
        rows.push({ email, handle, result: 'failed', reason: `The account was there already, but ${refused}` })
        continue
      }
      rows.push({ email, handle, result: 'already_there', tenantRef, privilege, differs: differs(labels, there) })
      continue
    }
    const handle = labels.handle ?? handlesFrom(email).find(h => HANDLE_RE.test(h) && !used.has(h) && !wanted.has(h)) ?? null
    if (handle === null || used.has(handle)) {
      const reason = `${handle === null ? 'No free handle comes from its address' : `Another account has the handle ${handle}`}: give it `
        + 'its own `persona.handle` in .kovo/lab.json.'
      rows.push({ email, handle, result: 'failed', reason })
      continue
    }
    const refused = await join(email, handle, labels.tenant, labels.privilege, null)
    if (refused !== null) {
      rows.push({ email, handle, result: 'failed', reason: refused })
      continue
    }
    const via = await viaSignInProvider(ctx, { ...flags, email }, home, project)
    const secret = password ?? mailPassword(email)
    try {
      await rpcCall(ctx, conn, 'registerPersona', {
        ...newPersona(project, { ...labels, handle }, origins), authKind: 'login', secret,
        loginConfig: loginConfigOf(flags, { email }, via),
      })
      used.add(handle)
      rows.push({ email, handle, result: 'added', tenantRef: labels.tenant, privilege: labels.privilege })
    } catch (error) {
      rows.push({ email, handle, result: 'failed', reason: scrub(error?.message ?? error, secret) })
    }
  }
  const personas = personaViews(await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId }))
  const coverage = personaCoverage(personas, project.projectId, {}, ctx)
  const failed = rows.flatMap(r => (r.result === 'failed' ? [r] : []))
  const changed = rows.flatMap(r => (r.result === 'already_there' && r.differs.length > 0 ? [r.handle] : []))
  const again = 'run this command again'
  return emit(failed.length === 0 ? 'ok' : 'error', summary(rows, project.projectId, changed, { joined, changedRole }, reader),
    { projectId: project.projectId, accounts: rows, coverage }, [
      ...(failed.length === 0 ? [] : [{
        text: `Fix what stopped ${failed.map(r => r.email).join(', ')}, then ${again}: it adds only what is missing`, command: null,
      }]),
      ...removeEach(changed, project.projectId, `To take the lab file's tenant or role, remove the account, then ${again}`),
      ...coverageFixes(coverage, project.projectId, ctx),
    ])
}

/** The stored value of an account that has no password. @param {string} email */
function mailPassword(email) {
  const secret = mailAccountSecret({ email }, 'listed')
  if (secret.kind !== 'secret') throw new CliError(secret.reason)
  return secret.value
}

/** @param {AccountRow[]} rows @param {string} projectId @param {string[]} changed
 * @param {{ joined: string[], changedRole: string[] }} inClerk @param {'terminal' | 'envelope'} reader */
function summary(rows, projectId, changed, { joined, changedRole }, reader) {
  const names = (/** @type {AccountRow['result']} */ result) => rows.filter(r => r.result === result).map(r => r.handle ?? r.email)
  const [added, there] = [names('added'), names('already_there')]
  const failed = rows.flatMap(r => (r.result === 'failed' ? [r] : []))
  const unlabelled = rows.flatMap(r => (r.result === 'added' && r.tenantRef === null && r.privilege === null ? [r.handle] : []))
  return [
    `Added ${added.length} of the ${rows.length} accounts in .kovo/lab.json to project ${projectId}`
      + `${added.length === 0 ? '' : `: ${added.join(', ')}`}.`,
    there.length === 0 ? '' : `Already there, not changed: ${there.join(', ')}.`,
    changed.length === 0 ? '' : `The lab file now gives another tenant or role to ${changed.join(', ')}.`,
    joined.length === 0 ? '' : `In Clerk, Kovo made ${joined.join(', ')} a member of the organization of its tenant.`,
    changedRole.length === 0 ? '' : `In Clerk, Kovo gave ${changedRole.join(', ')} the role it was added with (\`--clerk-role\`).`,
    unlabelled.length === 0 ? '' : `The lab file gives no tenant or privilege for ${unlabelled.join(', ')}: `
      + "they go in the account's `persona` there.",
    failed.length === 0 ? '' : `Not added: ${reader === 'terminal'
      ? failed.map(r => `${r.email} (${r.reason})`).join('; ')
      : `${failed.map(r => r.email).join(', ')} (data.accounts has each reason)`}.`,
  ].filter(Boolean).join(' ')
}

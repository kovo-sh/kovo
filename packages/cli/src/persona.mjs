// `kovo persona add|list|remove|test`: the project's test accounts ("personas") over the dashboard's server functions
// (`subscribe` is in persona-subscribe.mjs).
// Secrets come only from stdin (`--secret-stdin`) or a hidden TTY prompt (`--secret-prompt`): never argv, never echoed.
import { randomUUID } from 'node:crypto'
import { checkLabAddresses } from './lab-address.mjs'
import { clerkTestAddress, liveClerkProblem, newClerkPassword, personaClerk, registerLabSignIn } from './lab-clerk.mjs'
import { recordToldUser } from './lab-clerk-events.mjs'
import { labEngine } from './lab-engine.mjs'
import { readLabRecord } from './lab-record.mjs'
import { normalizeOrigin } from './scan-target.mjs'
import {
  addAgainCommand, checkAddFlags, checkLoginUrlOrigin, mailAccountSecret, mailSignInFixes, PROCESS_IO, readSecret, readStorageState,
  userPromptCommand, withPipedBody,
} from './persona-add-input.mjs'
import { addLabAccounts } from './persona-add-lab-accounts.mjs'
import {
  addedBefore, clerkRoleForPersona, clerkTeller, clerkUserNote, createClerkUserForPersona, joinExistingClerkUser, labClerk, loginConfigOf,
  newPersona, scrub, storedClerkRole, tellAppAgain, toldApp, viaSignInProvider,
} from './persona-add-provider.mjs'
import {
  connect, labAppOrigin, noPositionals, personaLab, personaProject, personaRef, pickPersona, textEmit, usage,
} from './persona-context.mjs'
import { duplicateFix, duplicateHandles, duplicateOf, duplicateSentence, sentCredentialKey } from './persona-duplicates.mjs'
import { coverageFixes, personaCoverage, personaOrigins, personaViews } from './persona-scan.mjs'
import {
  checkInTurn, checkSignIn, explainNoOrganization, knownRepeat, lostAccountsAdvice, markDuplicates, silentClerkAdvice,
} from './persona-sign-in-check.mjs'
import { missingCallsText, missingTenantCalls, wrongNamesSince } from './persona-sign-in-lab.mjs'
import { nameOtherForms } from './persona-sign-in-forms.mjs'
import { personaTestReport } from './persona-test-output.mjs'
import { verifyTarget } from './persona-verify-request.mjs'
import { resolveHome, rpcCall } from './rpc.mjs'
import { agentCommand } from './runs.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError, table } from './util.mjs'

/**
 * @typedef {import('./persona-scan.mjs').PersonaView} PersonaView
 * @typedef {import('./persona-add-input.mjs').SecretIo} SecretIo
 */

/** Look up one persona of the project by handle or id. */
async function findPersona(ctx, conn, project, ref) {
  return pickPersona(await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId }), project, ref)
}

const describe = p => {
  const plan = p.entitlement === null ? '' : `, subscribed to ${p.entitlement.price} (${p.entitlement.status})`
  const by = p.signInWith === 'username' ? ' by username' : ''
  return `${p.handle} (${p.authKind}${by}${p.tenantRef ? `, tenant ${p.tenantRef}` : ''}${plan})`
}

/** The last sign-in check in one word. @param {import('./persona-scan.mjs').PersonaSignIn} signIn */
function signInCell(signIn) {
  switch (signIn.state) {
    case 'working':
      return 'ok'
    case 'untested':
      return 'not tested'
    case 'failing':
      return signIn.outcome
    default:
      throw new CliError(`Unexpected sign-in state: ${JSON.stringify(signIn)}`)
  }
}

/** `kovo persona list [--project <id>] [--json]`. */
export function cmdPersonaList(ctx, flags, positionals) {
  return agentCommand(ctx, flags, 'persona list', async emit => {
    noPositionals(positionals)
    const project = await personaProject(ctx, flags)
    const personas = personaViews(await rpcCall(ctx, connect(ctx, flags), 'projectData', { projectId: project.projectId }))
    const coverage = personaCoverage(personas, project.projectId, {}, ctx)
    const data = { projectId: project.projectId, projectSource: project.source, personas, coverage }
    if (emit) {
      if (!personas.length) {
        return emit('ok', `Project ${project.projectId} has no test accounts yet. Add one with kovo persona add.`, data)
      }
      // The coverage note is said once, in data.coverage.hint.
      const thin = coverage.hint ? ` Coverage is ${coverage.kind}: read data.coverage.hint.` : ''
      const message = `Project ${project.projectId} has ${personas.length} test account(s): `
        + `${personas.map(describe).join(', ')}. Scan signed in with kovo scan --persona <handle>.${thin}`
      return emit('ok', message, data, coverageFixes(coverage, project.projectId, ctx))
    }
    if (!personas.length) {
      ctx.out(`No test accounts yet in project ${project.projectId}. Add one with \`kovo persona add\`.`)
      return 0
    }
    ctx.out(table(personas.map(p => [p.handle, p.authKind, p.tenantRef ?? '', p.privilege ?? '', p.entitlement?.price ?? '', p.roleLabel,
      signInCell(p.signIn), p.id]), ['HANDLE', 'KIND', 'TENANT', 'PRIVILEGE', 'PLAN', 'ROLE', 'SIGN-IN', 'ID']))
    return 0
  })
}

/**
 * `kovo persona add …`: register one test account on the project. Without a secret source (or with
 * `--secret-prompt` and no terminal) it stops with `needs_human` and the exact command the user runs themselves.
 * `--all-lab-accounts` registers every account of the lab file instead (persona-add-lab-accounts.mjs).
 * @param {SecretIo} [io]
 */
export function cmdPersonaAdd(ctx, flags, positionals, io = PROCESS_IO) {
  return agentCommand(ctx, flags, 'persona add', async agentEmit => {
    const emit = agentEmit ?? textEmit(ctx)
    noPositionals(positionals)
    const kind = checkAddFlags(flags)
    const project = await personaProject(ctx, flags)
    const conn = connect(ctx, flags)
    const detail = await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId })
    const app = await labAppOrigin(ctx, resolveHome(ctx, flags.dir), project)
    const named = (flags.origin ?? []).map(o => normalizeOrigin(o))
    const lab = await personaLab(ctx, resolveHome(ctx, flags.dir), project)
    if (lab !== null) {
      const service = readLabRecord(resolveHome(ctx, flags.dir), lab.name)?.restore?.service ?? null
      checkLabAddresses(ctx, { detail, origins: named, loginUrl: flags['login-url'] }, { repo: lab.repo, service })
    }
    const origins = personaOrigins(detail, named, app)
    if (!origins.length) throw usage(`Project ${project.projectId} has no origins yet: pass --origin <url>.`, 'kovo persona add --help')
    checkLoginUrlOrigin(ctx, flags['login-url'], origins)
    if (kind === 'lab_accounts') {
      const reader = agentEmit === null ? 'terminal' : 'envelope'
      return addLabAccounts(ctx, flags, conn, { project, detail, origins, reader, io }, emit)
    }
    const clerk = await labClerk(ctx, resolveHome(ctx, flags.dir), project)
    const live = flags['create-in-clerk'] && lab !== null ? liveClerkProblem(lab.repo) : null
    if (live !== null) throw new CliError(live, { hint: 'kovo lab boot --json' })
    if (flags['create-in-clerk'] && clerk.kind === 'none') {
      throw usage('--create-in-clerk needs a lab that runs Clerk in test mode (`kovo lab vendor clerk --use test`, then '
        + '`kovo lab boot --json`): run it in that lab\'s repo.', 'kovo lab boot --json')
    }
    // `kovo lab boot` registers it too; again here for a lab booted by an older Kovo (idempotent).
    if (clerk.kind === 'clerk' && clerk.signIn !== null) {
      const signIn = await registerLabSignIn((name, data) => rpcCall(ctx, conn, name, data), project.projectId, clerk.signIn)
      if (signIn.kind === 'failed') throw new CliError(signIn.reason, { hint: 'kovo lab boot --json' })
    }
    // A Clerk test address: Kovo's sign-in answers its email-code step with Clerk's fixed development code.
    const email = flags['create-in-clerk'] ? clerkTestAddress(flags.email) : flags.email
    const again = addAgainCommand(ctx, flags, project)
    const test = (/** @type {string} */ handle) => kovoCommand(['persona', 'test', handle, '--project', project.projectId], ctx)
    const tellApp = clerk.kind === 'clerk' && lab !== null && flags['create-in-clerk']
      ? clerkTeller(ctx, io, clerk, resolveHome(ctx, flags.dir), lab) : null
    const there = tellApp === null ? undefined : addedBefore(detail, flags, email)
    if (clerk.kind === 'clerk' && tellApp !== null && there !== undefined) {
      const remove = kovoCommand(['persona', 'remove', there.handle, '--project', project.projectId], ctx)
      const { id, organization: at, note, told } = await tellAppAgain(io, clerk, tellApp, {
        ...{ handle: there.handle, email, tenant: there.tenantRef, privilege: there.privilege },
        ...{ clerkRole: storedClerkRole(detail, there.id), again, remove },
      })
      recordToldUser(resolveHome(ctx, flags.dir), /** @type {NonNullable<typeof lab>} */ (lab).name, detail, there.id, told)
      const { status, said, data, fixes } = toldApp(told, at, again)
      const personas = personaViews(detail)
      return emit(status, `Persona ${describe(there)} is in project ${project.projectId} already, and stays as it is.${note}${said}`, {
        projectId: project.projectId, persona: there, duplicateOf: duplicateHandles(duplicateOf(personas, there.id)),
        coverage: personaCoverage(personas, project.projectId, {}, ctx), clerkUserId: id,
        ...(at === null ? {} : { clerkOrganization: at }), ...data,
      }, [...fixes, { text: 'Check that the persona signs in', command: test(there.handle) }])
    }
    const roleNote = await clerkRoleForPersona(io, clerk, flags['clerk-role'], again)
    // The server keeps the sign-in name in `email`, whichever it is; `signInWith` marks a username.
    const signInName = flags.username === undefined ? { email } : { email: flags.username, signInWith: 'username' }
    const base = newPersona(project, {
      handle: flags.handle, tenant: flags.tenant ?? null, privilege: flags.privilege ?? null, role: flags.role ?? null,
    }, origins)
    const verifyPath = flags['verify-path'] === undefined ? {} : { verifyPath: flags['verify-path'] }
    let created
    /** @type {string | null} */
    let sentKey = null
    /** @type {string | null} */
    let clerkUserId = null
    let clerkUser = ''
    let organizationNote = ''
    /** @type {import('./persona-add-provider.mjs').ClerkOrganization | null} */
    let organization = null
    /** @type {import('./lab-clerk-events.mjs').ClerkEventReport | null} */
    let told = null
    const viaProvider = kind === 'login' ? await viaSignInProvider(ctx, flags, resolveHome(ctx, flags.dir), project) : { kind: /** @type {const} */ ('no') }
    if (kind === 'storage_state') {
      const storageState = readStorageState(ctx, flags['storage-state'])
      created = await rpcCall(ctx, conn, 'registerBrowserSessionPersona', { ...base, storageState, ...verifyPath })
    } else {
      const secret = clerk.kind === 'clerk' && flags['create-in-clerk']
        ? { kind: /** @type {const} */ ('secret'), value: newClerkPassword() }
        : viaProvider.kind === 'mail' ? mailAccountSecret(flags, viaProvider.from) : await readSecret(flags, io)
      if (secret.kind === 'missing') {
        const command = userPromptCommand(ctx, flags, project)
        // Every booted lab has the mail catcher; a `signIn.accounts` account has the provider's password.
        const inLab = await personaLab(ctx, resolveHome(ctx, flags.dir), project) !== null
        const byMail = inLab && viaProvider.kind === 'no' ? mailSignInFixes(ctx, flags, project) : []
        // The line itself is said once, as the remediation command (a terminal prints it under the message).
        const message = `${secret.reason} The user (not the agent) runs the line below in their own terminal and types `
          + 'it at a hidden prompt. Agents: relay that line in full and wait; never ask for the secret in chat or '
          + 'put it on a command line.'
          + (byMail.length === 0 ? '' : ' An account the app mails a link or a code has no secret: run its --sign-in-via mail-link or '
            + 'mail-code line yourself.')
        return emit('needs_human', message, { projectId: project.projectId, handle: flags.handle },
          [{ text: 'The user runs this in their own terminal', command }, ...byMail])
      }
      const account = { email, tenant: base.tenantRef, privilege: base.privilege, clerkRole: flags['clerk-role'] ?? null }
      if (kind === 'login' && email !== undefined && !flags['create-in-clerk'])
        ({ note: organizationNote, organization } = await joinExistingClerkUser(io, clerk, account, again))
      const loginConfig = loginConfigOf(flags, signInName, viaProvider)
      const input = {
        ...base, authKind: kind, secret: secret.value,
        ...(kind === 'login' ? { loginConfig } : verifyPath), ...(kind === 'header' ? { headerName: flags['header-name'] } : {}),
      }
      try {
        created = await rpcCall(ctx, conn, 'registerPersona', input)
      } catch (error) {
        throw new CliError(scrub(error?.message ?? error, secret.value), { exitCode: error?.exitCode ?? 1, hint: error?.hint })
      }
      sentKey = sentCredentialKey(kind, flags['header-name'], secret.value)
      if (clerk.kind === 'clerk' && flags['create-in-clerk'] && typeof created?.id === 'string') {
        const personaId = created.id
        const user = await createClerkUserForPersona(io, clerk, { ...account, password: secret.value }, () =>
          rpcCall(ctx, conn, 'removePersona', { requestId: randomUUID(), projectId: project.projectId, personaId }), again)
        clerkUserId = user.id
        clerkUser = clerkUserNote(clerk, email, user)
        organizationNote = `${roleNote}${user.note}`
        organization = user.organization
        // Last, so Clerk's answers have everything Kovo did there.
        if (tellApp !== null && lab !== null) {
          told = await tellApp(user.events)
          recordToldUser(resolveHome(ctx, flags.dir), lab.name, detail, personaId, told)
        }
      }
    }
    if (typeof created?.id !== 'string') throw new CliError('The Kovo server returned no persona id.')
    // The register RPCs return only { id, handle }: read the stored persona back so the envelope is complete.
    const stored = await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId })
    const persona = pickPersona(stored, project, created.id)
    const personas = personaViews(stored)
    const sent = sentKey === null ? {} : { [persona.id]: sentKey }
    const duplicate = duplicateOf(personas, persona.id, sent)
    const toldNow = toldApp(told, organization, again)
    const data = {
      projectId: project.projectId, persona, duplicateOf: duplicateHandles(duplicate),
      coverage: personaCoverage(personas, project.projectId, sent, ctx), ...(clerkUserId === null ? {} : { clerkUserId }),
      ...(organization === null ? {} : { clerkOrganization: organization }), ...toldNow.data,
    }
    const noRole = base.roleLabel.trim() === '' ? ' It has no role label: --privilege or --role sets one.' : ''
    const provider = viaProvider.kind === 'listed'
      ? ` Kovo signs it in through the lab's ${viaProvider.signInVia === 'sso' ? '' : `${viaProvider.signInVia} `}sign-in provider, `
        + `because \`${viaProvider.listedIn}\` in .kovo/lab.json lists it.`
      : viaProvider.kind === 'mail'
        ? ` It has no password: each time, Kovo asks the app to mail ${email} and ${viaProvider.signInVia === 'mail-link'
          ? 'opens the link' : 'types the code'} it finds in the lab's mail catcher.` : ''
    const message = `Added persona ${describe(persona)} to project ${project.projectId}.${duplicateSentence(persona.handle, duplicate)}`
      + `${noRole}${clerkUser}${organizationNote}${toldNow.said}${provider} Check that it signs in: ${test(persona.handle)}`
    return emit(toldNow.status, message, data, [
      ...toldNow.fixes, ...duplicateFix(persona.handle, duplicate, project.projectId),
      { text: 'Check that the persona signs in', command: test(persona.handle) },
    ])
  })
}

/** `kovo persona remove <handle|id> [--project <id>] [--json]`. */
export function cmdPersonaRemove(ctx, flags, positionals) {
  return agentCommand(ctx, flags, 'persona remove', async agentEmit => {
    const emit = agentEmit ?? textEmit(ctx)
    const ref = personaRef(positionals, 'remove')
    const project = await personaProject(ctx, flags)
    const conn = connect(ctx, flags)
    const persona = await findPersona(ctx, conn, project, ref)
    await rpcCall(ctx, conn, 'removePersona', { requestId: randomUUID(), projectId: project.projectId, personaId: persona.id })
    return emit('ok', `Removed persona ${persona.handle} from project ${project.projectId}.`,
      { projectId: project.projectId, persona })
  })
}

/**
 * `kovo persona test <handle|id>... [--origin <url>] [--verify-path <path> | --verify 'POST <path>' --verify-read-only]
 * [--fresh]`: check that each named persona signs in. `--fresh` never reuses the session the server holds.
 * The answer groups the personas that share an outcome and its advice (persona-test-output.mjs), with the wait of a
 * rate-limited one in its entry's `rateLimit`. A persona whose sign-in email or username another one has is reported as its
 * duplicate without a sign-in.
 * @param {SecretIo} [io]
 */
export function cmdPersonaTest(ctx, flags, positionals, io = PROCESS_IO) {
  return agentCommand(ctx, flags, 'persona test', async agentEmit => {
    const emit = agentEmit ?? textEmit(ctx)
    personaRef(positionals, 'test')
    const target = verifyTarget(await withPipedBody(flags, io))
    const project = await personaProject(ctx, flags)
    const conn = connect(ctx, flags)
    const detail = await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId })
    const named = positionals.map(ref => pickPersona(detail, project, String(ref)))
    const personas = [...new Map(named.map(p => [p.id, p])).values()]
    const words = agentEmit === null ? 'quote' : 'refer'
    const check = (/** @type {PersonaView} */ persona) => checkSignIn(ctx, conn, flags, target, project, persona, words)
    const before = personaViews(detail)
    const known = (/** @type {PersonaView} */ persona) => knownRepeat(before, persona)
    const since = new Date(ctx.now())
    const checked = personas.length === 1
      ? [{ persona: personas[0], verdict: known(personas[0]) ?? await check(personas[0]), rateLimit: null }]
      : await checkInTurn(ctx, personas, known, check)
    const now = await rpcCall(ctx, conn, 'projectData', { projectId: project.projectId })
    const after = personaViews(now)
    const home = resolveHome(ctx, flags.dir)
    const testedLab = await personaLab(ctx, home, project)
    const lab = checked.some(({ verdict }) => verdict.status === 'error') ? testedLab : null
    const clerk = lab === null ? { kind: /** @type {const} */ ('none') } : personaClerk(home, lab.name, lab.repo)
    const silent = await silentClerkAdvice(io.fetch, clerk, checked, project.projectId, ctx)
    const advised = nameOtherForms(checked, now, project.projectId, ctx)
    const explained = lab === null || silent !== null
      ? advised
      : await explainNoOrganization(io.fetch, clerk, advised, now, { projectId: project.projectId, repo: lab.repo }, ctx)
    const done = markDuplicates(before, after, explained, project.projectId)
    const said = personaTestReport(done, project.projectId, agentEmit === null ? 'terminal' : 'envelope', ctx)
    const missing = testedLab === null ? null : await missingTenantCalls(() => labEngine(ctx, home), testedLab, since)
    const wrong = testedLab === null ? '' : await wrongNamesSince(() => labEngine(ctx, home), home, testedLab, since)
    const report = missing === null ? said : {
      ...said, message: said.message + missingCallsText(missing) + wrong,
      data: { ...said.data, ...(missing.kind === 'read' && missing.calls.length > 0 ? { missingTenantCalls: missing.calls } : {}) },
    }
    const record = lab === null ? null : readLabRecord(home, lab.name)
    const lost = lab === null || record === null ? null : lostAccountsAdvice(after, checked, record.database, lab.repo, ctx)
    if (silent !== null) return emit(report.status, silent.message, report.data, [silent.fix])
    if (lost === null) return emit(report.status, report.message, report.data, report.fixes)
    return emit(report.status, `${lost.message} ${report.message}`, report.data, [lost.fix, ...report.fixes])
  })
}

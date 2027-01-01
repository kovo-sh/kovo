// What a boot tells of the project's accounts when the lab's gateway (`lab-register.mjs`) is new to them, or is gone.
import { SIGN_IN_SERVICES } from './lab-sign-in-services.mjs'
import { storedAdd } from './persona-add-again.mjs'
import { emailAccountKey, personaViews } from './persona-scan.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * @typedef {import('./lab-register.mjs').LabGateway} LabGateway
 * @typedef {import('./lab-news.mjs').FoundAgain<'accounts_without_gateway' | 'gateway_needs_newer_server'>
 *   | import('./lab-news.mjs').Happened<'old_gateway_removed'>} GatewayWarning
 */

/**
 * An account keeps the addresses it was added with, and Kovo cannot add one: it signs in again only with a password that it does not
 * show. So the boot names those that lack the gateway, with the commands. Supabase's is as old as the accounts of such a lab.
 * @param {{ platform: string }} ctx @param {import('./lab-register.mjs').LabRpc} rpc
 * @param {{ repo: string, projectId: string, origin: string, gateway: LabGateway, oldGateway: import('./lab-register.mjs').OldGateway,
 *   taken: import('./lab-register.mjs').GatewayTaken }} lab
 *   `origin`: the app's @returns {Promise<GatewayWarning[]>}
 */
export async function gatewayWarnings(ctx, rpc, { repo, projectId, origin, gateway, oldGateway, taken }) {
  const isForSome = taken === 'whole' && gateway.kind === 'gateway' && gateway.tokens.kind === 'audience'
  if (!isForSome && oldGateway.kind === 'none' && taken === 'whole') return []
  const detail = await rpc('projectData', { projectId })
  const personas = personaViews(detail)
  /** @type {GatewayWarning[]} */
  const warnings = []
  if (oldGateway.kind === 'removed') {
    const { origins } = oldGateway
    const names = (/** @type {typeof personas[number]} */ p) => p.originAllowlist.some(o => origins.includes(o))
    const naming = personas.filter(p => names(p) && p.originAllowlist.some(o => !origins.includes(o))).map(p => p.handle)
    const [it, there] = origins.length === 1 ? ['it', 'this one'] : ['them', 'these']
    warnings.push({
      code: 'old_gateway_removed',
      message: `Kovo took ${origins.join(', ')} out of the project: an earlier boot had put ${it} there, and this lab does not answer ` +
        `there any more.${naming.length === 0 ? '' : ` The accounts ${naming.join(', ')} still name ${it}, which does no harm: they sign ` +
          `in and are tested at their other addresses, and no scan asks ${there}.`}`,
      past: `Kovo took ${origins.join(', ')} out of the project, where an earlier boot had put ${it}.`,
    })
  }
  if (taken === 'server_too_old')
    warnings.push({
      code: 'gateway_needs_newer_server',
      message: 'Firestore is not tested by requests until Kovo\'s server is updated: this server does not know the rule that keeps other ' +
        `tokens away from its address, so Kovo did not add it to the project. Run \`${kovoCommand(['upgrade'], ctx)}\`, then ` +
        `\`${kovoCommand(['lab', 'boot', '--json'], ctx)}\`.`,
    })
  if (!isForSome) return warnings
  // An account that signs in nowhere itself has no token of the lab's.
  const without = personas.filter(p =>
    p.signInWith !== null && p.originAllowlist.includes(origin) && !p.originAllowlist.includes(gateway.origin))
  if (without.length === 0) return warnings
  const logins = new Map((detail?.personas ?? []).map((/** @type {any} */ p) => [p?.id, p?.loginConfig]))
  const command = (/** @type {string[]} */ args) => `\`${kovoCommand(args, ctx)}\``
  const listed = new Set(SIGN_IN_SERVICES.flatMap(({ accounts }) => {
    const read = accounts(repo)
    return read.kind === 'accounts' ? read.accounts.map(({ email }) => emailAccountKey(email)) : []
  }))
  const isListed = (/** @type {typeof without[number]} */ p) => p.signInWith === 'email' && listed.has(String(p.accountKey))
  const removes = without.map(p => command(['persona', 'remove', p.handle, '--project', projectId, '--json']))
  const adds = [
    ...(without.some(isListed) ? [command(['persona', 'add', '--all-lab-accounts', '--project', projectId, '--json'])] : []),
    ...without.filter(p => !isListed(p))
      .map(persona => {
        const again = storedAdd({ persona, login: logins.get(persona.id) }, projectId, persona.tenantRef ?? undefined)
        return command([...again, '--json'])
      }),
  ]
  const one = without.length === 1
  warnings.push({
    code: 'accounts_without_gateway',
    message: `${without.map(p => p.handle).join(', ')} ${one ? 'does' : 'do'} not have the address ${gateway.origin}, where a scan reads ` +
      `and writes the app's Firestore data, so no scan asks it as ${one ? 'this account' : 'these accounts'}. Remove ` +
      `${one ? 'it and add it' : 'them and add them'} again: ${removes.join(', ')}, then ${adds.join(' and ')}.`,
  })
  return warnings
}

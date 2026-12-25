/**
 * systemic-e448186a86: a live exchange view hands the kernel its sealed broker arm identity beside the wire-auth
 * custody plane. A live mapper that stamps `wireAuthCustody` off the run fact log but drops `armIdentity` makes the live
 * arm read as the pre-W1 legacy marker (two legacy arms bind on header planes alone) while its KIS replay carries the
 * sealed identity: live and replay disagree, and the live verdict fails open.
 *
 * Rule, per live mapper file: every object literal with a `wireAuthCustody` property also has an `armIdentity` property
 * (one sealed-planes literal spread into the view counts), and the file projects `armIdentity` at least once.
 *
 * The settlements read those planes and the host order off one sealed `ProofRoundEnvelope`: a per-exchange lookup member
 * (`hostOrder` / `wireAuthCustodyOf` / `armIdentityOf`) in a settlement's interface would read the live log again at
 * another time than the seal, so none may declare one.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const PROVE_DIR = 'src/server/verify/coding-prove'
/** The live exchange-view mappers that hand fact-log exchanges to kernel oracles. */
const LIVE_VIEW_MAPPERS: readonly string[] = [
  `${PROVE_DIR}/prove-fact-exchange-views.ts`,
  `${PROVE_DIR}/choreography/families/rbac.choreography.ts`,
  `${PROVE_DIR}/prove-derived-copy-plan.ts`,
  `${PROVE_DIR}/prove-round-envelope.ts`,
]
/** The settlements cut over to the sealed round envelope. */
const ENVELOPE_SETTLEMENTS: readonly string[] = [
  `${PROVE_DIR}/choreography/families/rbac.choreography.ts`,
  `${PROVE_DIR}/prove-resource-rbac-settlement.ts`,
  `${PROVE_DIR}/prove-tenancy-kernel-input.ts`,
  `${PROVE_DIR}/prove-binding-ledger.ts`,
]
const LOOKUPS: ReadonlySet<string> = new Set(['hostOrder', 'wireAuthCustodyOf', 'armIdentityOf'])
const CUSTODY = 'wireAuthCustody'
const IDENTITY = 'armIdentity'

/** The literal's own property names (assignments and shorthands; spreads carry no name). */
function ownNames(node: ts.ObjectLiteralExpression): ReadonlySet<string> {
  const names = new Set<string>()
  for (const p of node.properties) {
    if (
      (ts.isPropertyAssignment(p) || ts.isShorthandPropertyAssignment(p)) &&
      ts.isIdentifier(p.name)
    )
      names.add(p.name.text)
  }
  return names
}

function fileViolations(file: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  let projected = 0
  const visit = (node: ts.Node): void => {
    if (ts.isObjectLiteralExpression(node)) {
      const names = ownNames(node)
      if (names.has(IDENTITY)) projected++
      if (names.has(CUSTODY) && !names.has(IDENTITY)) {
        const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
        out.push(
          `${file}:${line}: a live exchange view stamps ${CUSTODY} without ${IDENTITY}; project the fact's sealed ` +
            'arm identity beside it (recordedArmIdentityOf / factLogArmIdentity)',
        )
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  if (projected === 0)
    out.push(
      `${file}: the live exchange view never projects ${IDENTITY} (recordedArmIdentityOf / factLogArmIdentity)`,
    )
  return out
}

/** Interface / type-literal members that look a sealed fact up per exchange id instead of reading the envelope. */
function lookupViolations(file: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const visit = (node: ts.Node): void => {
    if (
      (ts.isPropertySignature(node) || ts.isMethodSignature(node)) &&
      ts.isIdentifier(node.name) &&
      LOOKUPS.has(node.name.text)
    ) {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      out.push(
        `${file}:${line}: ${node.name.text} is a per-exchange lookup; read the hop's sealed fact off the ` +
          'ProofRoundEnvelope (sealedFactReader)',
      )
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

const CLEAN_VIEWS =
  'export const roundFactExchanges = (log, state) => state.exchanges.map(ex => {\n' +
  '  const fact = log.getExchange(ex.exchangeId)\n' +
  '  return { exchangeId: ex.exchangeId, wireAuthCustody: plane(fact), armIdentity: recordedArmIdentityOf(fact) }\n' +
  '})\n'
const CLEAN_RBAC =
  'export interface Deps { readonly sealEnvelope: () => ProofRoundEnvelope }\n' +
  'const planes = f => ({ wireAuthCustody: f.wireAuthCustody, armIdentity: f.armIdentity })\n' +
  'export const toKernel = ex => ({ ...toRbacExchange(ex), ...planes(factOf(ex.exchangeId)) })\n'
const CLEAN_ROUND_VIEW =
  'export const roundKernelView = (log, planeOf) => ex => ({\n' +
  '  ...toTenancyExchange(ex),\n' +
  '  wireAuthCustody: planeOf(ex.exchangeId),\n' +
  '  armIdentity: recordedArmIdentityOf(log.getExchange(ex.exchangeId)),\n' +
  '})\n'
const CLEAN_ENVELOPE =
  'export const planesOf = (core, id) => ({\n' +
  '  wireAuthCustody: factLogWireAuthCustody(core, id),\n' +
  '  armIdentity: factLogArmIdentity(core, id),\n' +
  '})\n'
const CLEAN_SOURCE = 'export interface Source { readonly round: ProofRoundEnvelope }\n'

export const invariant: RepoInvariant = {
  id: 'arm-identity-live-view-projection',
  description:
    'live exchange-view mappers (round fact exchanges, RBAC toKernel, tenancy roundKernelView) project the sealed ' +
    'armIdentity beside wireAuthCustody, and the envelope settlements declare no per-exchange lookup of a sealed fact',
  check(ctx) {
    return [
      ...LIVE_VIEW_MAPPERS.flatMap(file => fileViolations(file, ctx.sourceFile(file))),
      ...ENVELOPE_SETTLEMENTS.flatMap(file => lookupViolations(file, ctx.sourceFile(file))),
    ]
  },
  fixtures: {
    clean: {
      [LIVE_VIEW_MAPPERS[0]!]: CLEAN_VIEWS,
      [LIVE_VIEW_MAPPERS[1]!]: CLEAN_RBAC,
      [LIVE_VIEW_MAPPERS[2]!]: CLEAN_ROUND_VIEW,
      [LIVE_VIEW_MAPPERS[3]!]: CLEAN_ENVELOPE,
      [ENVELOPE_SETTLEMENTS[1]!]: CLEAN_SOURCE,
      [ENVELOPE_SETTLEMENTS[2]!]: CLEAN_SOURCE,
      [ENVELOPE_SETTLEMENTS[3]!]: CLEAN_SOURCE,
    },
    violating: {
      // The view drops the identity beside the custody plane (the systemic-e448186a86 shape).
      [LIVE_VIEW_MAPPERS[0]!]: CLEAN_VIEWS.replace(
        ', armIdentity: recordedArmIdentityOf(fact)',
        '',
      ),
      // The mapper projects custody through its own literal and never the identity.
      [LIVE_VIEW_MAPPERS[1]!]:
        'export const toKernel = ex => ({ ...toRbacExchange(ex), wireAuthCustody: factOf(ex.exchangeId).wireAuthCustody })\n',
      // The tenancy round view stamps custody and drops the identity.
      [LIVE_VIEW_MAPPERS[2]!]: CLEAN_ROUND_VIEW.replace(
        '  armIdentity: recordedArmIdentityOf(log.getExchange(ex.exchangeId)),\n',
        '',
      ),
      [LIVE_VIEW_MAPPERS[3]!]: CLEAN_ENVELOPE,
      // The callback shape this rule retired.
      [ENVELOPE_SETTLEMENTS[1]!]:
        'export interface Source { readonly hostOrder: (id: string) => HostOrderFields }\n',
      [ENVELOPE_SETTLEMENTS[2]!]: CLEAN_SOURCE,
      [ENVELOPE_SETTLEMENTS[3]!]: CLEAN_SOURCE,
    },
  },
}

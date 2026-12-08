import { SWARM_BLUEPRINT_UNIT_PREFIX } from './swarm-blackboard.ts'

/** Module prefixes of `leads` lane units. Canonical home of the `autorize/` prefix. */
export const SWARM_LANE_UNIT_PREFIXES = Object.freeze({
  blueprint: SWARM_BLUEPRINT_UNIT_PREFIX,
  autorize: 'autorize/',
} as const)

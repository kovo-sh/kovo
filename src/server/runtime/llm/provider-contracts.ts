/** Runtime contracts of the provider circuit (`layer: runtime`). */
import { defineContract, post } from '../../core/contracts/index.ts'

const STREAM_DROP_EPISODE = defineContract(
  'runtime.llm.stream_drop_episode_accounting',
  'diagnostic',
)

/** One counted stream drop is one strike and, under a failback policy, one demotion: never none, never two. */
export function checkStreamDropEpisode(episode: {
  readonly strikes: number
  readonly demotions: number
  readonly failbackPolicy: boolean
}): boolean {
  const { strikes, demotions, failbackPolicy } = episode
  const expected = failbackPolicy ? 1 : 0
  return post(STREAM_DROP_EPISODE, strikes === 1 && demotions === expected, {
    strikes,
    demotions,
    failbackPolicy,
  })
}

import type { PublicModelProfile } from '../../domain.ts'

/**
 * The provider sentence of the delete-model confirmation. It mirrors `deleteModelProfile`: deleting the last model on
 * a provider also removes that provider and its saved API key; otherwise both stay for the remaining models.
 */
export function deleteModelProviderSentence(
  target: Pick<PublicModelProfile, 'id' | 'providerId'>,
  profiles: readonly Pick<PublicModelProfile, 'id' | 'providerId'>[],
): string {
  const others = profiles.filter(
    p => p.providerId === target.providerId && p.id !== target.id,
  ).length
  return others === 0
    ? 'It is the last model on its provider, so that provider and its saved API key are deleted too.'
    : `Its provider and API key stay saved under Providers for the ${others} other model${others === 1 ? '' : 's'} on it.`
}

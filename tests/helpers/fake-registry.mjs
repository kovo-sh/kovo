/** Docker Hub and any other registry, for a lab that downloads an image in a test: it has every image, at 150 MB. */
const MB = 1024 * 1024
const MANIFEST = { config: { size: MB }, layers: [{ size: 100 * MB }, { size: 49 * MB }] }

/** `fetch` for `labBoot` and `labRestore`. Any request but the one for a manifest is an error of the test. */
export const fakeRegistry = async url => {
  if (!/^https:\/\/[^/]+\/v2\/.+\/manifests\/[^/]+$/.test(String(url)))
    throw new Error(`the fake registry does not know ${url}`)
  return Response.json(MANIFEST)
}

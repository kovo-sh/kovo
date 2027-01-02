declare const labRunIdBrand: unique symbol

/**
 * The id a lab was booted under. A scan that adopted a lab has another id, so what is stored per lab takes only this
 * type. `LabRunnerBase.labOf` turns a scan id into it, because it knows the adoptions; `ownLabOf` is for a run's boot,
 * rebuild and stop of its own lab.
 */
export type LabRunId = string & { readonly [labRunIdBrand]: true }

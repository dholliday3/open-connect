import type { ProviderSpec } from "../../catalog.js";

/**
 * One entry of open-connect's own catalog: the spec the loader reads, plus where its values came
 * from. Every value is taken from the provider's own docs or discovery metadata.
 */
export interface OwnedProvider {
  spec: ProviderSpec;
  /** The provider pages (or discovery documents) the values were read from. */
  source: string[];
  /** True when every value in `spec` was found in `source`. */
  verified: boolean;
  /** What couldn't be confirmed, or why a value is left out. */
  note?: string;
}

export type OwnedCatalog = Record<string, OwnedProvider>;

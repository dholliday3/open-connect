export type RefusalCode =
  "not_granted" | "missing_scope" | "not_connected" | "reconsent_required" | "provider_error" | "unavailable";

export interface RefusalDetails {
  connectUrl?: string;
  missingScopes?: string[];
  providerStatus?: number;
  providerError?: string;
  /** `principal` passed, and someone in the request's `alsoFor` didn't. */
  alsoFor?: true;
}

/** A token request that was refused. The message says what failed and what to do. */
export class Refusal extends Error {
  override readonly name = "Refusal";
  readonly code: RefusalCode;
  readonly connectUrl?: string;
  readonly missingScopes?: string[];
  readonly providerStatus?: number;
  readonly providerError?: string;
  readonly alsoFor?: true;

  constructor(code: RefusalCode, message: string, details: RefusalDetails = {}) {
    super(message);
    this.code = code;
    if (details.connectUrl !== undefined) this.connectUrl = details.connectUrl;
    if (details.missingScopes !== undefined) this.missingScopes = details.missingScopes;
    if (details.providerStatus !== undefined) this.providerStatus = details.providerStatus;
    if (details.providerError !== undefined) this.providerError = details.providerError;
    if (details.alsoFor !== undefined) this.alsoFor = details.alsoFor;
  }

  toJSON(): { code: RefusalCode; message: string } & RefusalDetails {
    return {
      code: this.code,
      message: this.message,
      ...(this.connectUrl !== undefined && { connectUrl: this.connectUrl }),
      ...(this.missingScopes !== undefined && { missingScopes: this.missingScopes }),
      ...(this.providerStatus !== undefined && { providerStatus: this.providerStatus }),
      ...(this.providerError !== undefined && { providerError: this.providerError }),
      ...(this.alsoFor !== undefined && { alsoFor: this.alsoFor }),
    };
  }
}

export function isRefusal(error: unknown): error is Refusal {
  return error instanceof Error && error.name === "Refusal" && typeof (error as Refusal).code === "string";
}

/** `conflict`: a write named a revision that is no longer current; read again and retry. */
export type OpenConnectErrorCode = "config_error" | "bad_request" | "flow_error" | "conflict";

/** A mistake in configuration or a request, never a token decision. */
export class OpenConnectError extends Error {
  override readonly name = "OpenConnectError";
  readonly code: OpenConnectErrorCode;

  constructor(code: OpenConnectErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

import { isRefusal } from "@dholliday3/open-connect-core";

const MASK = "[redacted]";
// Shorter values can't be credentials and would mask ordinary words.
const MIN_SECRET_LENGTH = 8;

const formEncode = (value: string) => new URLSearchParams({ v: value }).toString().slice(2);

/** The forms a secret can take in text: as is, URL-encoded, form-encoded and base64. */
function forms(secret: string): string[] {
  return [
    ...new Set([
      secret,
      encodeURIComponent(secret),
      formEncode(secret),
      Buffer.from(secret).toString("base64"),
    ]),
  ];
}

/**
 * Holds every secret a smoke run has seen, and is the only way a run prints. Every line goes
 * through `assertClean`, so a value that slipped past redaction stops the run instead of printing.
 */
export class Redactor {
  readonly #secrets = new Set<string>();

  /** Registers values that must never be printed. Empty, missing and short values are ignored. */
  add(...values: (string | undefined | null)[]): void {
    for (const value of values) {
      if (typeof value !== "string" || value.length < MIN_SECRET_LENGTH) continue;
      for (const form of forms(value)) if (form.length >= MIN_SECRET_LENGTH) this.#secrets.add(form);
    }
  }

  /**
   * Registers a client's Basic header value as core's postTokenEndpoint builds it (RFC 6749 §2.3.1):
   * base64 of the form-encoded id, a colon and the form-encoded secret. base64 of the secret alone
   * doesn't appear inside it.
   */
  addBasic(clientId: string | undefined, clientSecret: string | undefined): void {
    if (!clientId || !clientSecret || clientSecret.length < MIN_SECRET_LENGTH) return;
    this.add(Buffer.from(`${formEncode(clientId)}:${formEncode(clientSecret)}`).toString("base64"));
  }

  /** The text with every registered secret masked. Longest first, so a secret inside another is masked whole. */
  redact(text: string): string {
    let out = text;
    for (const secret of [...this.#secrets].sort((a, b) => b.length - a.length)) {
      out = out.split(secret).join(MASK);
    }
    return out;
  }

  /** True when the text holds a registered secret. */
  leaks(text: string): boolean {
    for (const secret of this.#secrets) if (text.includes(secret)) return true;
    return false;
  }

  /** Throws when the text holds a registered secret. The error never quotes the text. */
  assertClean(text: string, where = "output"): void {
    if (this.leaks(text)) throw new Error(`A secret reached the ${where}; nothing was printed.`);
  }

  /** Prints one line, redacted and then checked. */
  say(line: string): void {
    const out = this.redact(line);
    this.assertClean(out, "log");
    console.log(out);
  }

  /**
   * An Error safe to throw from a test: the refusal code and message (open-connect keeps secrets out
   * of both) or the error's name and message, redacted, with no cause, stack frames of the original,
   * or attached fields that could carry a request or a body.
   */
  safeError(error: unknown, context: string): Error {
    let detail: string;
    if (isRefusal(error)) {
      const extra = [
        error.providerStatus !== undefined ? `provider status ${error.providerStatus}` : "",
        error.providerError ? `provider error ${error.providerError}` : "",
      ].filter(Boolean);
      detail = `${error.code}: ${error.message}${extra.length ? ` (${extra.join(", ")})` : ""}`;
    } else if (error instanceof Error) {
      detail = `${error.name}: ${error.message}`;
    } else {
      detail = "a non-Error value was thrown";
    }
    const out = this.redact(`${context}: ${detail}`);
    this.assertClean(out, "error");
    return new Error(out);
  }
}

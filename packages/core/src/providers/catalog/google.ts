import type { ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog, OwnedProvider } from "./types.js";

// accounts.google.com/.well-known/openid-configuration: endpoints, PKCE (S256), client_secret_basic and _post.
const DISCOVERY = "https://accounts.google.com/.well-known/openid-configuration";
// Space-delimited scopes; access_type, prompt and include_granted_scopes; revoke at
// https://oauth2.googleapis.com/revoke, which "removes all OAuth 2.0 scopes previously granted to a project".
const WEB_SERVER = "https://developers.google.com/identity/protocols/oauth2/web-server";
// "An https://www.googleapis.com endpoint is also supported for the JSON API."
const STORAGE_ENDPOINTS = "https://docs.cloud.google.com/storage/docs/request-endpoints";

/**
 * No revoke_url by default: Google's revoke ends the whole grant for the OAuth client, every scope
 * and every google-* connection of that account on the same client, not just the one being
 * disconnected. An operator whose Google connections each use their own client can opt in with
 * overrides.revoke_url = "https://oauth2.googleapis.com/revoke". See docs/design.md §10.
 */
const USER_OAUTH = {
  auth_mode: "OAUTH2",
  authorization_url: "https://accounts.google.com/o/oauth2/v2/auth",
  token_url: "https://oauth2.googleapis.com/token",
  scope_separator: " ",
} as const satisfies Partial<ProviderSpec>;

const NO_REVOKE =
  "No revoke_url: Google's revoke ends every scope the account granted the OAuth client, so disconnecting one Google connection would end the others on the same client. Opt in with overrides.revoke_url.";

/** A Google user-OAuth entry: one sign-in, a product's API base URL from its REST reference. */
function google(
  display_name: string,
  baseUrl: string | undefined,
  reference: string | undefined,
): OwnedProvider {
  return {
    spec: { display_name, ...USER_OAUTH, ...(baseUrl ? { proxy: { base_url: baseUrl } } : {}) },
    source: [DISCOVERY, WEB_SERVER, ...(reference ? [reference] : [])],
    verified: true,
    note: baseUrl ? NO_REVOKE : `No API base URL: the REST reference page names none. ${NO_REVOKE}`,
  };
}

export const GOOGLE: OwnedCatalog = {
  // Many Google APIs' discovery documents have rootUrl https://www.googleapis.com/ (Drive, Calendar,
  // and Cloud Storage's JSON API).
  google: google(
    "Google",
    "https://www.googleapis.com",
    "https://developers.google.com/workspace/drive/api/reference/rest/v3",
  ),
  "google-mail": google(
    "Gmail",
    "https://gmail.googleapis.com",
    "https://developers.google.com/workspace/gmail/api/reference/rest",
  ),
  "google-drive": google(
    "Google Drive",
    "https://www.googleapis.com",
    "https://developers.google.com/workspace/drive/api/reference/rest/v3",
  ),
  "google-calendar": google(
    "Google Calendar",
    "https://www.googleapis.com",
    "https://developers.google.com/workspace/calendar/api/v3/reference",
  ),
  "google-sheet": google(
    "Google Sheets",
    "https://sheets.googleapis.com",
    "https://developers.google.com/workspace/sheets/api/reference/rest",
  ),
  "google-docs": google(
    "Google Docs",
    "https://docs.googleapis.com",
    "https://developers.google.com/workspace/docs/api/reference/rest",
  ),
  "google-slides": google(
    "Google Slides",
    "https://slides.googleapis.com",
    "https://developers.google.com/workspace/slides/api/reference/rest",
  ),
  "google-contacts": google(
    "Google Contacts (People API)",
    "https://people.googleapis.com",
    "https://developers.google.com/people/api/rest",
  ),
  "google-tasks": google(
    "Google Tasks",
    "https://tasks.googleapis.com",
    "https://developers.google.com/workspace/tasks/reference/rest",
  ),
  "google-chat": google(
    "Google Chat",
    "https://chat.googleapis.com",
    "https://developers.google.com/workspace/chat/api/reference/rest",
  ),
  "google-meet": google(
    "Google Meet",
    "https://meet.googleapis.com",
    "https://developers.google.com/workspace/meet/api/reference/rest",
  ),
  "google-forms": google(
    "Google Forms",
    "https://forms.googleapis.com",
    "https://developers.google.com/workspace/forms/api/reference/rest",
  ),
  "google-analytics": {
    ...google(
      "Google Analytics (Data API)",
      "https://analyticsdata.googleapis.com",
      "https://developers.google.com/analytics/devguides/reporting/data/v1/rest",
    ),
    source: [
      DISCOVERY,
      WEB_SERVER,
      "https://developers.google.com/analytics/devguides/reporting/data/v1/rest",
      "https://developers.google.com/analytics/devguides/config/mgmt/v3",
    ],
    note: `The GA4 Data API. Nango's entry pointed at www.googleapis.com, the Universal Analytics (v3) APIs, which Google says are "no longer available as of July 1, 2024". ${NO_REVOKE}`,
  },
  "google-search-console": google(
    "Google Search Console",
    "https://www.googleapis.com/webmasters",
    "https://developers.google.com/webmaster-tools/v1/api_reference_index",
  ),
  "google-bigquery": {
    ...google(
      "Google BigQuery",
      "https://bigquery.googleapis.com",
      "https://docs.cloud.google.com/bigquery/docs/reference/rest",
    ),
    // BigQuery v2's discovery document: rootUrl https://bigquery.googleapis.com/, servicePath bigquery/v2/.
    source: [
      DISCOVERY,
      WEB_SERVER,
      "https://docs.cloud.google.com/bigquery/docs/reference/rest",
      "https://flutter.googlesource.com/third_party/googleapis.dart/+/refs/heads/master/discovery/googleapis/bigquery__v2.json",
    ],
  },
  "google-cloud-storage": {
    ...google(
      "Google Cloud Storage",
      "https://www.googleapis.com",
      "https://docs.cloud.google.com/storage/docs/json_api",
    ),
    source: [DISCOVERY, WEB_SERVER, "https://docs.cloud.google.com/storage/docs/json_api", STORAGE_ENDPOINTS],
    note: `JSON API paths are under /storage/v1; storage.googleapis.com is Google's preferred host for the same API (override proxy.base_url). ${NO_REVOKE}`,
  },
  "google-workspace-admin": google(
    "Google Workspace Admin (Directory API)",
    "https://admin.googleapis.com",
    "https://developers.google.com/workspace/admin/directory/reference/rest",
  ),
  // developers.google.com/identity/protocols/oauth2/service-account: RS256 assertion, aud is the token
  // URL, grant urn:ietf:params:oauth:grant-type:jwt-bearer in `assertion`, exp at most 1 hour after iat.
  "google-service-account": {
    spec: {
      display_name: "Google (service account)",
      auth_mode: "JWT",
      token_url: "https://oauth2.googleapis.com/token",
      token_params: {
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: "${token}",
      },
      token: {
        signing_key: "${privateKey}",
        expires_in_ms: 3_600_000,
        header: { alg: "RS256", typ: "JWT" },
        payload: { aud: "https://oauth2.googleapis.com/token" },
      },
      proxy: { base_url: "https://www.googleapis.com" },
      connection_config: {
        serviceAccountEmailAddress: {
          type: "string",
          title: "Service account email",
          description: "The service account's client_email, such as agent@project.iam.gserviceaccount.com.",
        },
        delegatedAccessEmailAddress: {
          type: "string",
          title: "User to act as",
          description: "With domain-wide delegation: the Workspace user (sub) that app and bot tools act as.",
          optional: true,
        },
      },
    },
    source: [
      "https://developers.google.com/identity/protocols/oauth2/service-account",
      "https://developers.google.com/workspace/drive/api/reference/rest/v3",
    ],
    verified: true,
  },
};

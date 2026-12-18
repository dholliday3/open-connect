import type { ProviderSpec } from "../../catalog.js";
import type { OwnedCatalog, OwnedProvider } from "./types.js";

// accounts.google.com/.well-known/openid-configuration: endpoints, PKCE (S256), client_secret_basic and _post.
const DISCOVERY = "https://accounts.google.com/.well-known/openid-configuration";
// Space-delimited scopes; access_type, prompt and include_granted_scopes; revoke takes an access or refresh token.
const WEB_SERVER = "https://developers.google.com/identity/protocols/oauth2/web-server";

const USER_OAUTH = {
  auth_mode: "OAUTH2",
  authorization_url: "https://accounts.google.com/o/oauth2/v2/auth",
  token_url: "https://oauth2.googleapis.com/token",
  revoke_url: "https://oauth2.googleapis.com/revoke",
  scope_separator: " ",
} as const satisfies Partial<ProviderSpec>;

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
    ...(baseUrl ? {} : { note: "No API base URL: the REST reference page names none." }),
  };
}

export const GOOGLE: OwnedCatalog = {
  google: google("Google", undefined, undefined),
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
  "google-analytics": google(
    "Google Analytics (Data API)",
    "https://analyticsdata.googleapis.com",
    "https://developers.google.com/analytics/devguides/reporting/data/v1/rest",
  ),
  "google-search-console": google(
    "Google Search Console",
    "https://www.googleapis.com/webmasters",
    "https://developers.google.com/webmaster-tools/v1/api_reference_index",
  ),
  "google-bigquery": google(
    "Google BigQuery",
    undefined,
    "https://docs.cloud.google.com/bigquery/docs/reference/rest",
  ),
  "google-cloud-storage": google(
    "Google Cloud Storage",
    "https://storage.googleapis.com",
    "https://docs.cloud.google.com/storage/docs/json_api",
  ),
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

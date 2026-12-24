import { eveChannel } from "eve/channels/eve";

/** The caller is whoever the X-Test-User header names: only for check.ts, on 127.0.0.1. */
export default eveChannel({
  auth: [
    (request: Request) => {
      const user = request.headers.get("x-test-user");
      if (!user) return null;
      return {
        attributes: {},
        authenticator: "test",
        issuer: "test",
        principalId: user,
        principalType: "user",
      };
    },
  ],
});

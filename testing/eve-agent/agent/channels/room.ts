import { defineChannel, GET, POST } from "eve/channels";

/** A conversation several people write in, where a message joins whoever's turn is running (eve 1.4 or later). */
export default defineChannel({
  routes: [
    POST("/rooms/:room", async (request, { from, params }) => {
      const auth = {
        attributes: {},
        authenticator: "test",
        issuer: "test",
        principalId: request.headers.get("x-test-user") ?? "",
        principalType: "user",
      };
      const { message } = (await request.json()) as { message: string };
      // `principal` is newer than the eve this is type-checked with.
      const turnPolicy = { mode: "steer", principal: "retain" } as unknown as "steer";
      return Response.json(await from(params.room!).send(message, { auth, turnPolicy }));
    }),
    GET("/rooms/stream/:session", async (request, { attachSession, params }) => {
      const events = attachSession(params.session!).stream({ signal: request.signal });
      const encoder = new TextEncoder();
      return new Response(
        new ReadableStream({
          async start(controller) {
            for await (const event of events)
              controller.enqueue(encoder.encode(`${JSON.stringify(event)}\n`));
            controller.close();
          },
        }),
      );
    }),
  ],
});

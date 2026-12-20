import { startFakeProvider } from "@dholliday3/open-connect-fake-provider";

// The fake provider in its own process, on a fixed port, for the example apps to talk to. Its
// tokens live two seconds so a run can watch open-connect refresh one.
const port = Number(process.env.FAKE_PORT ?? 4400);
const fake = await startFakeProvider({ expiresIn: 2 }, { port });
console.log(`fake provider on ${fake.url}`);

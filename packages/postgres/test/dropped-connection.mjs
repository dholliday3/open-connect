// Run by postgres.test.ts in a process of its own, since what it checks is that the process survives.
// Kills the backend of each checked-out client between two statements, then uses the pool again.
import pg from "pg";
import { migrate, postgresStorage } from "../dist/index.js";

const [url, schema] = process.argv.slice(2);
const pool = new pg.Pool({ connectionString: url });
const admin = new pg.Pool({ connectionString: url, max: 1 });
const connect = pool.connect.bind(pool);

async function survives(name, run) {
  pool.connect = async () => {
    const client = await connect();
    const query = client.query.bind(client);
    let calls = 0;
    client.query = async (...args) => {
      if (++calls === 2) {
        await admin.query("SELECT pg_terminate_backend($1)", [client.processID]);
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      return query(...args);
    };
    return client;
  };
  const failed = await run().then(
    () => false,
    () => true,
  );
  pool.connect = connect;
  await run();
  if (failed) console.log(`${name} failed, then worked`);
}

await survives("migrate", () => migrate(pool, { schema }));
await survives("connector write", () => postgresStorage(pool, { schema }).deleteDefinition("notes"));
await Promise.all([pool.end(), admin.end()]);

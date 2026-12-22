import type { Pool, PoolClient } from "pg";

/**
 * Runs fn in one transaction on a client of its own; fn says whether to commit. pg stops listening for a
 * client's errors while it is checked out, so this listens: a connection lost meanwhile (a restart, a
 * failover) fails the transaction instead of exiting the process.
 */
export async function transaction<R>(
  pool: Pool,
  fn: (client: PoolClient) => Promise<{ commit: boolean; result: R }>,
): Promise<R> {
  const client = await pool.connect();
  // A lost client, or one whose ROLLBACK failed and may still be mid-transaction, is destroyed, never pooled.
  let broken: Error | undefined;
  const lost = (error: Error) => {
    broken = error;
  };
  client.on("error", lost);
  try {
    await client.query("BEGIN");
    const { commit, result } = await fn(client);
    await client.query(commit ? "COMMIT" : "ROLLBACK");
    return result;
  } catch (error) {
    await client.query("ROLLBACK").catch(lost);
    throw error;
  } finally {
    client.off("error", lost);
    client.release(broken);
  }
}

"use client";

/** Disconnects through open-connect's own DELETE route, the way a settings page would. */
export function DisconnectButton({ connection }: { connection: string }) {
  async function disconnect() {
    const response = await fetch(`/api/connect/connections/${encodeURIComponent(connection)}`, {
      method: "DELETE",
    });
    window.location.href = response.ok ? `/?disconnected=${encodeURIComponent(connection)}` : "/?failed=1";
  }
  return (
    <button type="button" onClick={disconnect}>
      Disconnect {connection}
    </button>
  );
}

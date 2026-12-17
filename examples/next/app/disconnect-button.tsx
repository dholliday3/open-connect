"use client";

/** Disconnects through open-connect's own DELETE route, the way a settings page would. */
export function DisconnectButton({ connection }: { connection: string }) {
  async function disconnect() {
    const response = await fetch(`/api/connect/connections/${encodeURIComponent(connection)}`, {
      method: "DELETE",
    });
    if (!response.ok) {
      window.location.href = "/?failed=1";
      return;
    }
    const { revokedAtProvider } = (await response.json()) as { revokedAtProvider: boolean };
    window.location.href = `/?disconnected=${encodeURIComponent(connection)}${revokedAtProvider ? "&revoked=1" : ""}`;
  }
  return (
    <button type="button" onClick={disconnect}>
      Disconnect {connection}
    </button>
  );
}

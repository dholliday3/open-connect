import { getConnect } from "../../../../lib/connect";

// open-connect's routes, mounted at its baseUrl (/api/connect).
async function handler(request: Request): Promise<Response> {
  const { connect } = await getConnect();
  return connect.handler(request);
}

export { handler as DELETE, handler as GET, handler as POST };
export const dynamic = "force-dynamic";

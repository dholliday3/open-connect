"use server";

import { isRefusal } from "@dholliday3/open-connect-core";
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { getConnect, SESSION_COOKIE, signedIn } from "../lib/connect";

async function principal() {
  const jar = await cookies();
  return signedIn(jar.toString());
}

export async function login(form: FormData) {
  const name = String(form.get("name") ?? "");
  if (/^[\w.@-]{1,64}$/.test(name)) {
    (await cookies()).set(SESSION_COOKIE, name, { httpOnly: true, sameSite: "lax", path: "/" });
  }
  redirect("/");
}

export async function logout() {
  (await cookies()).delete(SESSION_COOKIE);
  redirect("/");
}

/** Makes a single-use connect link for the signed-in person and sends the browser to it. */
export async function startConnect(form: FormData) {
  const { connect, publicUrl } = await getConnect();
  const who = await principal();
  const connection = String(form.get("connection") ?? "");
  if (!who || !Object.hasOwn(connect.engine.options.connections, connection)) redirect("/");
  redirect(await connect.connectUrl({ connection, principal: who, returnTo: `${publicUrl}/` }));
}

/** What a tool does before calling the provider: ask for a token, or say why it can't have one. */
export async function tryTool(form: FormData) {
  const { connect, tools } = await getConnect();
  const who = await principal();
  const tool = String(form.get("tool") ?? "");
  if (!who || !tools.includes(tool)) redirect("/");
  const connection = tool.split(".")[0]!;
  let target: string;
  try {
    const result = await connect.token({ connection, principal: who, tool });
    const expires = result.expiresAt ? new Date(result.expiresAt).toISOString() : "never";
    target = `/?used=${encodeURIComponent(tool)}&expires=${encodeURIComponent(expires)}`;
  } catch (error) {
    if (!isRefusal(error)) throw error;
    target = `/?refused=${encodeURIComponent(error.code)}&tool=${encodeURIComponent(tool)}`;
  }
  redirect(target);
}

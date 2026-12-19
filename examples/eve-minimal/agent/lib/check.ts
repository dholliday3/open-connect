// Only for check.mjs: the mount's onReady keeps the built open-connect here, so a check route can use it.
interface Principal {
  type: "user";
  id: string;
}
interface Built {
  token(request: { connection: string; principal: Principal; tool: string }): Promise<unknown>;
  connectUrl(request: { connection: string; principal: Principal }): Promise<string>;
}

let kept: Built | undefined;

export const keep = (connect: Built) => {
  kept = connect;
};
export const built = () => kept;

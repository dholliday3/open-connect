import type { NextConfig } from "next";

const config: NextConfig = {
  // pg loads optional native bindings at runtime; leave it to Node instead of bundling it.
  serverExternalPackages: ["pg"],
};

export default config;

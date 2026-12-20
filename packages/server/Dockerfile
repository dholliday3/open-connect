# The open-connect service. Build from the repository root:
#   docker build -f packages/server/Dockerfile -t open-connect-server .
# Run it with a config file and the environment (packages/server/README.md):
#   docker run -p 3000:3000 -v "$PWD/open-connect.json:/config/open-connect.json:ro" \
#     -e OPEN_CONNECT_CONFIG=/config/open-connect.json -e DATABASE_URL -e OPEN_CONNECT_KEY -e PUBLIC_URL \
#     open-connect-server
# `serve` applies pending migrations before it listens.

FROM node:24-slim AS build
WORKDIR /repo
RUN corepack enable
COPY . .
RUN pnpm install --frozen-lockfile --filter "@dholliday3/open-connect-server..." --filter open-connect-workspace
RUN pnpm exec tsc -b packages/server/tsconfig.json && node scripts/bundle-internal.mjs packages/open-connect
RUN pnpm --filter @dholliday3/open-connect-server deploy --prod --legacy /out

FROM node:24-slim
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /out ./
USER node
EXPOSE 3000
HEALTHCHECK CMD ["node", "-e", "fetch(`http://127.0.0.1:${process.env.PORT || 3000}/healthz`).then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]
ENTRYPOINT ["node", "dist/main.js"]
CMD ["serve"]

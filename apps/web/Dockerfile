# Build context is the repository root.
FROM node:24-alpine AS build
WORKDIR /repo
ENV NEXT_TELEMETRY_DISABLED=1
COPY package.json package-lock.json ./
COPY packages/crypto/package.json packages/crypto/
COPY packages/shared/package.json packages/shared/
COPY apps/api/package.json apps/api/
COPY apps/cli/package.json apps/cli/
COPY apps/web/package.json apps/web/
RUN npm ci
COPY tsconfig.base.json ./
COPY packages packages
COPY apps/web apps/web
RUN npm run build -w @crypwt/web

# The CLI, served from this site: /install.sh and /cli/crypwt.tgz. It defaults to this
# server's API, so `crypwt login` needs no --url.
ARG CRYPWT_ORIGIN=http://localhost:3000
# Computed from git history by apps/cli/scripts/version.mjs (the deploy job passes it in);
# empty falls back to apps/cli/package.json.
ARG CRYPWT_VERSION=
COPY apps/cli apps/cli
RUN export CRYPWT_VERSION="${CRYPWT_VERSION}" \
 && CRYPWT_DEFAULT_API_URL="${CRYPWT_ORIGIN}/api" npm run build -w crypwt \
 && node apps/cli/scripts/pack.mjs apps/web/public/cli \
 && sed "s|__ORIGIN__|${CRYPWT_ORIGIN}|g" apps/cli/scripts/install.sh > apps/web/public/install.sh

FROM node:24-alpine
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 PORT=3000 HOSTNAME=0.0.0.0
WORKDIR /repo
COPY --from=build /repo/apps/web/.next/standalone ./
COPY --from=build /repo/apps/web/.next/static ./apps/web/.next/static
COPY --from=build /repo/apps/web/public ./apps/web/public
USER node
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=20s \
  CMD wget -qO- http://127.0.0.1:3000/login >/dev/null || exit 1
CMD ["node", "apps/web/server.js"]

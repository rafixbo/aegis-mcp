FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production AEGIS_HOST=0.0.0.0 AEGIS_PORT=4319 AEGIS_DATA=/data/aegis.db
COPY --from=build /app/dist ./dist
COPY --from=build /app/node_modules ./node_modules
COPY package.json ./
COPY public ./public
COPY fixtures ./fixtures
COPY examples ./examples
RUN mkdir -p /data && chown -R node:node /data /app
USER node
VOLUME ["/data"]
EXPOSE 4319
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:4319/api/health || exit 1
CMD ["node", "dist/cli.js", "serve"]

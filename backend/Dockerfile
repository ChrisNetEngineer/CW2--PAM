# Local development image for the PAM API container.
# Runtime settings such as ports, networks, and secret mounts belong in compose.yaml.
FROM node:24-bookworm-slim AS build

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src ./src
RUN npm run build

FROM node:24-bookworm-slim

LABEL org.opencontainers.image.title="pam-backend" \
      org.opencontainers.image.description="PAM API for the development environment"

WORKDIR /app

ENV NODE_ENV=development

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY --from=build /app/dist ./dist

USER node

EXPOSE 8080

CMD ["node", "dist/server.js"]

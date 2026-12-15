# NetGuard UI (Next.js, standalone output). Build from this directory:
#   docker build -t netguard-web --build-arg NETGUARD_API_URL=http://api:8000 frontend
FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# next.config.mjs reads this while building: the /api/* rewrite target is fixed at build time.
ARG NETGUARD_API_URL=http://api:8000
ENV NETGUARD_API_URL=$NETGUARD_API_URL \
    NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0
COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
USER node
EXPOSE 3000
CMD ["node", "server.js"]

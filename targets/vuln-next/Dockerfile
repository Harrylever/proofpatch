FROM node:22-slim
WORKDIR /app
COPY package*.json ./
RUN npm install --no-audit --no-fund
COPY . .
# opted out before the build too: `next build` initialises telemetry when it starts
ENV NEXT_TELEMETRY_DISABLED=1
# owned by node: a prepared run rebuilds .next as that user (targets.py `compile`)
RUN npm run build && chown -R node:node /app
USER node
EXPOSE 3000
CMD ["npm", "start"]

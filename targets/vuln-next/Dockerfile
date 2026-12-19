FROM node:22-slim
WORKDIR /app
COPY package*.json ./
RUN npm install --no-audit --no-fund
COPY . .
# owned by node: a prepared run rebuilds .next as that user (targets.py `compile`)
RUN npm run build && chown -R node:node /app
ENV NEXT_TELEMETRY_DISABLED=1
USER node
EXPOSE 3000
CMD ["npm", "start"]

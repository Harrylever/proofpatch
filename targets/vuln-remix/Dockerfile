FROM node:22-slim
WORKDIR /app
COPY package.json ./
RUN npm install --no-audit --no-fund
COPY . .
RUN npm run build && chown -R node:node /app
USER node
EXPOSE 3000
CMD ["node_modules/.bin/remix-serve", "./build/server/index.js"]

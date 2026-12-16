FROM node:22-slim
WORKDIR /app
COPY package.json tsconfig.json ./
RUN npm install --no-audit --no-fund
COPY src ./src
USER node
EXPOSE 3000
CMD ["npm", "start"]

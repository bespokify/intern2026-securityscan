FROM node:20-alpine

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund
COPY src ./src

USER node
EXPOSE 4101
CMD ["node", "src/server.js"]

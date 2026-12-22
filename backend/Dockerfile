FROM node:20-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
ENV PORT=3001
ENV DB_PATH=/app/data/phishbot.db
EXPOSE 3001
CMD ["node", "server.js"]

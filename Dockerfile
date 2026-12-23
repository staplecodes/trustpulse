FROM node:22-alpine

WORKDIR /app

COPY package.json ./
# Install apify SDK inside the Apify Cloud container without bloating local dev
RUN npm install apify@^3.2.6 --omit=dev --no-save

COPY src ./src
COPY .actor ./.actor

CMD ["node", "src/apify-main.mjs"]

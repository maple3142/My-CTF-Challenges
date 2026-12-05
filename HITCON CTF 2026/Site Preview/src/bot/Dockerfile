FROM node:26-alpine

RUN apk add chromium dumb-init

USER node
WORKDIR /app
COPY package.json package-lock.json /app/
RUN npm ci
COPY --chown=node:node . .
ENV CHROMIUM_PATH=/usr/bin/chromium-browser \
    CHROMIUM_USER_FLAGS="--use-gl=angle --use-angle=gl-egl"

# idk why puppeteer doesn't handle SIGTERM properly despite "handleSIGTERM: true"...
ENTRYPOINT ["/usr/bin/dumb-init", "--rewrite", "15:2", "--"]
CMD ["node", "app.js"]

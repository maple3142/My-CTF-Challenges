FROM node:26-alpine

RUN apk add chromium dumb-init font-noto font-noto-cjk

# allow chromium to view these as text
RUN <<EOF
set -e
cat > /usr/share/mime/packages/text.xml <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="text/plain">
    <glob pattern="*.tsx" weight="100"/>
    <glob pattern="*.ts" weight="100"/>
    <glob pattern="*.jsx" weight="100"/>
  </mime-type>
</mime-info>
XML
update-mime-database /usr/share/mime
EOF

USER node
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY --chown=node:node --parents .local src scripts eslint.config.mjs next.config.ts tsconfig.json Dockerfile ./
ENV CHROMIUM_PATH=/usr/bin/chromium-browser \
    CHROMIUM_USER_FLAGS="--use-gl=angle --use-angle=gl-egl"
RUN npm run build
RUN tar -czf /app/backup.tar.gz .local src/ scripts/ eslint.config.mjs next.config.ts tsconfig.json Dockerfile package.json package-lock.json

USER root
COPY --chown=root:root ./flag/readflag /readflag
RUN chmod 111 /readflag
USER node

# idk why puppeteer doesn't handle SIGTERM properly despite "handleSIGTERM: true"...
ENTRYPOINT ["/usr/bin/dumb-init", "--rewrite", "15:2", "--"]
CMD ["npm", "start"]

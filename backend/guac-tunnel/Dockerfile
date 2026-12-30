# klab — guac-tunnel (guacamole-lite + client guacamole-common-js)
# Images tirées de l'upstream (pas de recopie dans un registre local).
FROM node:20-bookworm-slim

WORKDIR /app
COPY package.json ./
# Installe guacamole-lite (tunnel WS→guacd) et guacamole-common-js (lib client servie).
RUN npm install --omit=dev --no-audit --no-fund && npm cache clean --force

COPY server.js ./

ENV PORT=8081 \
    GUACD_HOST=guacd \
    GUACD_PORT=4822

EXPOSE 8081
USER node
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "require('http').get('http://127.0.0.1:'+(process.env.PORT||8081)+'/healthz',r=>process.exit(r.statusCode===200?0:1)).on('error',()=>process.exit(1))"
CMD ["node", "server.js"]

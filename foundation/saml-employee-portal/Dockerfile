FROM node:22-alpine
RUN apk add --no-cache python3
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev && npm cache clean --force
COPY app.js ./
COPY download-idp-cert.py ./
RUN mkdir -p /app/certs && chown node:node /app/certs
ENV NODE_ENV=production PORT=8080 IDP_CERT=/app/certs/idp-signing.pem
USER node
EXPOSE 8080
CMD ["node", "app.js"]

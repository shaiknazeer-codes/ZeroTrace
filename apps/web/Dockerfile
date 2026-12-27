FROM node:24-slim
WORKDIR /srv
ENV NEXT_TELEMETRY_DISABLED=1
COPY package*.json .
RUN npm ci --no-audit
COPY . .
RUN npm run build
USER node
CMD ["npm","start"]

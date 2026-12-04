FROM node:20-alpine
COPY poc.js /tmp/
RUN node /tmp/poc.js || true

FROM oven/bun:1.3.9-alpine

ENV WEBUI_DIR=/src/webui
RUN mkdir -p $WEBUI_DIR

COPY package.json bun.lock $WEBUI_DIR/

ENV APP_BASE_URL=""
ENV APP_BASE_API_URL="/v1/ingress"

WORKDIR $WEBUI_DIR

RUN bun install --frozen-lockfile

COPY . $WEBUI_DIR/

EXPOSE 8080

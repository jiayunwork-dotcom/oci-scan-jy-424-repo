FROM golang:1.21-alpine

ENV GOTOOLCHAIN=local
ENV CGO_ENABLED=0
ENV GOPROXY=off

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download 2>/dev/null || true

COPY . .

RUN go build -o /app/bin .

ENTRYPOINT []
CMD ["/bin/sh"]

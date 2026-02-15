FROM golang:1.22-alpine AS builder
WORKDIR /app
RUN apk add --no-cache git
COPY go.mod ./
COPY . .
RUN go mod tidy

FROM builder AS proxy-build
RUN CGO_ENABLED=0 go build -o /proxy ./cmd/proxy

FROM builder AS api-build
RUN CGO_ENABLED=0 go build -o /api ./cmd/api

FROM builder AS backend-build
RUN CGO_ENABLED=0 go build -o /backend ./cmd/backend

FROM alpine:3.19 AS proxy
RUN apk add --no-cache ca-certificates
COPY --from=proxy-build /proxy /usr/local/bin/proxy
COPY migrations /migrations
EXPOSE 8090 8443 50051
CMD ["proxy"]

FROM alpine:3.19 AS api
RUN apk add --no-cache ca-certificates
COPY --from=api-build /api /usr/local/bin/api
COPY migrations /migrations
EXPOSE 8080
CMD ["api"]

FROM alpine:3.19 AS backend
RUN apk add --no-cache ca-certificates
COPY --from=backend-build /backend /usr/local/bin/backend
EXPOSE 8081
CMD ["backend"]

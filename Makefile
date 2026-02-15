.PHONY: build up down test proto certs seed logs clean

build:
	docker run --rm -v "$$(pwd)":/app -w /app golang:1.22-alpine sh -c "go build -o bin/proxy ./cmd/proxy && go build -o bin/api ./cmd/api && go build -o bin/backend ./cmd/backend"

proto:
	docker run --rm -v "$$(pwd)":/app -w /app golang:1.22-alpine sh -c \
		"apk add --no-cache protobuf-dev && go install google.golang.org/protobuf/cmd/protoc-gen-go@latest && go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest && protoc --go_out=. --go-grpc_out=. proto/analytics/analytics.proto"

certs:
	bash scripts/generate-certs.sh

up:
	docker compose up --build -d

down:
	docker compose down

seed:
	bash scripts/seed-rules.sh

test:
	docker run --rm -v "$$(pwd)":/app -w /app golang:1.22-alpine sh -c "apk add --no-cache git && go mod tidy && go test ./internal/waf/... ./internal/tls/... ./internal/rules/..."

logs:
	docker compose logs -f

clean:
	docker compose down -v
	rm -rf bin/ certs/

# WAF Prism

A reverse-proxy Web Application Firewall with JA4 fingerprinting, IP filtering, rate limiting, a PostgreSQL-backed rule engine, and a real-time React security dashboard.

## Architecture

```
                        ┌─────────────┐
                        │  Dashboard  │ :3000
                        │   (React)   │
                        └──────┬──────┘
                               │ WS + REST
                        ┌──────▼──────┐
                        │  API Server │ :8080
                        │   (chi)     │
                        └──────┬──────┘
                          gRPC │
┌──────────┐    HTTP    ┌──────▼──────┐    HTTP    ┌──────────┐
│  Client   │──────────▶│  WAF Proxy  │───────────▶│ Backend  │
│           │           │  :8090      │            │  :8081   │
└──────────┘            └──────┬──────┘            └──────────┘
                               │
                        ┌──────▼──────┐
                        │ PostgreSQL  │ :5432
                        │ (Rules DB)  │
                        └─────────────┘
```

## Quick Start

```bash
# Generate TLS certificates
make certs

# Start all services
make up

# Seed WAF rules
make seed

# Open dashboard
open http://localhost:3000

# Test proxied requests
curl http://localhost:8090/api/users
curl http://localhost:8090/api/echo
```

## Services

| Service    | Port  | Description                              |
|------------|-------|------------------------------------------|
| proxy      | 8090  | WAF reverse proxy (HTTP)                 |
| proxy      | 8443  | WAF reverse proxy (HTTPS)                |
| proxy      | 50051 | gRPC analytics streaming                 |
| api        | 8080  | REST API + WebSocket bridge              |
| backend    | 8081  | Dummy backend application                |
| dashboard  | 3000  | React security dashboard                 |
| postgres   | 5432  | PostgreSQL (rules, policies, IP lists)   |
| prometheus | 9090  | Prometheus metrics                       |

## WAF Features

- **IP Filtering**: Blocklist/allowlist with CIDR support
- **Rate Limiting**: Per-IP/per-path token bucket rate limiter
- **JA4 Fingerprinting**: TLS ClientHello-based client fingerprinting
- **Rule Engine**: JSONB condition tree evaluator (AND/OR logic, regex, field matching)
- **Anomaly Scoring**: Cumulative scoring across multiple low-confidence rules
- **Dynamic Rules**: LISTEN/NOTIFY sync from PostgreSQL (<1s propagation)
- **SQLi/XSS Detection**: Regex-based injection detection rules
- **Path Traversal Detection**: Blocks directory traversal attempts

## Testing

```bash
# Run unit tests
make test

# Test SQLi detection
curl "http://localhost:8090/api/users?id=1;DROP+TABLE+users"   # → 403

# Test XSS detection
curl -H "X-Custom: <script>alert(1)</script>" http://localhost:8090/api/echo  # → 403

# Test rate limiting (rapid requests)
for i in $(seq 1 200); do curl -s -o /dev/null -w "%{http_code}\n" http://localhost:8090/api/users; done

# Verify Prometheus metrics
open http://localhost:9090
# Query: rate(waf_requests_total[1m])
```

## API Endpoints

```
POST   /api/v1/policies          Create policy
GET    /api/v1/policies          List policies
POST   /api/v1/rules             Create rule
GET    /api/v1/rules             List rules
PUT    /api/v1/rules/:id         Update rule
DELETE /api/v1/rules/:id         Delete rule
POST   /api/v1/ip-lists          Add IP to list
GET    /api/v1/ip-lists          List IP entries
DELETE /api/v1/ip-lists/:id      Remove IP entry
GET    /ws/events                WebSocket: live event stream
GET    /ws/metrics               WebSocket: aggregated metrics
```

## Make Targets

```
make build    Build Go binaries locally
make up       Start all services via Docker Compose
make down     Stop all services
make seed     Seed initial WAF rules
make certs    Generate self-signed TLS certificates
make test     Run Go unit tests
make logs     Tail Docker Compose logs
make clean    Remove everything (including volumes)
```

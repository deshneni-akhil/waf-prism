#!/bin/bash
set -e

API_URL="${API_URL:-http://localhost:8080}"

echo "Seeding WAF rules..."

# Create default policy
echo "Creating default policy..."
POLICY=$(curl -s -X POST "$API_URL/api/v1/policies" \
  -H 'Content-Type: application/json' \
  -d '{"name":"default","priority":0}')
POLICY_ID=$(echo "$POLICY" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)

if [ -z "$POLICY_ID" ]; then
  echo "Failed to create policy, trying to get existing..."
  POLICY_ID=$(curl -s "$API_URL/api/v1/policies" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)
fi

echo "Policy ID: $POLICY_ID"

# Create IP blocklist rule
echo "Creating IP blocklist rule..."
curl -s -X POST "$API_URL/api/v1/rules" \
  -H 'Content-Type: application/json' \
  -d "{
    \"policy_id\": \"$POLICY_ID\",
    \"name\": \"ip-blocklist\",
    \"rule_type\": \"ip_blocklist\",
    \"action\": \"block\",
    \"priority\": 1,
    \"enabled\": true
  }"
echo ""

# Create rate limit rule
echo "Creating rate limit rule..."
curl -s -X POST "$API_URL/api/v1/rules" \
  -H 'Content-Type: application/json' \
  -d "{
    \"policy_id\": \"$POLICY_ID\",
    \"name\": \"global-rate-limit\",
    \"rule_type\": \"rate_limit\",
    \"action\": \"rate_limit\",
    \"priority\": 2,
    \"enabled\": true
  }"
echo ""

# Create SQLi detection rule
echo "Creating SQLi detection rule..."
curl -s -X POST "$API_URL/api/v1/rules" \
  -H 'Content-Type: application/json' \
  -d "{
    \"policy_id\": \"$POLICY_ID\",
    \"name\": \"block-sqli\",
    \"rule_type\": \"query_inspection\",
    \"action\": \"block\",
    \"priority\": 10,
    \"enabled\": true,
    \"conditions\": {
      \"operator\": \"OR\",
      \"conditions\": [
        {\"field\": \"request.query.*\", \"op\": \"matches\", \"value\": \"(?i)(SELECT|UNION|DROP|INSERT|UPDATE|DELETE|EXEC|EXECUTE|xp_|sp_|0x)\\\\s\"},
        {\"field\": \"request.query.*\", \"op\": \"matches\", \"value\": \"(?i)(OR|AND)\\\\s+\\\\d+=\\\\d+\"},
        {\"field\": \"request.query.*\", \"op\": \"contains\", \"value\": \"' OR '\"},
        {\"field\": \"request.query.*\", \"op\": \"contains\", \"value\": \"'--\"}
      ]
    }
  }"
echo ""

# Create XSS detection rule
echo "Creating XSS detection rule..."
curl -s -X POST "$API_URL/api/v1/rules" \
  -H 'Content-Type: application/json' \
  -d "{
    \"policy_id\": \"$POLICY_ID\",
    \"name\": \"block-xss\",
    \"rule_type\": \"header_inspection\",
    \"action\": \"block\",
    \"priority\": 11,
    \"enabled\": true,
    \"conditions\": {
      \"operator\": \"OR\",
      \"conditions\": [
        {\"field\": \"request.headers.*\", \"op\": \"matches\", \"value\": \"<script[^>]*>\"},
        {\"field\": \"request.query.*\", \"op\": \"matches\", \"value\": \"<script[^>]*>\"},
        {\"field\": \"request.headers.*\", \"op\": \"matches\", \"value\": \"javascript:\"},
        {\"field\": \"request.query.*\", \"op\": \"matches\", \"value\": \"(?i)(onerror|onload|onclick|onmouseover)=\"}
      ]
    }
  }"
echo ""

# Create path traversal detection rule
echo "Creating path traversal detection rule..."
curl -s -X POST "$API_URL/api/v1/rules" \
  -H 'Content-Type: application/json' \
  -d "{
    \"policy_id\": \"$POLICY_ID\",
    \"name\": \"block-path-traversal\",
    \"rule_type\": \"path_inspection\",
    \"action\": \"block\",
    \"priority\": 12,
    \"enabled\": true,
    \"conditions\": {
      \"operator\": \"OR\",
      \"conditions\": [
        {\"field\": \"request.path\", \"op\": \"contains\", \"value\": \"../\"},
        {\"field\": \"request.path\", \"op\": \"contains\", \"value\": \"..%2f\"},
        {\"field\": \"request.path\", \"op\": \"contains\", \"value\": \"%2e%2e/\"}
      ]
    }
  }"
echo ""

echo "Seed complete!"
echo ""
echo "Verify rules:"
curl -s "$API_URL/api/v1/rules" | python3 -m json.tool 2>/dev/null || curl -s "$API_URL/api/v1/rules"

package waf

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

type ConditionNode struct {
	Operator   string          `json:"operator,omitempty"`   // AND, OR
	Field      string          `json:"field,omitempty"`      // e.g., "request.headers.user-agent"
	Op         string          `json:"op,omitempty"`         // eq, ne, in, contains, matches, gt, lt
	Value      json.RawMessage `json:"value,omitempty"`      // string, number, or array
	Conditions []ConditionNode `json:"conditions,omitempty"` // child nodes for AND/OR
}

var regexCache sync.Map

func getRegexp(pattern string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(pattern); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return nil, err
	}
	regexCache.Store(pattern, re)
	return re, nil
}

func Evaluate(node *ConditionNode, reqCtx *RequestContext) bool {
	if node == nil {
		return true
	}

	// Logical operators
	switch strings.ToUpper(node.Operator) {
	case "AND":
		for _, child := range node.Conditions {
			if !Evaluate(&child, reqCtx) {
				return false
			}
		}
		return true
	case "OR":
		for _, child := range node.Conditions {
			if Evaluate(&child, reqCtx) {
				return true
			}
		}
		return false
	}

	// Leaf node: field comparison
	if node.Field == "" {
		return false
	}

	fieldValues := getFieldValues(reqCtx, node.Field)
	valueStr := unquoteJSON(node.Value)

	for _, fieldVal := range fieldValues {
		if evaluateOp(node.Op, fieldVal, valueStr, node.Value) {
			return true
		}
	}
	return false
}

func evaluateOp(op, fieldVal, valueStr string, rawValue json.RawMessage) bool {
	switch op {
	case "eq":
		return fieldVal == valueStr
	case "ne":
		return fieldVal != valueStr
	case "contains":
		return strings.Contains(strings.ToLower(fieldVal), strings.ToLower(valueStr))
	case "matches":
		re, err := getRegexp(valueStr)
		if err != nil {
			return false
		}
		return re.MatchString(fieldVal)
	case "in":
		var list []string
		if err := json.Unmarshal(rawValue, &list); err == nil {
			for _, v := range list {
				if fieldVal == v {
					return true
				}
			}
		}
		return false
	case "gt":
		fv, err1 := strconv.ParseFloat(fieldVal, 64)
		cv, err2 := strconv.ParseFloat(valueStr, 64)
		return err1 == nil && err2 == nil && fv > cv
	case "lt":
		fv, err1 := strconv.ParseFloat(fieldVal, 64)
		cv, err2 := strconv.ParseFloat(valueStr, 64)
		return err1 == nil && err2 == nil && fv < cv
	default:
		return false
	}
}

func getFieldValues(reqCtx *RequestContext, field string) []string {
	parts := strings.SplitN(field, ".", 3)
	if len(parts) < 2 || parts[0] != "request" {
		return nil
	}

	switch parts[1] {
	case "path":
		return []string{reqCtx.Path}
	case "method":
		return []string{reqCtx.Method}
	case "ip":
		return []string{reqCtx.SourceIP.String()}
	case "ja4":
		return []string{reqCtx.JA4}
	case "body":
		return []string{reqCtx.BodySnippet}
	case "headers":
		if len(parts) < 3 {
			return nil
		}
		headerName := parts[2]
		if headerName == "*" {
			// Match against all header values
			var vals []string
			for _, vs := range reqCtx.Headers {
				vals = append(vals, vs...)
			}
			return vals
		}
		return reqCtx.Headers.Values(headerName)
	case "query":
		if len(parts) < 3 {
			return nil
		}
		paramName := parts[2]
		if paramName == "*" {
			// Match against all query param values
			var vals []string
			for _, vs := range reqCtx.QueryParams {
				vals = append(vals, vs...)
			}
			return vals
		}
		return reqCtx.QueryParams[paramName]
	}
	return nil
}

func unquoteJSON(raw json.RawMessage) string {
	if raw == nil {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return string(raw)
}

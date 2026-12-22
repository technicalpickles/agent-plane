package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/speedshop/agent-plane/gateways/internal/gwhttp"
)

const (
	mcpTokenPrefix      = "ap_mcp_"
	idTokenPrefix       = "ap_id_"
	svcTokenPrefix      = "ap_svc_"
	maxRequestBytes     = 4 << 20
	maxBrokerRespLen    = 256 << 10
	maxToolsListLen     = 8 << 20
	defaultTimeout      = 30 * time.Second
	sandboxTimeout      = 310 * time.Second
	sandboxToolkit      = "sandbox"
	defaultApprovalPoll = 1 * time.Second
	maxApprovalWait     = 10 * time.Minute
)

// Config configures the stateless Streamable HTTP MCP gateway handler.
type Config struct {
	BrokerURL            string
	BrokerToken          string
	BrokerClient         *http.Client
	UpstreamClient       *http.Client
	Logger               *log.Logger
	ApprovalPollInterval time.Duration
}

type handler struct {
	brokerExchangeEndpoint  string
	brokerProxyEndpoint     string
	brokerAccessRequestBase string
	brokerToken             string
	brokerClient            *http.Client
	sandboxClient           *http.Client
	logger                  *log.Logger
	approvalPollInterval    time.Duration
}

type approvalRequiredResponse struct {
	Error       string `json:"error"`
	RequestID   string `json:"request_id"`
	ApprovalURL string `json:"approval_url"`
}

type accessRequestStatusResponse struct {
	Status string `json:"status"`
}

type rpcEnvelope struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type toolCallParams struct {
	Name string `json:"name"`
}

// NewHandler builds a fail-closed Streamable HTTP MCP gateway handler that
// exchanges caller tokens for dual-principal broker tokens and proxies all
// upstream MCP traffic through Access Broker so raw credentials never leave Broker.
func NewHandler(cfg Config) (http.Handler, error) {
	if strings.TrimSpace(cfg.BrokerURL) == "" {
		return nil, errors.New("broker URL is required")
	}
	if strings.TrimSpace(cfg.BrokerToken) == "" {
		return nil, errors.New("broker token is required")
	}

	brokerBase, brokerClient, err := gwhttp.ConfigureBrokerClient(cfg.BrokerURL, cfg.BrokerClient, defaultTimeout)
	if err != nil {
		return nil, err
	}
	_, sandboxClient, err := gwhttp.ConfigureBrokerClient(cfg.BrokerURL, cfg.BrokerClient, sandboxTimeout)
	if err != nil {
		return nil, err
	}

	logger := cfg.Logger
	if logger == nil {
		logger = log.Default()
	}

	pollInterval := cfg.ApprovalPollInterval
	if pollInterval <= 0 {
		pollInterval = defaultApprovalPoll
	}

	return &handler{
		brokerExchangeEndpoint:  brokerBase + "/v1/tokens/exchange",
		brokerProxyEndpoint:     brokerBase + "/v1/mcp/proxy",
		brokerAccessRequestBase: brokerBase + "/v1/access_requests/",
		brokerToken:             cfg.BrokerToken,
		brokerClient:            brokerClient,
		sandboxClient:           sandboxClient,
		logger:                  logger,
		approvalPollInterval:    pollInterval,
	}, nil
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")

	if r.URL.Path == "/health" {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		gwhttp.WriteHealthOK(w)
		return
	}

	toolkit, ok := extractToolkit(r.URL.Path)
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	callerToken, ok := extractCallerToken(r.Header.Get("Authorization"))
	if !ok {
		h.logger.Printf("mcp denied toolkit=%s reason=missing_or_invalid_token", toolkit)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	if !strings.HasPrefix(h.brokerToken, svcTokenPrefix) {
		h.logger.Printf("mcp denied toolkit=%s reason=service_identity_required", toolkit)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBytes+1))
	if err != nil {
		h.logger.Printf("mcp failed toolkit=%s status=400 reason=body_read_error", toolkit)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if len(rawBody) > maxRequestBytes {
		h.logger.Printf("mcp failed toolkit=%s status=413 reason=body_too_large", toolkit)
		http.Error(w, "request entity too large", http.StatusRequestEntityTooLarge)
		return
	}

	var env rpcEnvelope
	if err := json.Unmarshal(rawBody, &env); err != nil || strings.TrimSpace(env.Method) == "" {
		h.logger.Printf("mcp failed toolkit=%s status=400 reason=invalid_jsonrpc", toolkit)
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	if env.Method == "tools/call" {
		var params toolCallParams
		if err := json.Unmarshal(env.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			h.logger.Printf("mcp denied toolkit=%s method=%s reason=missing_tool_name", toolkit, env.Method)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
	}

	exchangedToken, statusCode, err := h.exchangeCallerToken(r.Context(), callerToken)
	if err != nil {
		h.logger.Printf("mcp denied toolkit=%s method=%s status=%d reason=%s", toolkit, env.Method, statusCode, err.Error())
		http.Error(w, strings.ToLower(http.StatusText(statusCode)), statusCode)
		return
	}

	proxyReq, err := h.buildProxyRequest(r, rawBody, toolkit, callerToken, exchangedToken, env.Method == "tools/call")
	if err != nil {
		h.logger.Printf("mcp failed toolkit=%s method=%s status=502 reason=build_request", toolkit, env.Method)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	proxyClient := h.brokerClient
	if toolkit == sandboxToolkit {
		proxyClient = h.sandboxClient
	}
	resp, err := proxyClient.Do(proxyReq)
	if err != nil {
		h.logger.Printf("mcp failed toolkit=%s method=%s status=502 reason=broker_unreachable", toolkit, env.Method)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	if resp.StatusCode == http.StatusAccepted && env.Method == "tools/call" {
		rawPending, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBrokerRespLen))
		resp.Body.Close()
		var pending approvalRequiredResponse
		if readErr != nil || json.Unmarshal(rawPending, &pending) != nil || pending.Error != "approval_required" || strings.TrimSpace(pending.RequestID) == "" {
			h.logger.Printf("mcp denied toolkit=%s method=%s status=403 reason=invalid_approval_challenge", toolkit, env.Method)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		h.logger.Printf("mcp holding toolkit=%s method=%s request_id=%s", toolkit, env.Method, pending.RequestID)
		approved, waitErr := h.waitForApproval(r.Context(), exchangedToken, pending.RequestID)
		if waitErr != nil || !approved {
			h.logger.Printf("mcp denied toolkit=%s method=%s request_id=%s reason=approval_not_granted", toolkit, env.Method, pending.RequestID)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}

		retryReq, buildErr := h.buildProxyRequest(r, rawBody, toolkit, callerToken, exchangedToken, false)
		if buildErr != nil {
			h.logger.Printf("mcp failed toolkit=%s method=%s status=502 reason=build_retry_request", toolkit, env.Method)
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
		resp, err = proxyClient.Do(retryReq)
		if err != nil {
			h.logger.Printf("mcp failed toolkit=%s method=%s status=502 reason=broker_unreachable_retry", toolkit, env.Method)
			http.Error(w, "bad gateway", http.StatusBadGateway)
			return
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		h.logger.Printf("mcp denied toolkit=%s method=%s status=403 reason=broker_refused", toolkit, env.Method)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	var allowedTools, forbiddenTools []string
	if rawAllowed := resp.Header.Get("X-Agent-Plane-Allowed-Tools"); rawAllowed != "" {
		_ = json.Unmarshal([]byte(rawAllowed), &allowedTools)
	}
	if rawForbidden := resp.Header.Get("X-Agent-Plane-Forbidden-Tools"); rawForbidden != "" {
		_ = json.Unmarshal([]byte(rawForbidden), &forbiddenTools)
	}
	resp.Header.Del("X-Agent-Plane-Allowed-Tools")
	resp.Header.Del("X-Agent-Plane-Forbidden-Tools")

	if env.Method == "tools/list" && resp.StatusCode == http.StatusOK && allowedTools != nil {
		h.writeFilteredToolsList(w, resp, toolkit, allowedTools, forbiddenTools)
		return
	}

	gwhttp.CopySafeHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	h.logger.Printf("mcp forwarded toolkit=%s method=%s status=%d", toolkit, env.Method, resp.StatusCode)
}

func (h *handler) writeFilteredToolsList(w http.ResponseWriter, resp *http.Response, toolkit string, allowed, forbidden []string) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxToolsListLen+1))
	if err != nil || len(body) > maxToolsListLen {
		h.logger.Printf("mcp failed toolkit=%s method=tools/list status=502 reason=upstream_read_error", toolkit)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	contentType := strings.ToLower(resp.Header.Get("Content-Type"))
	var filtered []byte
	if strings.Contains(contentType, "text/event-stream") {
		filtered, err = filterToolsListSSE(body, allowed, forbidden)
	} else {
		filtered, err = filterToolsListJSON(body, allowed, forbidden)
	}
	if err != nil {
		h.logger.Printf("mcp failed toolkit=%s method=tools/list status=502 reason=filter_error", toolkit)
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}

	gwhttp.CopySafeHeaders(w.Header(), resp.Header)
	w.Header().Del("Content-Length")
	w.Header().Set("Content-Length", strconv.Itoa(len(filtered)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(filtered)
	h.logger.Printf("mcp forwarded toolkit=%s method=tools/list status=%d", toolkit, resp.StatusCode)
}

func filterToolsListJSON(raw []byte, allowed, forbidden []string) ([]byte, error) {
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return nil, err
	}
	resultRaw, hasResult := msg["result"]
	if !hasResult {
		return raw, nil
	}

	var result map[string]json.RawMessage
	if err := json.Unmarshal(resultRaw, &result); err != nil {
		return nil, err
	}
	toolsRaw, hasTools := result["tools"]
	if !hasTools {
		return raw, nil
	}

	var tools []json.RawMessage
	if err := json.Unmarshal(toolsRaw, &tools); err != nil {
		return nil, err
	}

	kept := make([]json.RawMessage, 0, len(tools))
	for _, toolRaw := range tools {
		var meta struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(toolRaw, &meta); err != nil || strings.TrimSpace(meta.Name) == "" {
			continue
		}
		if isToolPermitted(meta.Name, allowed, forbidden) {
			kept = append(kept, toolRaw)
		}
	}

	encodedTools, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	result["tools"] = encodedTools
	encodedResult, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	msg["result"] = encodedResult
	return json.Marshal(msg)
}

func filterToolsListSSE(raw []byte, allowed, forbidden []string) ([]byte, error) {
	var out bytes.Buffer
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64<<10), maxToolsListLen)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if strings.HasPrefix(payload, "{") {
				filtered, err := filterToolsListJSON([]byte(payload), allowed, forbidden)
				if err != nil {
					return nil, err
				}
				out.WriteString("data: ")
				out.Write(filtered)
				out.WriteByte('\n')
				continue
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func isToolPermitted(name string, allowed, forbidden []string) bool {
	if len(allowed) == 0 {
		return false
	}
	if matchesAny(name, forbidden) {
		return false
	}
	return matchesAny(name, allowed)
}

func matchesAny(name string, patterns []string) bool {
	for _, pat := range patterns {
		if globMatch(pat, name) {
			return true
		}
	}
	return false
}

func globMatch(pattern, name string) bool {
	p := []rune(pattern)
	s := []rune(name)
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0

	for si < len(s) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}

	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func extractToolkit(reqPath string) (string, bool) {
	if !strings.HasPrefix(reqPath, "/mcp/") {
		return "", false
	}
	toolkit := strings.TrimPrefix(reqPath, "/mcp/")
	if toolkit == "" || strings.Contains(toolkit, "/") {
		return "", false
	}
	if !isSafeSlug(toolkit) {
		return "", false
	}
	return toolkit, true
}

func isSafeSlug(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		isSep := c == '-' || c == '_' || c == '.'
		if i == 0 && !isAlnum {
			return false
		}
		if !isAlnum && !isSep {
			return false
		}
	}
	return true
}

func extractCallerToken(header string) (string, bool) {
	if header == "" {
		return "", false
	}
	parts := strings.SplitN(strings.TrimSpace(header), " ", 2)
	if len(parts) != 2 {
		return "", false
	}
	if !strings.EqualFold(parts[0], "bearer") {
		return "", false
	}
	token := strings.TrimSpace(parts[1])
	validPrefix := (strings.HasPrefix(token, mcpTokenPrefix) && len(token) > len(mcpTokenPrefix)) ||
		(strings.HasPrefix(token, idTokenPrefix) && len(token) > len(idTokenPrefix))
	if !validPrefix {
		return "", false
	}
	if strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func (h *handler) exchangeCallerToken(ctx context.Context, callerToken string) (string, int, error) {
	tok, xerr := gwhttp.ExchangeBrokerToken(ctx, h.brokerClient, h.brokerExchangeEndpoint, h.brokerToken, callerToken, maxBrokerRespLen)
	if xerr == nil {
		return tok, http.StatusOK, nil
	}
	switch xerr.Kind {
	case "marshal":
		return "", http.StatusBadGateway, errors.New("marshal_error")
	case "request":
		return "", http.StatusBadGateway, errors.New("broker_request_error")
	case "unreachable":
		return "", http.StatusBadGateway, errors.New("broker_unreachable")
	case "read":
		return "", http.StatusBadGateway, errors.New("broker_read_error")
	case "http":
		if xerr.StatusCode == http.StatusUnauthorized || xerr.StatusCode == http.StatusForbidden {
			return "", http.StatusForbidden, errors.New("broker_refused")
		}
		return "", http.StatusBadGateway, fmt.Errorf("broker_http_%d", xerr.StatusCode)
	default:
		return "", http.StatusBadGateway, errors.New("broker_invalid_json")
	}
}

func (h *handler) buildProxyRequest(r *http.Request, rawBody []byte, toolkit, callerToken, exchangedToken string, holdApproval bool) (*http.Request, error) {
	proxyReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.brokerProxyEndpoint, bytes.NewReader(rawBody))
	if err != nil {
		return nil, err
	}
	proxyReq.ContentLength = int64(len(rawBody))

	gwhttp.CopySafeHeaders(proxyReq.Header, r.Header)
	proxyReq.Header.Del("Authorization")
	proxyReq.Header.Del("Proxy-Authorization")
	proxyReq.Header.Del("X-Agent-Plane-Toolkit")
	proxyReq.Header.Del("X-Agent-Plane-Mcp-Token")
	proxyReq.Header.Del("X-Agent-Plane-Hold-Approval")
	if proxyReq.Header.Get("Content-Type") == "" {
		proxyReq.Header.Set("Content-Type", "application/json")
	}
	proxyReq.Header.Set("Accept", "application/json, text/event-stream")
	proxyReq.Header.Set("Authorization", "Bearer "+exchangedToken)
	proxyReq.Header.Set("X-Agent-Plane-Toolkit", toolkit)
	if strings.HasPrefix(callerToken, mcpTokenPrefix) {
		proxyReq.Header.Set("X-Agent-Plane-Mcp-Token", callerToken)
	}
	if holdApproval {
		proxyReq.Header.Set("X-Agent-Plane-Hold-Approval", "1")
	}
	return proxyReq, nil
}

func (h *handler) waitForApproval(ctx context.Context, exchangedToken, requestID string) (bool, error) {
	waitCtx, cancel := context.WithTimeout(ctx, maxApprovalWait)
	defer cancel()

	endpoint := h.brokerAccessRequestBase + requestID
	ticker := time.NewTicker(h.approvalPollInterval)
	defer ticker.Stop()

	for {
		req, err := http.NewRequestWithContext(waitCtx, http.MethodGet, endpoint, nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", "Bearer "+exchangedToken)

		resp, err := h.brokerClient.Do(req)
		if err != nil {
			if waitCtx.Err() != nil {
				return false, waitCtx.Err()
			}
		} else {
			raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBrokerRespLen))
			resp.Body.Close()
			if readErr == nil && resp.StatusCode == http.StatusOK {
				var statusResp accessRequestStatusResponse
				if json.Unmarshal(raw, &statusResp) == nil {
					switch statusResp.Status {
					case "approved":
						return true, nil
					case "denied", "expired", "consumed":
						return false, nil
					}
				}
			} else if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusGone {
				return false, nil
			}
		}

		select {
		case <-waitCtx.Done():
			return false, waitCtx.Err()
		case <-ticker.C:
		}
	}
}

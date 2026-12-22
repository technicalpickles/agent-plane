require "net/http"
require "uri"

class McpController < ApplicationController
  MAX_BODY_BYTES = 32_768
  MAX_PROXY_BODY_BYTES = 4 * 1024 * 1024
  SANDBOX_READ_TIMEOUT_SECONDS = 305
  CREATE_KEYS = %w[session_id compartment toolkit connection_name upstream_url allowed_tools forbidden_tools ttl_seconds sandbox_grant metadata].freeze
  OPERATOR_TOKEN_KEYS = %w[session_id sandbox_id compartment ttl_seconds].freeze
  OPERATOR_SANDBOX_TOOLS = %w[read_file write_file exec].freeze
  AUTHORIZE_KEYS = %w[mcp_token toolkit server method tool_name tool session_id arguments arguments_sha256].freeze

  before_action :set_no_store
  before_action :authenticate_dispatcher, only: %i[create_token revoke_session]
  before_action :authenticate_operator_or_dispatcher, only: %i[create_operator_token]
  before_action :authenticate_gateway_or_dispatcher, only: %i[authorize proxy]

  def create_token
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - CREATE_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless compartment == @settings.compartment

    %w[session_id toolkit].each do |field|
      return refuse("invalid_request", 400) unless payload[field].is_a?(String)
    end
    if McpToken::PLANE_TOOLKITS.include?(payload["toolkit"])
      %w[connection_name upstream_url].each do |field|
        if payload.key?(field) && !payload[field].nil? && !payload[field].is_a?(String)
          return refuse("invalid_request", 400)
        end
      end
    else
      %w[connection_name upstream_url].each do |field|
        return refuse("invalid_request", 400) unless payload[field].is_a?(String)
      end
    end
    %w[sandbox_grant metadata].each do |field|
      if payload.key?(field) && !payload[field].nil? && !payload[field].is_a?(Hash)
        return refuse("invalid_request", 400)
      end
    end
    if payload.key?("allowed_tools") && !payload["allowed_tools"].nil? && !payload["allowed_tools"].is_a?(Array)
      return refuse("invalid_request", 400)
    end
    if payload.key?("forbidden_tools") && !payload["forbidden_tools"].nil? && !payload["forbidden_tools"].is_a?(Array)
      return refuse("invalid_request", 400)
    end
    if payload.key?("ttl_seconds") && !payload["ttl_seconds"].nil? && !payload["ttl_seconds"].is_a?(Integer)
      return refuse("invalid_request", 400)
    end

    mcp_token, raw_token = McpToken.issue!(
      session_id: payload["session_id"],
      compartment: compartment,
      toolkit: payload["toolkit"],
      connection_name: payload["connection_name"],
      upstream_url: payload["upstream_url"],
      allowed_tools: payload["allowed_tools"],
      forbidden_tools: payload["forbidden_tools"],
      sandbox_grant: payload["sandbox_grant"],
      metadata: payload["metadata"],
      ttl_seconds: payload["ttl_seconds"],
      max_ttl_seconds: @settings.max_lease_seconds,
      settings: @settings
    )

    Rails.logger.info(
      "mcp_token issued session_id=#{mcp_token.session_id} toolkit=#{mcp_token.toolkit} connection=#{mcp_token.connection_name} compartment=#{mcp_token.compartment}"
    )
    AuditLog.record!(
      event_type: "request",
      session_id: mcp_token.session_id,
      actor: "dispatcher",
      capability: "mcp",
      action: "create_token",
      outcome: "allowed",
      details: {
        toolkit: mcp_token.toolkit,
        connection_name: mcp_token.connection_name,
        compartment: mcp_token.compartment
      }
    )
    render json: mcp_token.to_api_hash.merge("token" => raw_token), status: :created
  rescue Connection::NotFound
    refuse("connection_unavailable", 404)
  rescue ActiveRecord::RecordInvalid
    refuse("invalid_mcp_token", 422)
  end

  def create_operator_token
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - OPERATOR_TOKEN_KEYS).empty?

    compartment = payload.key?("compartment") ? payload["compartment"] : @settings.compartment
    return refuse("invalid_request", 400) unless compartment.is_a?(String)
    return refuse("compartment_not_authorized", 403) unless @settings.authorized_compartment?(compartment)

    session_id = payload["session_id"]
    sandbox_id = payload["sandbox_id"]
    unless session_id.is_a?(String) && !session_id.strip.empty? &&
        sandbox_id.is_a?(String) && /\A[0-9a-f]{32}\z/.match?(sandbox_id)
      return refuse("invalid_request", 400)
    end
    if payload.key?("ttl_seconds") && !payload["ttl_seconds"].nil? && !payload["ttl_seconds"].is_a?(Integer)
      return refuse("invalid_request", 400)
    end

    lease = ActiveRecord::Base.connection.data_source_exists?("sandbox_leases") ?
      SandboxLease.find_by(sandbox_id: sandbox_id) : nil
    grant = {
      "default_sandbox_id" => sandbox_id,
      "compartment" => compartment,
      "project" => lease&.project.presence || @settings.project,
      "repository" => lease&.repository.presence || @settings.repository
    }

    mcp_token, raw_token = McpToken.issue!(
      session_id: session_id,
      compartment: compartment,
      toolkit: McpToken::SANDBOX_TOOLKIT,
      allowed_tools: OPERATOR_SANDBOX_TOOLS,
      sandbox_grant: grant,
      metadata: {"actor" => "operator", "sandbox_id" => sandbox_id},
      ttl_seconds: payload["ttl_seconds"] || 900,
      max_ttl_seconds: @settings.max_lease_seconds,
      settings: @settings
    )

    AuditLog.record!(
      event_type: "request",
      session_id: mcp_token.session_id,
      actor: "operator",
      capability: "mcp",
      action: "create_operator_token",
      outcome: "allowed",
      details: {
        toolkit: mcp_token.toolkit,
        sandbox_id: sandbox_id,
        compartment: mcp_token.compartment
      }
    )
    render json: mcp_token.to_api_hash.merge("token" => raw_token, "sandbox_id" => sandbox_id), status: :created
  rescue ActiveRecord::RecordInvalid
    refuse("invalid_mcp_token", 422)
  end

  def revoke_session
    return refuse("invalid_request", 400) unless request.query_string.empty?

    session_id = request.path_parameters.fetch(:session_id)
    revoked_count = McpToken.revoke_session!(session_id: session_id, compartment: @settings.compartment)
    StandIn.revoke_session!(session_id, compartment: @settings.compartment) if ActiveRecord::Base.connection.data_source_exists?("stand_ins")
    if ActiveRecord::Base.connection.data_source_exists?("sandbox_leases")
      SandboxLease.where(parent_session_id: session_id, compartment: @settings.compartment, status: SandboxLease::ACTIVE)
        .update_all(status: "cancelled", signed_lease: nil, updated_at: Time.current)
    end

    Rails.logger.info("mcp_tokens revoked session_id=#{session_id} compartment=#{@settings.compartment} count=#{revoked_count}")
    AuditLog.record!(
      event_type: "revoke",
      session_id: session_id,
      actor: "dispatcher",
      capability: "mcp",
      action: "revoke_session",
      outcome: "allowed",
      details: {compartment: @settings.compartment, revoked_count: revoked_count}
    )
    render json: {
      session_id: session_id,
      compartment: @settings.compartment,
      status: "revoked",
      revoked_count: revoked_count
    }
  end

  def authorize
    payload = read_json
    return unless payload

    return refuse("invalid_request", 400) unless (payload.keys - AUTHORIZE_KEYS).empty?

    if @exchanged_token
      return authorize_with_exchanged_token(payload)
    end

    %w[mcp_token toolkit].each do |field|
      return refuse("invalid_request", 400) unless payload[field].is_a?(String) && !payload[field].empty?
    end
    %w[method tool_name].each do |field|
      if payload.key?(field) && !payload[field].nil? && !payload[field].is_a?(String)
        return refuse("invalid_request", 400)
      end
    end

    mcp_token = McpToken.authenticate(payload["mcp_token"])
    @audit_session_id = mcp_token&.session_id
    unless mcp_token && @settings.authorized_compartment?(mcp_token.compartment)
      return refuse("invalid_mcp_token", 403)
    end
    return refuse("mcp_token_revoked", 403) if mcp_token.revoked?
    return refuse("mcp_token_expired", 403) if mcp_token.expired?
    return refuse("toolkit_mismatch", 403) unless mcp_token.toolkit == payload["toolkit"]

    if payload["method"] == "tools/call"
      tool_name = payload["tool_name"]
      return refuse("tool_not_granted", 403) unless tool_name.is_a?(String) && !tool_name.strip.empty?
      return refuse("tool_forbidden", 403) if mcp_token.tool_forbidden?(tool_name)
      return refuse("tool_not_granted", 403) unless mcp_token.tool_allowed?(tool_name)
    end

    if mcp_token.plane_provided?
      now = Time.now.to_i
      grant = mcp_token.sandbox_grant
      snapshot_status = grant["snapshot_status"].is_a?(String) && !grant["snapshot_status"].strip.empty? ? grant["snapshot_status"] : "base"
      cap_payload = {
        "session_id" => mcp_token.session_id,
        "toolkit" => mcp_token.toolkit,
        "compartment" => grant["compartment"].presence || mcp_token.compartment,
        "project" => grant["project"].presence || @settings.project,
        "template" => grant["template"].presence,
        "repository" => grant["repository"].presence || @settings.repository,
        "default_sandbox_id" => grant["default_sandbox_id"],
        "max_cpus" => grant["max_cpus"] || BrokerSettings::CPU_RANGE.max,
        "max_memory_mib" => grant["max_memory_mib"] || BrokerSettings::MEMORY_RANGE.max,
        "max_concurrent" => grant["max_concurrent"] || 4,
        "allowed_features" => Array(grant["allowed_features"]),
        "snapshot_status" => snapshot_status,
        "can_propose_catalog_change" => grant["can_propose_catalog_change"] == true,
        "broker_id" => @settings.broker_id,
        "iat" => now,
        "exp" => now + SandboxCapabilityToken::DEFAULT_TTL_SECONDS
      }
      cap_payload.merge!(McpGatewayAuthorizationService.active_harness_claims(mcp_token.session_id))
      cap_payload["network"] = grant["network"] if grant["network"].is_a?(Hash) || grant["network"].is_a?(String)
      cap_payload["requestable"] = grant["requestable"] if grant["requestable"].is_a?(Hash)
      cap_payload["allowed_tools"] = mcp_token.allowed_tools if mcp_token.toolkit == McpToken::DISPATCHER_TOOLKIT || mcp_token.toolkit == McpToken::CLIENT_TOOLKIT
      cap_secret = if mcp_token.toolkit == McpToken::DISPATCHER_TOOLKIT || mcp_token.toolkit == McpToken::CLIENT_TOOLKIT
        @settings.dispatcher_token.presence
      end
      cap_token = SandboxCapabilityToken.mint(cap_payload, secret: cap_secret)

      Rails.logger.info(
        "mcp authorized session_id=#{mcp_token.session_id} toolkit=#{mcp_token.toolkit} method=#{payload["method"]} plane_provided=true compartment=#{mcp_token.compartment}"
      )
      AuditLog.record!(
        event_type: "decision",
        session_id: mcp_token.session_id,
        actor: "gateway",
        capability: "mcp",
        action: payload["tool_name"].presence || payload["method"].presence || "authorize",
        outcome: "allowed",
        details: {
          toolkit: mcp_token.toolkit,
          method: payload["method"],
          tool_name: payload["tool_name"],
          plane_provided: true,
          compartment: mcp_token.compartment
        }
      )
      return render json: {
        authorized: true,
        toolkit: mcp_token.toolkit,
        upstream_url: mcp_token.upstream_url,
        credential_configured: true,
        allowed_tools: mcp_token.allowed_tools,
        forbidden_tools: mcp_token.forbidden_tools
      }
    end

    connection = mcp_token.resolve_connection!
    resolve_upstream_authorization!(connection)

    Rails.logger.info(
      "mcp authorized session_id=#{mcp_token.session_id} toolkit=#{mcp_token.toolkit} method=#{payload["method"]} connection=#{connection.name} compartment=#{mcp_token.compartment}"
    )
    AuditLog.record!(
      event_type: "decision",
      session_id: mcp_token.session_id,
      actor: "gateway",
      capability: "mcp",
      action: payload["tool_name"].presence || payload["method"].presence || "authorize",
      outcome: "allowed",
      details: {
        toolkit: mcp_token.toolkit,
        method: payload["method"],
        tool_name: payload["tool_name"],
        connection_name: connection.name,
        compartment: mcp_token.compartment
      }
    )
    render json: {
      authorized: true,
      toolkit: mcp_token.toolkit,
      upstream_url: McpToken.env_upstream_url(mcp_token.toolkit) || mcp_token.upstream_url,
      credential_configured: true,
      allowed_tools: mcp_token.allowed_tools,
      forbidden_tools: mcp_token.forbidden_tools
    }
  rescue Connection::NotFound
    refuse("connection_unavailable", 403)
  rescue Connection::DecryptionError
    refuse("secret_decryption_failed", 500)
  rescue OauthConnectionManager::OauthError => e
    Rails.logger.warn("mcp oauth token resolution failed error=#{e.message}")
    refuse("oauth_token_error", 502)
  rescue GithubAppMinter::MintError => e
    Rails.logger.warn("mcp github token mint failed error=#{e.message}")
    refuse("credential_mint_failed", 502)
  end

  def proxy
    unless @exchanged_token&.dual_principal?
      return refuse("gateway_exchange_required", 403)
    end

    toolkit = request.headers["X-Agent-Plane-Toolkit"].to_s.strip
    return refuse("invalid_request", 400) if toolkit.empty?

    mcp_token_raw = request.headers["X-Agent-Plane-Mcp-Token"].to_s.strip.presence
    raw_body = request.body.read(MAX_PROXY_BODY_BYTES + 1)
    if raw_body.nil? || raw_body.empty? || raw_body.bytesize > MAX_PROXY_BODY_BYTES
      return refuse("invalid_request", 400)
    end

    rpc = begin
      JSON.parse(raw_body, allow_duplicate_key: false, max_nesting: 64)
    rescue JSON::ParserError
      return refuse("invalid_request", 400)
    end
    unless rpc.is_a?(Hash) && rpc["method"].is_a?(String) && !rpc["method"].strip.empty?
      return refuse("invalid_request", 400)
    end

    rpc_method = rpc["method"].strip
    tool_name = nil
    arguments = nil
    if rpc_method == "tools/call"
      params = rpc["params"]
      unless params.is_a?(Hash) && params["name"].is_a?(String) && !params["name"].strip.empty?
        return refuse("invalid_request", 400)
      end
      tool_name = params["name"].strip
      arguments = params["arguments"] if params["arguments"].is_a?(Hash)
    end

    decision = McpGatewayAuthorizationService.authorize_internal!(
      exchanged_token: @exchanged_token,
      server: toolkit,
      tool: tool_name,
      method: rpc_method,
      mcp_token_raw: mcp_token_raw,
      arguments: arguments,
      settings: @settings,
      auto_request: rpc_method == "tools/call" && request.headers["X-Agent-Plane-Hold-Approval"] == "1"
    )

    upstream_url = decision["upstream_url"].to_s.strip
    uri = URI.parse(upstream_url)
    unless (uri.is_a?(URI::HTTP) || uri.is_a?(URI::HTTPS)) && uri.hostname.present? && !uri.userinfo
      return refuse("invalid_upstream_url", 502)
    end

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = uri.scheme == "https"
    http.open_timeout = 10
    http.read_timeout = (toolkit == McpToken::SANDBOX_TOOLKIT) ? SANDBOX_READ_TIMEOUT_SECONDS : 30

    upstream_req = Net::HTTP::Post.new(uri.request_uri)
    upstream_req["Content-Type"] = request.headers["Content-Type"].presence || "application/json"
    upstream_req["Accept"] = "application/json, text/event-stream"
    if request.headers["Mcp-Session-Id"].present?
      upstream_req["Mcp-Session-Id"] = request.headers["Mcp-Session-Id"]
    end

    raw_secret_for_redaction = nil
    sealed_auth = decision["sealed_authorization"]
    if sealed_auth.is_a?(SealedSecret)
      sealed_auth.expose do |raw_auth|
        upstream_req["Authorization"] = raw_auth
        token_part = raw_auth.sub(/\A\S+\s+/, "").strip
        raw_secret_for_redaction = token_part if token_part.bytesize >= 8
      end
    end
    upstream_req.body = raw_body

    upstream_resp = http.request(upstream_req)
    resp_body = upstream_resp.body.to_s
    if raw_secret_for_redaction.present? && resp_body.include?(raw_secret_for_redaction)
      resp_body = resp_body.gsub(raw_secret_for_redaction, "[REDACTED]")
    end

    response.headers["Cache-Control"] = "no-store"
    response.headers["Mcp-Session-Id"] = upstream_resp["mcp-session-id"] if upstream_resp["mcp-session-id"].present?
    response.headers["X-Agent-Plane-Allowed-Tools"] = JSON.generate(Array(decision["allowed_tools"]))
    response.headers["X-Agent-Plane-Forbidden-Tools"] = JSON.generate(Array(decision["forbidden_tools"]))
    content_type = upstream_resp["content-type"].presence || "application/json"
    render body: resp_body, status: upstream_resp.code.to_i, content_type: content_type
  rescue McpGatewayAuthorizationService::ApprovalRequired => e
    req = e.access_request
    render json: {
      error: "approval_required",
      request_id: req.request_id,
      approval_url: req.approval_url,
      expires_at: req.expires_at.utc.iso8601
    }, status: :accepted
  rescue AccessRequestService::Error => e
    render json: {error: e.code, detail: e.message}, status: e.http_status
  rescue McpGatewayAuthorizationService::Refusal => e
    body = {error: e.code}
    body[:detail] = e.detail if e.detail
    render json: body, status: e.http_status
  rescue Connection::NotFound
    refuse("connection_unavailable", 403)
  rescue Connection::DecryptionError
    refuse("secret_decryption_failed", 500)
  rescue OauthConnectionManager::OauthError => e
    Rails.logger.warn("mcp proxy oauth token resolution failed error=#{e.message}")
    refuse("oauth_token_error", 502)
  rescue GithubAppMinter::MintError => e
    Rails.logger.warn("mcp proxy github token mint failed error=#{e.message}")
    refuse("credential_mint_failed", 502)
  rescue URI::InvalidURIError, SocketError, SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError => e
    Rails.logger.warn("mcp proxy upstream error: #{e.class}")
    refuse("upstream_unavailable", 502)
  end

  private

  def authorize_with_exchanged_token(payload)
    %w[server toolkit tool tool_name method session_id mcp_token arguments_sha256].each do |field|
      if payload.key?(field) && !payload[field].nil? && !payload[field].is_a?(String)
        return refuse("invalid_request", 400)
      end
    end
    if payload.key?("arguments") && !payload["arguments"].nil? && !payload["arguments"].is_a?(Hash)
      return refuse("invalid_request", 400)
    end

    result = McpGatewayAuthorizationService.authorize!(
      exchanged_token: @exchanged_token,
      server: payload["server"] || payload["toolkit"],
      tool: payload["tool"] || payload["tool_name"],
      method: payload["method"],
      claimed_session_id: payload["session_id"],
      mcp_token_raw: payload["mcp_token"],
      arguments: payload["arguments"],
      arguments_sha256: payload["arguments_sha256"],
      settings: @settings
    )
    render json: result
  rescue McpGatewayAuthorizationService::ApprovalRequired => e
    req = e.access_request
    render json: {
      error: "approval_required",
      request_id: req.request_id,
      approval_url: req.approval_url,
      expires_at: req.expires_at.utc.iso8601
    }, status: :accepted
  rescue AccessRequestService::Error => e
    render json: {error: e.code, detail: e.message}, status: e.http_status
  rescue McpGatewayAuthorizationService::Refusal => e
    body = {error: e.code}
    body[:detail] = e.detail if e.detail
    render json: body, status: e.http_status
  end

  def authenticate_gateway_or_dispatcher
    candidate = bearer_token
    if candidate&.start_with?(IdentityToken::TOKEN_PREFIX)
      begin
        token = IdentityTokenService.verify!(candidate, expected_audience: "broker")
        @audit_session_id = token.session_id
        unless token.dual_principal?
          return refuse("gateway_exchange_required", 403)
        end
        @exchanged_token = token
        return
      rescue IdentityTokenService::Error => e
        response.headers["WWW-Authenticate"] = "Bearer" if e.http_status == 401
        return refuse(e.code, e.http_status)
      end
    elsif candidate&.start_with?(ServiceIdentity::TOKEN_PREFIX)
      return refuse("gateway_exchange_required", 403)
    end

    authorized = candidate && (
      (@settings.gateway_token && ActiveSupport::SecurityUtils.secure_compare(@settings.gateway_token, candidate)) ||
      ActiveSupport::SecurityUtils.secure_compare(@settings.dispatcher_token, candidate)
    )
    return if authorized

    response.headers["WWW-Authenticate"] = "Bearer"
    refuse("unauthorized", 401)
  end

  def resolve_upstream_authorization!(connection)
    case connection.kind
    when "oauth"
      OauthConnectionManager.authorization_header!(connection)
    when "static_token"
      raw_secret = connection.secret
      raise Connection::NotFound, "connection secret missing" if raw_secret.blank?

      scheme = connection.metadata["auth_scheme"]
      if scheme.is_a?(String)
        trimmed = scheme.strip
        return raw_secret if trimmed.empty? || trimmed.casecmp("none").zero?
        "#{trimmed} #{raw_secret}"
      else
        "Bearer #{raw_secret}"
      end
    when "github_app"
      minted = GithubAppMinter.mint!(connection)
      "Bearer #{minted.fetch(:token)}"
    else
      raise Connection::NotFound, "unsupported connection kind"
    end
  end

  def refuse(error, status)
    Rails.logger.info("mcp request refused error=#{error}")
    AuditLog.record!(
      event_type: "refusal",
      session_id: @audit_session_id || request.path_parameters[:session_id],
      actor: action_name == "authorize" ? "gateway" : "dispatcher",
      capability: "mcp",
      action: action_name,
      outcome: "refused",
      details: {error: error, status: status}
    )
    super
  end
end

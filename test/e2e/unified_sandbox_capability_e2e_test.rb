# frozen_string_literal: true

require "minitest/autorun"
require "fileutils"
require "json"
require "net/http"
require "open3"
require "openssl"
require "securerandom"
require "socket"
require "tmpdir"
require "uri"

class UnifiedSandboxCapabilityE2ETest < Minitest::Test
  ROOT = File.expand_path("../..", __dir__)

  EXPECTED_TOOLS = %w[
    create_sandbox
    list_sandboxes
    cancel_sandbox
    exec
    read_file
    write_file
    wait_sandbox
    sandbox_logs
    read_sandbox_artifact
  ].freeze

  def self.mcp_binary
    @mcp_binary ||= begin
      bin = File.join(Dir.tmpdir, "ap-gateway-unified-e2e-#{Process.pid}")
      ok = system("go", "build", "-o", bin, "./cmd/ap-gateway", chdir: File.join(ROOT, "gateways"))
      raise "failed to build ap-gateway binary" unless ok
      at_exit { FileUtils.rm_f(bin) }
      bin
    end
  end

  def setup
    @tmpdir = Dir.mktmpdir("ap-unified-sandbox-e2e-", "/tmp")
    File.chmod(0o700, @tmpdir)
    @pids = []

    @repo = "acme/backend"
    @compartment = "acme"
    @host_id = SecureRandom.uuid
    @audience = SecureRandom.uuid

    @dispatcher_token = SecureRandom.hex(32)
    @broker_token = SecureRandom.hex(32)
    @provisioner_token = SecureRandom.hex(32)
    @gateway_token = SecureRandom.hex(32)
    @capability_secret = SecureRandom.hex(32)
    @broker_enc_key = SecureRandom.hex(32)

    @operator_key = OpenSSL::PKey.generate_key("ED25519")
    @signing_key = OpenSSL::PKey.generate_key("ED25519")

    @operator_pub_path = write_private("operator.pem", @operator_key.public_to_pem)
    @signing_priv_path = write_private("signing.pem", @signing_key.private_to_pem)
    @signing_pub_path = write_private("broker.pem", @signing_key.public_to_pem)
    @host_key_path = write_private("host.key", SecureRandom.hex(32))

    @provisioner_port = reserve_free_port
    @provisioner_url = "http://127.0.0.1:#{@provisioner_port}"
    @broker_sock = File.join(@tmpdir, "broker.sock")
    @mcp_sock = File.join(@tmpdir, "mcp.sock")
    @provisioner_data_dir = File.join(@tmpdir, "provisioner-data")
    @broker_db_path = File.join(@tmpdir, "broker-data", "broker.sqlite3")

    start_rails_service!("apps/provisioner", "tcp://127.0.0.1:#{@provisioner_port}", {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "PROVISIONER_DATA_DIR" => @provisioner_data_dir,
      "PROVISIONER_RUNTIME_ID" => @host_id,
      "PROVISIONER_BROKER_TOKEN" => @broker_token,
      "PROVISIONER_TOKEN" => @broker_token,
      "PROVISIONER_SANDBOX_CAPABILITY_SECRET" => @capability_secret,
      "PROVISIONER_RUNTIME_TOKEN" => @provisioner_token,
      "PROVISIONER_LEASE_PUBLIC_KEY_FILE" => @signing_pub_path,
      "PROVISIONER_RUNTIME_SOCKET" => File.join(@tmpdir, "unused-runtime.sock")
    }, health_check: -> { tcp_health(@provisioner_port) })

    start_rails_service!("apps/broker", "unix://#{@broker_sock}", {
      "RAILS_ENV" => "production",
      "SECRET_KEY_BASE" => SecureRandom.hex(32),
      "BROKER_DB_PATH" => @broker_db_path,
      "BROKER_ENCRYPTION_KEY" => @broker_enc_key,
      "BROKER_ID" => @audience,
      "BROKER_PROJECT" => @repo,
      "BROKER_COMPARTMENT" => @compartment,
      "BROKER_REPOSITORY" => @repo,
      "BROKER_POLICY_REVISION" => SecureRandom.hex(8),
      "BROKER_PI_MODEL" => "test-model",
      "BROKER_PI_UPSTREAM_URL" => "https://api.example.test/v1/chat/completions",
      "BROKER_PI_UPSTREAM_MODEL" => "test-model",
      "BROKER_OPERATOR_PUBLIC_KEY_FILE" => @operator_pub_path,
      "BROKER_LEASE_PRIVATE_KEY_FILE" => @signing_priv_path,
      "BROKER_HOST_KEY_FILE" => @host_key_path,
      "BROKER_DISPATCHER_TOKEN" => @dispatcher_token,
      "BROKER_PROVISIONER_TOKEN" => @broker_token,
      "BROKER_GATEWAY_TOKEN" => @gateway_token,
      "BROKER_SANDBOX_CAPABILITY_SECRET" => @capability_secret,
      "BROKER_SANDBOX_MCP_URL" => "#{@provisioner_url}/mcp/sandbox",
      "BROKER_PROVISIONER_URL" => @provisioner_url,
      "BROKER_SESSION_REQUEST_LIMIT" => "100",
      "BROKER_RUNTIME_ID" => @host_id,
      "BROKER_MAX_CPUS" => "4",
      "BROKER_MAX_MEMORY_MIB" => "4096",
      "BROKER_MAX_LEASE_SECONDS" => "600"
    }, health_check: -> { unix_health(@broker_sock) })

    start_mcp_gateway!
  end

  def teardown
    @pids.each { |pid| Process.kill("TERM", pid) rescue nil }
    @pids.each { |pid| Process.waitpid(pid) rescue nil }
    FileUtils.rm_rf(@tmpdir) if @tmpdir && Dir.exist?(@tmpdir)
  end

  def test_unified_sandbox_capability_end_to_end_across_broker_gateway_and_provisioner
    session_a = "sess-a-#{SecureRandom.hex(6)}"
    session_b = "sess-b-#{SecureRandom.hex(6)}"

    token_a = issue_sandbox_token!(session_a)
    token_b = issue_sandbox_token!(session_b)

    init_res = mcp_rpc(token_a, "initialize", {})
    assert_equal "agent-plane-sandbox", init_res.dig("result", "serverInfo", "name")

    list_res = mcp_rpc(token_a, "tools/list", {})
    tool_names = list_res.dig("result", "tools").map { |t| t["name"] }
    EXPECTED_TOOLS.each do |tool|
      assert_includes tool_names, tool, "missing unified sandbox tool #{tool} in tools/list"
    end

    default_sb = mcp_tool_call(token_a, "create_sandbox", { "name" => "default-ws", "mode" => "interactive" })
    default_id = default_sb["sandbox_id"]
    assert_equal "running", default_sb["status"]
    assert_equal true, default_sb["is_default"]

    write_res = mcp_tool_call(token_a, "write_file", {
      "path" => "notes/scratch.txt",
      "content" => "UNCOMMITTED_CANARY_153\n"
    })
    assert_operator write_res["bytes_written"], :>, 0

    read_res = mcp_tool_call(token_a, "read_file", { "path" => "notes/scratch.txt" })
    assert_equal "UNCOMMITTED_CANARY_153\n", read_res["content"]

    exec_res = mcp_tool_call(token_a, "exec", { "command" => "cat notes/scratch.txt" })
    assert_equal 0, exec_res["exit_code"]
    assert_includes exec_res["stdout"], "UNCOMMITTED_CANARY_153"

    child_pass = mcp_tool_call(token_a, "create_sandbox", {
      "name" => "handoff-pass",
      "command" => "mkdir -p tmp && cat notes/scratch.txt > tmp/report.txt && echo MUTATED > notes/scratch.txt",
      "artifacts" => ["tmp/report.txt"],
      "wait_seconds" => 15
    })
    assert_equal "finished", child_pass["status"], "expected child_pass finished, got #{child_pass.inspect}"
    assert_equal 0, child_pass["exit_code"]
    assert_equal ["tmp/report.txt"], child_pass["artifacts"].map { |a| a["path"] }

    parent_after = mcp_tool_call(token_a, "read_file", { "path" => "notes/scratch.txt" })
    assert_equal "UNCOMMITTED_CANARY_153\n", parent_after["content"]

    art_pass = mcp_tool_call(token_a, "read_sandbox_artifact", {
      "sandbox_id" => child_pass["sandbox_id"],
      "path" => "tmp/report.txt"
    })
    assert_equal true, art_pass["untrusted"]
    assert_equal "UNCOMMITTED_CANARY_153\n", art_pass["content"]
    assert_match(/\A[0-9a-f]{64}\z/, art_pass["sha256"])

    child_fail = mcp_tool_call(token_a, "create_sandbox", {
      "name" => "handoff-fail",
      "command" => "mkdir -p tmp && echo BOOM_TRACE > tmp/failure.log && exit 7",
      "artifacts" => ["tmp/failure.log"],
      "wait_seconds" => 15
    })
    assert_equal "failed", child_fail["status"]
    assert_equal 7, child_fail["exit_code"]
    art_fail = mcp_tool_call(token_a, "read_sandbox_artifact", {
      "sandbox_id" => child_fail["sandbox_id"],
      "path" => "tmp/failure.log"
    })
    assert_equal "BOOM_TRACE\n", art_fail["content"]

    old_run = mcp_tool_call(token_a, "create_sandbox", {
      "name" => "build-1",
      "supersede_key" => "ci-build",
      "command" => "sleep 20"
    })
    new_run = mcp_tool_call(token_a, "create_sandbox", {
      "name" => "build-2",
      "supersede_key" => "ci-build",
      "command" => "echo BOOTING && sleep 0.2 && echo SERVER_READY_42 && sleep 0.2 && echo DONE"
    })
    list_a = mcp_tool_call(token_a, "list_sandboxes", {})
    old_entry = list_a["sandboxes"].find { |s| s["sandbox_id"] == old_run["sandbox_id"] }
    assert_equal "cancelled", old_entry&.dig("status"), "expected supersede_key to cancel older sandbox, got #{old_entry.inspect}"

    logs_res = mcp_tool_call(token_a, "sandbox_logs", {
      "sandbox_id" => new_run["sandbox_id"],
      "until" => "SERVER_READY_42",
      "timeout_seconds" => 10
    })
    assert_equal true, logs_res["matched"]
    assert_includes logs_res["output"], "SERVER_READY_42"

    wait_res = mcp_tool_call(token_a, "wait_sandbox", {
      "sandbox_ids" => [new_run["sandbox_id"]],
      "timeout_seconds" => 10
    })
    assert_equal "finished", wait_res["sandboxes"].first["status"]

    list_b = mcp_tool_call(token_b, "list_sandboxes", {})
    assert_empty list_b["sandboxes"]

    art_b_rpc = mcp_rpc(token_b, "tools/call", {
      "name" => "read_sandbox_artifact",
      "arguments" => { "sandbox_id" => child_pass["sandbox_id"], "path" => "tmp/report.txt" }
    })
    assert_equal true, art_b_rpc.dig("result", "isError")

    st, child_lease = broker_json("POST", "/v1/sandboxes/child", {
      session_id: session_a,
      sandbox_id: default_id,
      compartment: @compartment,
      project: @repo,
      repository: @repo,
      cpus: 1,
      memory_mib: 512
    }, token: @broker_token)
    assert_equal 201, st, "child lease failed: #{child_lease.inspect}"

    st, conn = broker_json("POST", "/v1/connections", {
      name: "github",
      kind: "static_token",
      service: "github",
      compartment: @compartment,
      secret: "e2e-dummy-github-token-#{SecureRandom.hex(8)}",
      metadata: { repositories: [@repo] }
    }, token: @dispatcher_token)
    assert_equal 201, st, "connection create failed: #{conn.inspect}"

    st, stand_in = broker_json("POST", "/v1/stand_ins", {
      sandbox_id: default_id,
      compartment: @compartment,
      env_var: "GITHUB_TOKEN",
      connection_name: "github",
      repository: @repo
    }, token: @dispatcher_token)
    assert_equal 201, st, "stand_in issue failed: #{stand_in.inspect}"

    st, rev = broker_json("POST", "/v1/sessions/#{session_a}/revoke", {}, token: @dispatcher_token)
    assert_equal 200, st, "session revoke failed: #{rev.inspect}"
    assert_operator rev["revoked_mcp_tokens"], :>=, 1
    assert_operator rev["revoked_stand_ins"], :>=, 1
    assert_includes rev["cancelled_sandbox_ids"], default_id

    status_after, _body = unix_http(
      @mcp_sock,
      "POST",
      "/mcp/sandbox",
      JSON.generate({ jsonrpc: "2.0", id: 999, method: "tools/list", params: {} }),
      "Authorization" => "Bearer #{token_a}"
    )
    assert_includes [401, 403], status_after, "expected revoked session MCP token to be rejected, got #{status_after}"

    scratch_repo = File.join(@provisioner_data_dir, "scratch_git", "#{session_a}.git")
    refute Dir.exist?(scratch_repo), "expected scratch git store #{scratch_repo} to be cleaned up on session revoke"
  end

  def test_sandbox_exec_through_mcp_gateway_can_run_longer_than_thirty_seconds
    token = issue_sandbox_token!("sess-slow-#{SecureRandom.hex(6)}")
    mcp_tool_call(token, "create_sandbox", { "mode" => "interactive" })

    result = mcp_tool_call(token, "exec", {
      "command" => "sleep 32; echo done; exit 3",
      "timeout_seconds" => 60
    })

    assert_equal 3, result["exit_code"], result.inspect
    assert_equal "done\n", result["stdout"]
  end

  private

  def issue_sandbox_token!(session_id)
    st, body = broker_json("POST", "/v1/mcp/tokens", {
      session_id: session_id,
      compartment: @compartment,
      toolkit: "sandbox",
      sandbox_grant: {
        project: @repo,
        repository: @repo,
        compartment: @compartment,
        max_cpus: 2,
        max_memory_mib: 4096,
        max_concurrent: 3,
        allowed_features: ["linux"]
      }
    }, token: @dispatcher_token)
    unless st == 201
      log = File.exist?(File.join(@tmpdir, "broker.log")) ? File.read(File.join(@tmpdir, "broker.log")) : ""
      flunk "failed to issue sandbox MCP token (#{st}): #{body.inspect}\n--- broker.log ---\n#{log.lines.last(30).join}"
    end
    body["token"]
  end

  def mcp_rpc(mcp_token, method, params)
    st, body = unix_http(
      @mcp_sock,
      "POST",
      "/mcp/sandbox",
      JSON.generate({ jsonrpc: "2.0", id: rand(1..99_999), method: method, params: params }),
      "Authorization" => "Bearer #{mcp_token}"
    )
    assert_equal 200, st, "MCP #{method} failed (#{st}): #{body}"
    JSON.parse(body)
  end

  def mcp_tool_call(mcp_token, name, arguments)
    res = mcp_rpc(mcp_token, "tools/call", { "name" => name, "arguments" => arguments })
    refute_equal true, res.dig("result", "isError"), "MCP tool #{name} returned error: #{res.inspect}"
    res.dig("result", "structuredContent") || JSON.parse(res.dig("result", "content", 0, "text"))
  end

  def broker_json(method, path, payload, token:)
    st, body = unix_http(
      @broker_sock,
      method,
      path,
      payload ? JSON.generate(payload) : nil,
      "Authorization" => "Bearer #{token}"
    )
    [st, body.empty? ? {} : JSON.parse(body)]
  end

  def write_private(name, content)
    path = File.join(@tmpdir, name)
    File.write(path, content)
    File.chmod(0o600, path)
    path
  end

  def reserve_free_port
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    server.close
    port
  end

  def start_rails_service!(rel_dir, bind_spec, env, health_check:)
    app_dir = File.join(ROOT, rel_dir)
    migrate_env = env.merge("RAILS_ENV" => "production")
    out, st = Bundler.with_unbundled_env do
      Open3.capture2e(migrate_env, "bundle", "exec", "bin/rails", "db:migrate", chdir: app_dir)
    end
    raise "migrate failed for #{rel_dir}:\n#{out}" unless st.success?

    log_path = File.join(@tmpdir, "#{File.basename(rel_dir)}.log")
    pid = Bundler.with_unbundled_env do
      spawn(
        env,
        "bundle", "exec", "puma", "-b", bind_spec, "-t", "4:8", "-w", "0",
        chdir: app_dir,
        out: log_path,
        err: log_path
      )
    end
    @pids << pid

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 20.0
    loop do
      break if health_check.call
      if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
        log = File.exist?(log_path) ? File.read(log_path) : "(no log)"
        raise "#{rel_dir} failed to become healthy:\n#{log}"
      end
      sleep 0.1
    end
  end

  def start_mcp_gateway!
    st, svc = broker_json("POST", "/v1/services", {
      service_id: "mcp-gateway",
      service_kind: "mcp-gateway",
      compartment: @compartment,
      allowed_audiences: ["broker"]
    }, token: @dispatcher_token)
    raise "failed to register mcp-gateway service identity: #{st} #{svc.inspect}" unless st == 201

    @mcp_service_token = svc.fetch("token")
    log_path = File.join(@tmpdir, "mcp-gateway.log")
    pid = spawn(
      {
        "MCP_LISTEN_ADDR" => "unix://#{@mcp_sock}",
        "MCP_BROKER_URL" => "unix://#{@broker_sock}",
        "MCP_BROKER_TOKEN" => @mcp_service_token
      },
      self.class.mcp_binary,
      "mcp",
      out: log_path,
      err: log_path
    )
    @pids << pid

    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 15.0
    loop do
      break if unix_health(@mcp_sock)
      if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
        log = File.exist?(log_path) ? File.read(log_path) : "(no log)"
        raise "mcp-gateway failed to become healthy:\n#{log}"
      end
      sleep 0.1
    end
  end

  def unix_health(sock)
    return false unless File.socket?(sock)
    st, = unix_http(sock, "GET", "/health")
    st == 200
  rescue StandardError
    false
  end

  def tcp_health(port)
    res = Net::HTTP.get_response(URI("http://127.0.0.1:#{port}/health"))
    res.code.to_i == 200
  rescue StandardError
    false
  end

  def unix_http(sock_path, method, path, body = nil, headers = {})
    UNIXSocket.open(sock_path) do |sock|
      req = +"#{method} #{path} HTTP/1.1\r\n"
      req << "Host: localhost\r\n"
      req << "Connection: close\r\n"
      headers.each { |k, v| req << "#{k}: #{v}\r\n" }
      if body
        req << "Content-Type: application/json\r\n"
        req << "Content-Length: #{body.bytesize}\r\n"
      end
      req << "\r\n"
      req << body if body
      sock.write(req)

      raw = sock.read
      head, resp_body = raw.split("\r\n\r\n", 2)
      status = head.lines.first.split(" ")[1].to_i
      if head =~ /Transfer-Encoding:\s*chunked/i
        resp_body = decode_chunked(resp_body.to_s)
      end
      [status, resp_body.to_s]
    end
  end

  def decode_chunked(raw)
    out = +""
    idx = 0
    while idx < raw.bytesize
      crlf = raw.index("\r\n", idx)
      break unless crlf
      len = raw[idx...crlf].to_i(16)
      break if len == 0
      idx = crlf + 2
      out << raw.byteslice(idx, len)
      idx += len + 2
    end
    out
  end
end

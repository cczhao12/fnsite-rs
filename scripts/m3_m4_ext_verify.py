import json, os, signal, socket, ssl, struct, base64, hashlib, threading, time, subprocess, sys, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIN = "/tmp/fnsite-rs-dev/work/target/x86_64-unknown-linux-musl/release/fnsite"
DATA = "/tmp/fnsite-ext-data"
subprocess.run(["rm", "-rf", DATA], check=True)
os.makedirs(DATA, exist_ok=True)

# ---- Cloudflare mock server ----
cf_records = [{"id":"rec_keep", "type":"TXT", "name":"_acme-challenge.example.com", "content":"keep-me-other-token"}]
cf_calls = []
cf_lock = threading.Lock()
class CFHandler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type","application/json"); self.send_header("Content-Length",str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        from urllib.parse import urlparse, parse_qs
        u = urlparse(self.path); q = parse_qs(u.query)
        cf_calls.append(("GET", u.path, u.query))
        if u.path == "/client/v4/zones":
            name = q.get("name",[""])[0]
            return self._send(200, {"success": True, "result": ([{"id":"z123","name":"example.com"}] if name=="example.com" else [])})
        if u.path == "/client/v4/zones/z123/dns_records":
            with cf_lock:
                want_name = q.get("name", [None])[0]
                res = [r for r in cf_records if (want_name is None or r["name"] == want_name)]
            return self._send(200, {"success": True, "result": res})
        return self._send(404, {"success": False, "errors": [{"message":"not found"}]})
    def do_POST(self):
        length = int(self.headers.get("Content-Length","0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        cf_calls.append(("POST", self.path, body))
        with cf_lock:
            rid = f"rec_{len(cf_records)+1}_{int(time.time()*1000)%100000}"
            rec = dict(id=rid, type=body.get("type"), name=body.get("name"), content=body.get("content"))
            cf_records.append(rec)
        return self._send(200, {"success": True, "result": rec})
    def do_DELETE(self):
        cf_calls.append(("DELETE", self.path, None))
        rid = self.path.rsplit("/",1)[-1]
        with cf_lock:
            cf_records[:] = [r for r in cf_records if r["id"] != rid]
        return self._send(200, {"success": True, "result": {"id": rid}})

cf_httpd = ThreadingHTTPServer(("127.0.0.1", 19880), CFHandler)
threading.Thread(target=cf_httpd.serve_forever, daemon=True).start()

# ---- Upstream HTTP servers U1 / U2 ----
def make_http_up(port, tag):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            b = tag.encode()
            self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
        do_POST = do_GET
    s = ThreadingHTTPServer(("127.0.0.1", port), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s
u1 = make_http_up(19401, "U1"); u2 = make_http_up(19402, "U2")

# ---- Plain HTTP upstream that also speaks WebSocket ----
ws_ready = threading.Event()
def ws_upstream():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 19403)); s.listen(8)
    ws_ready.set()
    while True:
        try: conn, _ = s.accept()
        except OSError: break
        threading.Thread(target=handle_ws_conn, args=(conn,), daemon=True).start()
def read_headers(c):
    b = b""
    while b"\r\n\r\n" not in b:
        chunk = c.recv(1)
        if not chunk: return b""
        b += chunk
        if len(b) > 32768: return b
    return b
def handle_ws_conn(c):
    try:
        hdr = read_headers(c)
        key = ""
        for ln in hdr.decode().split("\r\n"):
            if ln.lower().startswith("sec-websocket-key:"): key = ln.split(":",1)[1].strip()
        acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        c.sendall((f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n").encode())
        while True:
            h = c.recv(2)
            if len(h) < 2: break
            fin_op = h[0]; ln = h[1] & 0x7f
            maskbit = h[1] & 0x80
            if ln == 126: ln = struct.unpack(">H", recv_exact(c,2))[0]
            elif ln == 127: ln = struct.unpack(">Q", recv_exact(c,8))[0]
            mask = recv_exact(c,4) if maskbit else b""
            payload = recv_exact(c, ln)
            if mask: payload = bytes(b ^ mask[i%4] for i,b in enumerate(payload))
            if (fin_op & 0x0f) == 8:
                c.sendall(b"\x88\x02\x03\xe8"); break
            out_hdr = bytes([0x81 if (fin_op & 0x0f)==1 else 0x82]) + (bytes([len(payload)]) if len(payload)<126 else bytes([126])+struct.pack(">H",len(payload)))
            c.sendall(out_hdr + payload)
    except Exception:
        pass
    finally:
        try: c.close()
        except: pass
def recv_exact(c, n):
    out = b""
    while len(out) < n:
        b = c.recv(n - len(out))
        if not b: break
        out += b
    return out
threading.Thread(target=ws_upstream, daemon=True).start()
ws_ready.wait(3)

procs = []
def cleanup(*a):
    for p in procs:
        try: p.kill()
        except: pass
signal.signal(signal.SIGTERM, cleanup)
try:
    env_core = dict(os.environ, FNSITE_DEV="1", FNSITE_CORE_ADDR="127.0.0.1:19788")
    pc = subprocess.Popen([BIN, "core", "--data", DATA], env=env_core, stdout=open(DATA+"/core.log","w"), stderr=subprocess.STDOUT)
    procs.append(pc); time.sleep(1.5)
    env_adm = dict(env_core, FNSITE_DNS_API_BASE_CLOUDFLARE="http://127.0.0.1:19880/client/v4", FNSITE_DNS_PROP_TIMEOUT="4", FNSITE_DNS_RESOLVERS="127.0.0.1")
    pa = subprocess.Popen([BIN, "admin", "--data", DATA, "--addr", "127.0.0.1:19787"], env=env_adm, stdout=open(DATA+"/admin.log","w"), stderr=subprocess.STDOUT)
    procs.append(pa)
    base = "http://127.0.0.1:19787/api/v1"
    for _ in range(30):
        try:
            urllib.request.urlopen(base+"/ping", timeout=2).read(); break
        except Exception: time.sleep(0.3)
    def req(method, path, body=None, base_url=base, token=None, raw=False):
        data = json.dumps(body).encode() if body is not None and not isinstance(body, (bytes,bytearray)) else body
        r = urllib.request.Request(base_url+path, data=data, method=method)
        r.add_header("Content-Type", "application/json")
        if token: r.add_header("Authorization", "Bearer "+token)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                b = resp.read()
                return resp.status, (b if raw else (json.loads(b) if b else {}))
        except urllib.error.HTTPError as e:
            b = e.read()
            if raw: return e.code, b
            try: return e.code, json.loads(b)
            except: return e.code, {"error": b.decode(errors="replace")}

    # 1. CF credential create + masked + test write/precise cleanup
    code, cred = req("POST", "/credentials", {"name":"cf-main","provider":"cloudflare","fields":{"api_token":"cf-super-secret-token-123456"}})
    assert code == 200, ("cred_create", code, cred)
    cid = cred["id"]
    _, lst = req("GET", "/credentials")
    assert "cf-super-secret-token-123456" not in json.dumps(lst), lst
    code, tres = req("POST", f"/credentials/{cid}/test", {"domain":"example.com"})
    print("CF_CALLS_SO_FAR", cf_calls)
    assert code == 200 and tres["ok"] is True, ("cred_test", code, tres)
    assert sum(1 for r in cf_records if r["name"] == "_fnsite-selftest.example.com") == 0, cf_records
    assert sum(1 for r in cf_records if r["content"] == "keep-me-other-token") == 1, "其它 token 的 TXT 不得被误删"
    print("PASS 1: Cloudflare 凭据加密存取/脱敏 + test 写后精确清理（保留同 FQDN 其它 token 的 TXT）")

    # 2. selfsigned cert & sites
    code, sc = req("POST", "/certificates/selfsigned", {"name":"ext","names":["lb.test.local","ws.test.local","nows.test.local","path.test.local","acl.test.local"]})
    assert code == 200, sc
    sites = [
        {"name":"lb","host":"lb.test.local","port":19601,"enabled":True,"upstreams":[{"url":"http://127.0.0.1:19401","weight":1},{"url":"http://127.0.0.1:19402","weight":1}],"lb":"round_robin","body_limit_mb":1,"client_ip_header":"x-real-ip","tls":{"mode":"auto"}},
        {"name":"ws","host":"ws.test.local","port":19602,"enabled":True,"upstreams":[{"url":"http://127.0.0.1:19403","weight":1}],"ws":"auto","tls":{"mode":"auto"}},
        {"name":"nows","host":"nows.test.local","port":19603,"enabled":True,"upstreams":[{"url":"http://127.0.0.1:19401","weight":1}],"ws":"off","tls":{"mode":"auto"}},
        {"name":"path","host":"path.test.local","port":19604,"enabled":True,"upstreams":[{"url":"http://127.0.0.1:19401","weight":1}],"routes":[{"path":"/api/*","upstreams":[{"url":"http://127.0.0.1:19402","weight":1}]}],"tls":{"mode":"auto"}},
        {"name":"acl","host":"acl.test.local","port":19605,"enabled":True,"upstreams":[{"url":"http://127.0.0.1:19401","weight":1}],"acl":{"mode":"deny","cidrs":["127.0.0.0/8"]},"tls":{"mode":"auto"}},
    ]
    ids = {}
    for s in sites:
        code, r = req("POST", "/sites", s)
        assert code == 200, ("site_create", s["host"], code, r)
        ids[s["host"]] = r["site"]["id"]
    time.sleep(1.5)

    # curl via https --resolve with -k (selfsigned CA not in system store)
    def curl_https(host, port, path="/", method="GET", extra=None):
        cmd = ["curl", "--http1.1", "--noproxy", "*", "-sSk", "-o", "-", "-w", "\nHTTP_CODE:%{http_code}", "--resolve", f"{host}:{port}:127.0.0.1", "-X", method]
        if extra: cmd += extra
        cmd.append(f"https://{host}:{port}{path}")
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout
        body, _, code = out.rpartition("\nHTTP_CODE:")
        return int(code), body

    seq = [curl_https("lb.test.local", 19601)[1] for _ in range(4)]
    assert seq == ["U1","U2","U1","U2"], seq
    big = "/tmp/bigbody.bin"; open(big,"wb").write(b"x"*2_000_000)
    c413, _ = curl_https("lb.test.local", 19601, "/", "POST", ["--data-binary", "@"+big, "-H", "Content-Type: application/octet-stream"])
    assert c413 == 413, c413
    print("PASS 2: 多上游加权/轮询 LB（U1/U2 交替）与请求体 1MB 上限返回 413")

    # path routing
    assert curl_https("path.test.local", 19604, "/api/hello")[1] == "U2"
    assert curl_https("path.test.local", 19604, "/other")[1] == "U1"
    print("PASS 3: 路径前缀分流（/api/* -> U2，其余 -> U1）")

    # ACL deny then allow
    assert curl_https("acl.test.local", 19605)[0] == 403
    code, _ = req("PUT", f"/sites/{ids['acl.test.local']}", {**[s for s in sites if s['host']=='acl.test.local'][0], "acl":{"mode":"allow","cidrs":["127.0.0.0/8"]}})
    assert code == 200
    time.sleep(1.0)
    assert curl_https("acl.test.local", 19605)[0] == 200
    print("PASS 4: IP ACL 黑名单拒绝(403) 与 热更新为白名单放行(200)")

    # WS pass-through over TLS and ws:off 400
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    s_tls = ctx.wrap_socket(socket.create_connection(("127.0.0.1", 19602)), server_hostname="ws.test.local")
    key = base64.b64encode(os.urandom(16)).decode()
    s_tls.sendall((f"GET /chat HTTP/1.1\r\nHost: ws.test.local:19602\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
    hdr = read_headers(s_tls)
    assert b"101" in hdr.split(b"\r\n")[0], hdr
    msg = b"hello-ws-through-rustls"
    mask = b"\x12\x34\x56\x78"
    masked = bytes(b ^ mask[i%4] for i,b in enumerate(msg))
    s_tls.sendall(bytes([0x81, 0x80 | len(msg)]) + mask + masked)
    rh = recv_exact(s_tls, 2); rp = recv_exact(s_tls, rh[1] & 0x7f)
    assert rp == msg, (rh, rp)
    s_tls.sendall(bytes([0x88, 0x80 | 2]) + mask + bytes([b ^ mask[i%4] for i,b in enumerate(b"\x03\xe8")]))
    time.sleep(0.5)
    try: s_tls.close()
    except: pass
    time.sleep(1.0)
    _, alog = req("GET", "/logs/access?limit=50")
    assert any(e.get("status") == 101 and "ws.test.local" in str(e.get("host","")) for e in alog.get("entries", [])), alog
    # ws off via curl upgrade headers
    c_off, _ = curl_https("nows.test.local", 19603, "/chat", "GET", ["-H", "Upgrade: websocket", "-H", "Connection: Upgrade", "-H", f"Sec-WebSocket-Key: {key}", "-H", "Sec-WebSocket-Version: 13"])
    assert c_off == 400, c_off
    print("PASS 5: HTTPS WebSocket 透传 echo 双向帧成功 + 连接关闭后记录 status=101 访问日志 + ws:off 返回 400")

    # Agent issue hourly limit (2/hr)
    _, st0 = req("GET", "/state")
    stg = st0["settings"]; stg["agent_api"] = True; stg["agent_port"] = 19889; stg["agent_issue_per_hour"] = 2
    code, sr = req("PUT", "/settings", stg)
    assert code == 200, sr
    time.sleep(0.8)
    _, rot = req("POST", "/agent/rotate")
    tok = rot["token"]
    abase = "http://127.0.0.1:19889/api/v1"
    codes = [req("POST", "/certificates", {"name":"rt","names":[f"rate{i}.example.com"],"credential_id":cid}, base_url=abase, token=tok)[0] for i in range(3)]
    assert codes == [202, 202, 429], codes
    # disable agent and confirm port freed
    stg["agent_api"] = False
    req("PUT", "/settings", stg)
    time.sleep(0.8)
    dead = False
    try:
        urllib.request.urlopen(abase+"/ping", timeout=1)
    except Exception:
        dead = True
    assert dead
    print("PASS 6: agent_issue_per_hour=2 限流（202/202/429）+ 关闭 agent 后端口立即释放")
    print("EXT_VERIFY_ALL_PASS")
finally:
    cleanup()
    cf_httpd.shutdown()

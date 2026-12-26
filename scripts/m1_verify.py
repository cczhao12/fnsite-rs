#!/usr/bin/env python3
"""fnSite Rust M1-R 黑盒验收：在 x86_64 Linux 上对编译出的 musl 二进制执行。"""
import http.client
import json
import os
import re
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.parse
import zipfile

BIN = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.abspath("target/x86_64-unknown-linux-musl/release/fnsite")
WORK = sys.argv[2] if len(sys.argv) > 2 else f"/tmp/fnsite-m1-verify-{os.getpid()}"
DATA = os.path.join(WORK, "data")
APPDEST = os.path.join(WORK, "appdest")
APP_SOCK = os.path.join(APPDEST, "app.sock")
CORE_SOCK = os.path.join(DATA, "core.sock")
BASE = "/app/fnsite/api/v1"

os.makedirs(DATA, exist_ok=True)
os.makedirs(APPDEST, exist_ok=True)
PASS = []
ENV = dict(os.environ)
for k in ("FNSITE_DEV", "FNSITE_CORE_ADDR", "FNSITE_CHILD"):
    ENV.pop(k, None)
ENV.update({"TRIM_APPDEST": APPDEST, "TRIM_APPNAME": "fnsite", "TRIM_PKGVAR": DATA})


def ok(name):
    PASS.append(name)
    print(f"[PASS] {name}", flush=True)


def must(cond, msg):
    if not cond:
        raise AssertionError(msg)


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, timeout=10):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def direct_http(method, path, body=None, headers=None):
    """非 root 直连测试：成功返回 (status, body)；被断开抛异常。"""
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    c = UnixHTTP(APP_SOCK)
    payload = json.dumps(body).encode() if body is not None else None
    try:
        c.request(method, path, body=payload, headers=h)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def root_req(method, path, body=None, admin=True, extra=None):
    hdr = {
        "Content-Type": "application/json",
        "X-Trim-Userid": "1000",
        "X-Trim-Username": "admin" if admin else "bob",
        "X-Trim-Isadmin": "true" if admin else "false",
    }
    if extra:
        hdr.update(extra)
    cmd = ["sudo", "-n", "curl", "--unix-socket", APP_SOCK, "-sS", "-w", "\n%{http_code}",
           "-X", method, f"http://localhost{path}"]
    for k, v in hdr.items():
        cmd += ["-H", f"{k}: {v}"]
    if body is not None:
        raw = body if isinstance(body, (bytes, str)) else json.dumps(body).encode()
        if isinstance(raw, str):
            raw = raw.encode()
        cmd += ["--data-binary", "@-"]
        p = subprocess.run(cmd, input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    else:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    out = p.stdout
    idx = out.rfind(b"\n")
    code = int(out[idx + 1:].strip())
    return code, out[:idx]


def jreq(method, path, body=None, expect=None, admin=True, extra=None):
    if path.startswith("/") and not path.startswith("/app/"):
        path = BASE + path
    code, raw = root_req(method, path, body, admin, extra)
    try:
        j = json.loads(raw.decode() or "null")
    except Exception:
        j = raw.decode(errors="replace")
    if expect is not None:
        must(code == expect, f"{method} {path} 期望 {expect} 实得 {code}，响应 {str(j)[:300]}")
    return code, j


def pgrep(pattern):
    p = subprocess.run(["pgrep", "-f", pattern], stdout=subprocess.PIPE, text=True)
    return [int(x) for x in p.stdout.split() if x.strip()]


def procs():
    pat = "^" + re.escape(BIN) + r" (run|core)( |$)"
    return pgrep(pat)


def run_core_pids():
    out = {}
    for pid in procs():
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as f:
                parts = f.read().split(b"\0")
            if len(parts) > 1 and parts[1] in (b"run", b"core"):
                out[parts[1].decode()] = pid
        except FileNotFoundError:
            pass
    return out


def pid_gone_or_zombie(pid):
    if not os.path.exists(f"/proc/{pid}"):
        return True
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().split()[2] == "Z"
    except FileNotFoundError:
        return True


def mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


# 0. musl 静态 ELF 检查
with open(BIN, "rb") as f:
    must(f.read(4) == b"\x7fELF", "不是 ELF 二进制")
rl = subprocess.run(["readelf", "-l", BIN], stdout=subprocess.PIPE, text=True).stdout
must("INTERP" not in rl, "二进制含 PT_INTERP，不是纯静态 musl ELF")
ldd = subprocess.run(["ldd", BIN], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout
must("not a dynamic executable" in ldd or "statically linked" in ldd, f"ldd 判定非静态：{ldd}")
ok(f"musl 纯静态 ELF（ldd: {ldd.strip()}）")

logf = open(os.path.join(WORK, "run.log"), "wb")
run_p = subprocess.Popen([BIN, "run", "--data", DATA], env=ENV, stdout=logf, stderr=logf, start_new_session=True)
try:
    t0 = time.time()
    while time.time() - t0 < 20:
        if os.path.exists(APP_SOCK) and os.path.exists(CORE_SOCK):
            c, _ = jreq("GET", "/ping")
            if c == 200:
                break
        time.sleep(0.2)
    else:
        raise RuntimeError("run 启动超时，见 run.log")

    # 1. 进程与 socket 权限
    time.sleep(0.3)
    ps = run_core_pids()
    must(set(ps.keys()) == {"run", "core"}, f"进程模型应为 run+core 2 个，实得 {ps}")
    must(run_p.pid == ps["run"], f"run PID {ps['run']} != Popen PID {run_p.pid}")
    with open(f"/proc/{ps['core']}/stat") as f:
        must(int(f.read().split()[3]) == ps["run"], "core 的 PPID 不是 run PID")
    must(mode(CORE_SOCK) == 0o600, f"core.sock 权限 {oct(mode(CORE_SOCK))}")
    must(mode(APP_SOCK) == 0o666, f"app.sock 权限 {oct(mode(APP_SOCK))}")
    ok("run+core 两进程模型与 socket 权限（core.sock 0600 / app.sock 0666）")

    # 2. SO_PEERCRED 非 root 直接拒连 + 网关头校验
    rejected = False
    try:
        st_code, _ = direct_http("GET", BASE + "/ping", headers={"X-Trim-Userid": "1", "X-Trim-Username": "x"})
        rejected = st_code != 200
    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, TimeoutError, http.client.BadStatusLine, socket.timeout, OSError):
        rejected = True
    must(rejected, f"非 root（uid={os.getuid()}）直连 app.sock 未被拒绝")
    # root 但缺 X-Trim 头 -> 403
    code, _ = root_req("GET", BASE + "/state", extra={"X-Trim-Userid": "", "X-Trim-Username": ""})
    must(code == 403, f"root 缺 X-Trim 头应 403，实得 {code}")
    ok("SO_PEERCRED 拒绝普通 uid 直连 app.sock，缺网关 X-Trim 头 403")

    # 3. 非管理员只读 + 自签与 ACME 501
    jreq("GET", "/state", admin=False, expect=200)
    jreq("POST", "/sites", body={}, admin=False, expect=403)
    sc = jreq("POST", "/certificates/selfsigned", body={"name": "本地自签", "names": ["localhost", "*.example.com"]}, expect=200)[1]
    self_id = sc["id"]
    ok("非管理员 GET 200 / 写 403；自签 localhost+泛域证书成功")
    jreq("POST", "/certificates", body={"name": "x", "names": ["a.example.com"], "credential_id": "no"}, expect=501)
    jreq("POST", "/credentials", body={"name": "x", "provider": "cloudflare", "fields": {"api_token": "t"}}, expect=501)
    _, ev = jreq("GET", "/logs/events?action=certificate.selfsigned", expect=200)
    must(len(ev["events"]) >= 1, "缺少 certificate.selfsigned 审计事件")

    # 非管理员导出 403（即使确认名正确）
    code, _ = root_req("GET", f"{BASE}/certificates/{self_id}/export?confirm=" + urllib.parse.quote("本地自签"), admin=False)
    must(code == 403, f"非管理员导出应为 403，实得 {code}")
    ok("非管理员导出私钥被拒绝（403，确认过的收紧项）")

    # 导出二次确认 + zip 内容 + Cache-Control + 审计
    qname = urllib.parse.quote("本地自签")
    jreq("GET", f"{BASE}/certificates/{self_id}/export?confirm=wrong", expect=400)
    zip_path = os.path.join(WORK, "export.zip")
    p = subprocess.run(["sudo", "-n", "curl", "--unix-socket", APP_SOCK, "-sS", "-D", "-", "-o", zip_path,
                        "-H", "X-Trim-Userid: 1000", "-H", "X-Trim-Username: admin", "-H", "X-Trim-Isadmin: true",
                        f"http://localhost{BASE}/certificates/{self_id}/export?confirm={qname}"], stdout=subprocess.PIPE, check=True)
    hdr_txt = p.stdout.decode(errors="replace").lower()
    must("200" in hdr_txt.splitlines()[0] and "cache-control: no-store" in hdr_txt, f"导出响应头异常：{hdr_txt}")
    with zipfile.ZipFile(zip_path) as z:
        must(sorted(z.namelist()) == sorted(["fullchain.pem", "privkey.pem", "README.txt"]), f"zip 文件项不对：{z.namelist()}")
    ev = jreq("GET", "/logs/events?action=certificate.export", expect=200)[1]["events"]
    must(len(ev) >= 1, "缺少 certificate.export 审计")
    root_pem = root_req("GET", BASE + "/selfca.pem")[1].decode()
    must(root_pem.startswith("-----BEGIN CERTIFICATE-----"), "selfca.pem 非 PEM")
    ok("导出 confirm 二次确认、zip 三件套、no-store、审计与根 CA PEM 下载")

    # 4. 导入：openssl RSA(PKCS1/PKCS8) + EC(SEC1/PKCS8)，错钥/加密钥拒绝
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{WORK}/rsa8raw.key", "-out", f"{WORK}/rsa.crt",
                    "-days", "30", "-subj", "/CN=imp.example.com", "-addext", "subjectAltName=DNS:imp.example.com"], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "rsa", "-in", f"{WORK}/rsa8raw.key", "-traditional", "-out", f"{WORK}/rsa.key"], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", f"{WORK}/rsa.key", "-out", f"{WORK}/rsa8.key"], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{WORK}/ec.key", "-out", f"{WORK}/ec.crt",
                    "-days", "30", "-subj", "/CN=ec.example.com", "-addext", "subjectAltName=DNS:ec.example.com"], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "ec", "-in", f"{WORK}/ec.key", "-out", f"{WORK}/ecsec1.key"], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "pkcs8", "-topk8", "-passout", "pass:secret", "-in", f"{WORK}/rsa.key", "-out", f"{WORK}/rsaenc.key"], check=True, stderr=subprocess.DEVNULL)
    for label, crt, key in [("rsa-pkcs1", "rsa.crt", "rsa.key"), ("rsa-pkcs8", "rsa.crt", "rsa8.key"), ("ec-sec1", "ec.crt", "ecsec1.key"), ("ec-pkcs8", "ec.crt", "ec.key")]:
        body = {"name": label, "cert_pem": open(f"{WORK}/{crt}").read(), "key_pem": open(f"{WORK}/{key}").read()}
        jreq("POST", "/certificates/import", body=body, expect=200)
    jreq("POST", "/certificates/import", body={"name": "badpair", "cert_pem": open(f"{WORK}/rsa.crt").read(), "key_pem": open(f"{WORK}/ec.key").read()}, expect=400)
    jreq("POST", "/certificates/import", body={"name": "enc", "cert_pem": open(f"{WORK}/rsa.crt").read(), "key_pem": open(f"{WORK}/rsaenc.key").read()}, expect=400)
    jreq("POST", "/certificates/import", body={"name": "sanmiss", "cert_pem": open(f"{WORK}/rsa.crt").read(), "key_pem": open(f"{WORK}/rsa.key").read(), "names": ["missing.example.com"]}, expect=400)
    must(mode(f"{DATA}/secrets/master.key") == 0o600, "master.key 不是 0600")
    must(mode(f"{DATA}/secrets") == 0o700, "secrets 目录不是 0700")
    ok("openssl RSA/EC 四种 PEM 导入、错钥/加密私钥/缺 SAN 拒绝与密钥权限")

    # 5. 站点严格字段、唯一冲突、by-host upsert、dry_run
    jreq("POST", "/sites", body={"host": "noname.example.com", "port": 18440, "upstreams": [{"url": "http://127.0.0.1:18080"}]}, expect=400)
    jreq("POST", "/sites", body={"name": "s1", "host": "app1.example.com", "port": 18441, "upstreams": [{"url": "http://127.0.0.1:18080"}], "bogus_top": 1}, expect=400)
    st_site = jreq("POST", "/sites", body={"name": "s1", "host": "APP1.example.com", "port": 18441, "upstreams": [{"url": "http://127.0.0.1:18080"}]}, expect=200)[1]["site"]
    # Go handleSiteCreate 响应返回未归一化的局部 site 变量（存盘由 Store.Save 统一 Normalize）
    must(st_site["host"] == "APP1.example.com", f"创建响应应保持原始 host（Go 行为）：{st_site['host']}")
    stored = [x for x in jreq("GET", "/sites", expect=200)[1]["sites"] if x["id"] == st_site["id"]][0]
    must(stored["host"] == "app1.example.com", f"落盘 host 未小写归一：{stored['host']}")
    must(mode(f"{DATA}/state.json") == 0o600, "state.json 非 0600")
    jreq("POST", "/sites", body={"name": "dup", "host": "app1.example.com", "port": 18441, "upstreams": [{"url": "http://127.0.0.1:18080"}]}, expect=400)
    up1 = jreq("PUT", "/sites/by-host/Example.COM", body={"name": "byh", "port": 18442, "upstreams": [{"url": "http://127.0.0.1:8080"}]}, expect=200)[1]
    must(up1["created"] is True, "by-host 首次应 created=true")
    up2 = jreq("PUT", "/sites/by-host/example.com", body={"name": "byh2", "port": 18442, "upstreams": [{"url": "http://127.0.0.1:8080"}]}, expect=200)[1]
    must(up2["created"] is False, "by-host 二次应 created=false")
    cnt_before = len(jreq("GET", "/sites", expect=200)[1]["sites"])
    dr = jreq("POST", "/sites?dry_run=1", body={"name": "dry", "host": "dry.example.com", "port": 18443, "upstreams": [{"url": "http://127.0.0.1:8080"}]}, expect=200)[1]
    must(dr["dry_run"] is True and "config" in dr, "dry_run 响应缺少字段")
    must(len(jreq("GET", "/sites", expect=200)[1]["sites"]) == cnt_before, "dry_run 不应落盘")
    # pinned 引用保护：改 st_site pinned 到 self_id 后删证书 400，删站 200，再删证书 200
    body_p = dict(st_site); body_p["tls"] = {"mode": "pinned", "cert_id": self_id}
    jreq("PUT", f"/sites/{st_site['id']}", body=body_p, expect=200)
    jreq("DELETE", f"/certificates/{self_id}", expect=400)
    jreq("DELETE", f"/sites/{st_site['id']}", expect=200)
    ok("站点字段严格拒绝、host:port 冲突、by-host upsert、dry_run、pinned 证书保护")

    # 6. 热加载 PID 不变、25 次变更 10 快照、core.sock 未知命令、外部注入 discard
    pid0 = run_core_pids()["core"]
    for i in range(25):
        jreq("PUT", "/settings", body={"acme_email": f"u{i}@example.com", "renew_days": 30, "log_keep_days": 14 + (i % 3)}, expect=200)
    assert run_core_pids()["core"] == pid0, "热加载不应重启 core"
    snaps = jreq("GET", "/snapshots", expect=200)[1]["snapshots"]
    must(len(snaps) == 10, f"快照应裁剪到 10 份，实得 {len(snaps)}")
    jreq("POST", f"/snapshots/{snaps[-1]['id']}/restore", expect=200)
    assert run_core_pids()["core"] == pid0, "restore 重载不应重启 core"
    # core.sock 未知命令
    cs = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); cs.settimeout(3); cs.connect(CORE_SOCK)
    cs.sendall(b'{"cmd":"wat"}\n')
    r = b""
    while not r.endswith(b"\n"):
        r += cs.recv(4096)
    cs.close()
    must(json.loads(r.decode())["ok"] is False, f"core 未知命令应 ok:false，实得 {r}")
    # 外部注入（port 为字符串，测试 Slim 窄解码）
    cur = json.load(open(f"{DATA}/state.json"))
    cur["sites"].append({"id": "ext1", "name": "ext", "host": "injected.example.com", "port": "oops", "upstreams": []})
    with open(f"{DATA}/state.json", "w") as f:
        json.dump(cur, f)
    jreq("PUT", "/settings", body={"renew_days": 30, "acme_email": "after@example.com"}, expect=200)
    evs = jreq("GET", "/logs/events?action=state.discard", expect=200)[1]["events"]
    must(any("injected.example.com" in e.get("detail", "") for e in evs), f"缺少 injected.example.com 的 state.discard 审计：{evs}")
    ok("热加载 core PID 不变、25 次变更 10 快照、restore、未知命令、注入抹除 state.discard")

    # 7. 清空日志只截断 + logs.clear 审计
    ev_before = jreq("GET", "/logs/events", expect=200)[1]["events"]
    jreq("POST", "/logs/clear", body={"kind": "events"}, expect=200)
    ev_after = jreq("GET", "/logs/events", expect=200)[1]["events"]
    must(len(ev_after) == 1 and ev_after[0]["action"] == "logs.clear", f"清空后应只剩一条 logs.clear：{ev_after}")
    must(os.path.exists(f"{DATA}/logs/events.jsonl"), "events.jsonl 被删除而非截断")
    ok("日志清空只截断不删文件且写 logs.clear 审计")

    # 8. core 被 kill 自愈且 run PID 不变
    old_core = run_core_pids()["core"]
    os.kill(old_core, signal.SIGKILL)
    t0 = time.time()
    while time.time() - t0 < 15:
        ps = run_core_pids()
        if "core" in ps and ps["core"] != old_core:
            break
        time.sleep(0.3)
    else:
        raise AssertionError("core 被 kill 后 15s 内未自愈重启")
    must(ps["run"] == run_p.pid, "core 重启时 run PID 变了")
    ok(f"core 崩溃自愈（{old_core} -> {ps['core']}）且 run PID 不变")

    # 9. 第二个 run 被 flock 拦截，不新增进程
    p2 = subprocess.run([BIN, "run", "--data", DATA], env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
    must(p2.returncode == 0, f"第二个 run 退出码 {p2.returncode}，期望 0（Go 语义）")
    must("已有实例在运行" in p2.stderr.decode(), f"第二个 run 提示不符：{p2.stderr}")
    time.sleep(0.5)
    must(run_p.pid in procs(), "首个 run 被第二个实例误杀")
    ok("run.lock 单实例拦截第二个 run（提示已有实例、保留首个实例）")

    # 10. kill -9 run 后 core ≤8s 自退
    run_pid = run_p.pid
    core_pid = run_core_pids()["core"]
    os.kill(run_pid, signal.SIGKILL)
    run_p.wait(timeout=5)
    t0 = time.time()
    while time.time() - t0 < 8:
        if pid_gone_or_zombie(core_pid):
            break
        time.sleep(0.2)
    must(pid_gone_or_zombie(core_pid), f"父进程 kill -9 后 core 8s 内未自退（pid={core_pid}）")
    dt = time.time() - t0
    ok(f"run 被 kill -9 后 core 自退（耗时 {dt:.2f}s 测量窗内）")

    # 11. 再次启动并 SIGTERM 优雅退出清理 socket
    log2 = open(os.path.join(WORK, "run2.log"), "wb")
    r2 = subprocess.Popen([BIN, "run", "--data", DATA], env=ENV, stdout=log2, stderr=log2, start_new_session=True)
    globals()["r2_proc"] = r2
    t0 = time.time()
    while time.time() - t0 < 20:
        if os.path.exists(APP_SOCK) and os.path.exists(CORE_SOCK):
            if len(procs()) >= 2:
                break
        time.sleep(0.2)
    time.sleep(0.8)
    r2.send_signal(signal.SIGTERM)
    rc = r2.wait(timeout=10)
    time.sleep(1.5)
    must(not os.path.exists(CORE_SOCK), "优雅停止后 core.sock 未清理")
    ok(f"SIGTERM 优雅退出（rc={rc}）且 core.sock 已清理")
    print(f"\nALL M1 BLACKBOX CHECKS PASSED ({len(PASS)} groups)")
finally:
    for _p in [run_p, globals().get("r2_proc")]:
        if _p is not None:
            try:
                os.killpg(_p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

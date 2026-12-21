#!/bin/sh
# NetShield Tunnel 0.2.1 - self-contained installer
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unset PYTHONPATH PYTHONHOME
mode=install
if [ "${1:-}" = --prepare ]; then mode=prepare; shift; fi
role=${1:-}
case "$role" in
  exit|entry) [ "$#" = 2 ] || { echo 'Expected exit HOST or entry FILE'; exit 2; };;
  test) mode=test;;
  *) echo 'Usage: sh netshield-install.sh [--prepare] exit HOST | entry FILE | test'; exit 2;;
esac
/usr/bin/python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3,11) else "Python 3.11+ required")'
command -v openssl >/dev/null || { echo 'OpenSSL required'; exit 1; }
home=$PWD
if [ "$mode" = install ]; then
    [ "$(id -u)" = 0 ] || { echo 'Run with sudo'; exit 1; }
    [ -d /run/systemd/system ] || { echo 'Running systemd required'; exit 1; }
    if [ -e /etc/netshield ] || [ -e /opt/netshield ] || [ -e /etc/systemd/system/netshield@.service ]; then
        echo 'Existing installation detected. Refusing to overwrite.'
        exit 1
    fi
    home=/root
fi
bundle="$home/netshield-entry.zip"
if [ "$role" = exit ]; then
    [ ! -e "$bundle" ] || { echo "Already exists: $bundle"; exit 1; }
    case "$2" in ''|-*|*[!A-Za-z0-9.-]*) echo 'Expected exit IPv4 or hostname'; exit 2;; esac
elif [ "$role" = entry ]; then
    case "$2" in /*) bundle=$2;; *) bundle=$PWD/$2;; esac
    [ -f "$bundle" ] || { echo "File missing: $bundle"; exit 1; }
fi
work=$(mktemp -d /tmp/netshield.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM HUP
cd "$work"
cat > netshield.py <<'END_NETSHIELD_FILE'
"""NetShield Tunnel 0.2.1 | fixed-route TCP and UDP over mutually authenticated TLS."""
import asyncio as a
import json
from monitor import Links, validate, dashboard
import logging as log
import socket
import ssl
import sys
import time
from pathlib import Path


def context(folder, exit_side):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if exit_side else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(folder / 'ca.crt')
    ctx.load_cert_chain(folder / 'node.crt', folder / 'node.key')
    return ctx


async def frame(reader):
    size = int.from_bytes(await reader.readexactly(2), 'big')
    return await reader.readexactly(size)


async def send(writer, data):
    writer.write(len(data).to_bytes(2, 'big') + data)
    await writer.drain()


async def bridge(pair, idle, stats):
    started = time.monotonic()
    last = started

    async def pump(src, dst):
        nonlocal last
        while True:
            if src == 'tls':
                data = await frame(reader)
                if not data and not udp:
                    dst.write_eof()
                    return
            elif udp:
                data = await src()
            else:
                data = await src.read(32768)
            stats['received' if src == 'tls' else 'sent'] += len(data)
            last = time.monotonic()
            if dst == 'tls':
                await send(writer, data)
                if not data and not udp:
                    return
            elif udp:
                await dst(data)
            else:
                dst.write(data)
                await dst.drain()

    (reader, writer), (rx, tx), udp = pair
    tasks = {a.create_task(pump(rx, 'tls')), a.create_task(pump('tls', tx))}
    try:
        while tasks:
            remaining = idle - (time.monotonic() - last)
            if remaining <= 0:
                return
            done, pending = await a.wait(tasks, timeout=remaining, return_when=a.FIRST_COMPLETED)
            for task in done:
                task.result()
            tasks = pending
    finally:
        for task in tasks:
            task.cancel()
        await a.gather(*tasks, return_exceptions=True)


async def run(folder):
    cfg = json.loads((folder / 'config.json').read_text())
    validate(cfg)
    server = cfg['role'] == 'exit'
    if cfg['role'] not in ('entry', 'exit'):
        raise ValueError('invalid role')
    ctx = context(folder, server)
    loop = a.get_running_loop()
    peers = {}
    active = 0
    limit = cfg.get('max_sessions', 128)
    routes = cfg['routes']
    if any(not (1 <= int(k) <= 65535 and str(int(k)) == k) for k in routes):
        raise ValueError('invalid route ID')

    if sys.argv[-1] == '--check':
        print('Configuration and TLS files OK')
        return
    links = None if server else Links(cfg, ctx)
    start = time.monotonic()
    stats = dict(sent=0, received=0, errors=0, sessions=0, rejected=0, drops=0, attempt_errors=0,
                 used=[] if server else [0]*len(links.links))
    def snapshot():
        return dict(stats, active=active, role=cfg['role'], uptime=int(time.monotonic()-start),
                    health=[] if server else links.health)

    async def session(stream=None, route=None, peer=None):
        nonlocal active
        writers = [stream[1]] if stream else []
        sock = None
        active += 1
        try:
            if active > limit:
                stats['rejected'] += 1
                return
            async with a.timeout(12 if server else 1 + len(links.links)*links.timeout):
                if server:
                    tunnel = stream
                    header = await stream[0].readexactly(3)
                    if header == b'P00':
                        stream[1].write(b'+')
                        await stream[1].drain()
                        return
                    proto = header[:1]
                    route = str(int.from_bytes(header[1:], 'big'))
                    if proto not in (b'T', b'U') or route not in routes:
                        return
                    udp = proto == b'U'
                    addr = routes[route].get('udp' if udp else 'tcp')
                    if not addr:
                        return
                    if udp:
                        sock = socket.socket(socket.AF_INET6 if ':' in addr[0] else socket.AF_INET, socket.SOCK_DGRAM)
                        sock.setblocking(False)
                        await loop.sock_connect(sock, tuple(addr))
                        local = (lambda: loop.sock_recv(sock, 65535),
                                 lambda data: loop.sock_sendto(sock, data, tuple(addr)))
                    else:
                        local = await a.open_connection(*addr)
                        writers.append(local[1])
                    stream[1].write(b'+')
                    await stream[1].drain()
                else:
                    udp = peer is not None
                    header = (b'U' if udp else b'T') + int(route).to_bytes(2, 'big')
                    tunnel = await links.connect(header, stats)
                    writers.append(tunnel[1])
                    local = stream
                    if udp:
                        queue, listener, remote = peer
                        local = (queue.get, lambda data: loop.sock_sendto(listener, data, remote))
            stats['sessions'] += 1
            await bridge((tunnel, local, udp), cfg.get('udp_idle' if udp else 'tcp_idle', 60 if udp else 900), stats)
        except (OSError, EOFError, TimeoutError) as err:
            if not isinstance(err, a.IncompleteReadError):
                stats['errors'] += 1
                log.warning('route %s: %s', route, err)
        finally:
            if peer:
                peers.pop((route, peer[2]), None)
            active -= 1
            if sock:
                sock.close()
            for writer in writers:
                writer.close()

    jobs = set()

    async def listen_udp(route, addr):
        with socket.socket(socket.AF_INET6 if ':' in addr[0] else socket.AF_INET, socket.SOCK_DGRAM) as listener:
            listener.setblocking(False)
            listener.bind(tuple(addr))
            while True:
                data, remote = await loop.sock_recvfrom(listener, 65535)
                key = (route, remote)
                if key not in peers:
                    if len(peers) >= limit or active >= limit:
                        stats['drops'] += 1
                        continue
                    queue = peers[key] = a.Queue(16)
                    job = a.create_task(session(None, route, (queue, listener, remote)))
                    jobs.add(job)
                    job.add_done_callback(jobs.discard)
                if not peers[key].full():
                    peers[key].put_nowait(data)
                else:
                    stats['drops'] += 1

    async def listen_tcp(addr, route=None):
        async def accept(reader, writer):
            await session((reader, writer), route)
        opts = dict(ssl=ctx, ssl_handshake_timeout=8) if server else {}
        async with await a.start_server(accept, *addr, **opts) as listener:
            await listener.serve_forever()

    listeners = []
    if server:
        listeners.append(listen_tcp(cfg['link']))
    else:
        for route, rule in routes.items():
            for kind, addr in rule.items():
                if kind not in ('tcp', 'udp'):
                    raise ValueError('invalid protocol')
                listeners.append(listen_tcp(addr, route) if kind == 'tcp' else listen_udp(route, addr))
    if links:
        listeners.extend(links.probe(i) for i in range(len(links.links)))
    if cfg.get('dashboard'):
        listeners.append(dashboard(cfg['dashboard'], snapshot))
    log.info('NetShield Tunnel 0.2.1 | %s | routes %s', cfg['role'], list(routes))
    await a.gather(*listeners)


if __name__ == '__main__':
    log.basicConfig(level=log.INFO)
    if len(sys.argv) != 2 and not (len(sys.argv)==3 and sys.argv[2]=='--check'):
        sys.exit('Usage: python3 netshield.py entry|exit [--check]')
    try:
        a.run(run(Path(sys.argv[1])))
    except KeyboardInterrupt:
        pass
END_NETSHIELD_FILE
cat > monitor.py <<'END_NETSHIELD_FILE'
import asyncio as a
import ipaddress
import json
import socket
import time


def validate(cfg):
    def addr(value, numeric=False):
        if not (isinstance(value, list) and len(value) == 2 and
                isinstance(value[0], str) and value[0].strip() and
                type(value[1]) is int and 1 <= value[1] <= 65535):
            raise ValueError('Expected [host, port]')
        if numeric:
            ipaddress.ip_address(value[0])

    if cfg['role'] not in ('entry', 'exit') or not cfg['routes']:
        raise ValueError('Invalid role or empty routes')
    entry = cfg['role'] == 'entry'
    addr(cfg['link'], not entry)
    if cfg.get('strategy', 'priority') not in ('priority', 'round_robin'):
        raise ValueError('Invalid strategy')
    links = cfg.get('alternates', [])
    if not isinstance(links, list) or len(links) > 5 or (links and not entry):
        raise ValueError('Up to five alternates on entry only')
    for link in links:
        addr(link)
    for k in ('max_sessions', 'tcp_idle', 'udp_idle', 'probe_interval', 'connect_timeout', 'dashboard'):
        if k in cfg and (type(cfg[k]) is not int or not (0 if k == 'dashboard' else 1) <= cfg[k] <= 65535):
            raise ValueError(k)
    seen = set()
    for rule in cfg['routes'].values():
        if not rule or set(rule) - {'tcp','udp'}:
            raise ValueError('Invalid route')
        for proto, endpoint in rule.items():
            addr(endpoint, entry or proto == 'udp')
            key = (proto, *endpoint)
            if entry and key in seen:
                raise ValueError('Repeated listener')
            seen.add(key)


class Links:
    def __init__(self, cfg, ctx):
        self.ctx = ctx
        self.links = [cfg['link']] + cfg.get('alternates', [])
        self.health = [None] * len(self.links)
        self.rotate = cfg.get('strategy') == 'round_robin'
        self.cursor = 0
        self.timeout = cfg.get('connect_timeout', 4)
        self.interval = cfg.get('probe_interval', 15)

    async def dial(self, i, header):
        writer = None
        try:
            async with a.timeout(self.timeout):
                reader, writer = await a.open_connection(*self.links[i], ssl=self.ctx,
                                                         server_hostname='exit.netshield.internal')
                writer.get_extra_info('socket').setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                writer.write(header)
                await writer.drain()
                if await reader.readexactly(1) != b'+':
                    raise ConnectionError('Route unavailable')
                return reader, writer
        except BaseException:
            if writer:
                writer.close()
            raise

    async def probe(self, i):
        while True:
            start = time.monotonic()
            try:
                _, writer = await self.dial(i, b'P00')
                writer.close()
                self.health[i] = round((time.monotonic()-start)*1000, 1)
            except (OSError, EOFError):
                self.health[i] = -1
            await a.sleep(self.interval)

    async def connect(self, header, stats):
        order = list(range(len(self.links)))
        if self.rotate:
            order = order[self.cursor:] + order[:self.cursor]
            self.cursor = (self.cursor+1) % len(order)
        order.sort(key=lambda i: self.health[i] == -1)
        for i in order:
            try:
                pair = await self.dial(i, header)
                stats['used'][i] += 1
                return pair
            except (OSError, EOFError):
                stats['attempt_errors'] += 1
        raise ConnectionError('No available route')


def page(s):
    cards = [('نشست فعال', s['active']), ('نشست برقرارشده', s['sessions']),
             ('ارسال · بایت', s['sent']), ('دریافت · بایت', s['received']),
             ('خطای نشست', s['errors']), ('حذف UDP', s['drops']),
             ('تلاش ناموفق اتصال', s['attempt_errors']), ('رد به دلیل ظرفیت', s['rejected'])]
    tiles = ''.join(f'<section>{title}<b>{value:,}</b></section>' for title,value in cards)
    rows = ''
    for i, ms in enumerate(s['health']):
        label = 'در حال بررسی' if ms is None else 'قطع' if ms < 0 else f'{ms} ms'
        rows += f'<tr><td>{i+1}</td><td dir=ltr>{label}</td><td>{s["used"][i]}</td></tr>'
    table = ('<h2>وضعیت ارتباط با خروجی</h2><table><tr><th>مسیر</th><th>زمان اتصال آزمایشی</th><th>نشست</th></tr>'
             + rows + '</table>') if rows else ''
    return f"""<!doctype html><html lang="fa" dir="rtl"><meta charset=utf-8>
<meta name=viewport content="width=device-width, initial-scale=1"><meta http-equiv=refresh content=5>
<title>نت شیلد تانل</title><style>
body{{background:#081627;color:#eef6ff;font:16px Tahoma,sans-serif;max-width:880px;margin:6vh auto;padding:16px}}
main{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px}}
section,table{{background:#12283c;border:1px solid #22435b;border-radius:16px;padding:18px;color:#bfd2e1}}
b{{display:block;font: bold 23px monospace;color:#58e9c2;margin-top:12px;overflow-wrap:anywhere}}
table{{width:100%;text-align:center}}td,th{{padding:10px 0}}p{{color:#99bacf}}h2{{font-size:19px;margin-top:32px}}
</style><b dir=ltr>NETSHIELD / 0.2.1</b><h1>نت شیلد تانل · {'ورودی' if s['role']=='entry' else 'خروجی'}</h1>
<p>زمان فعالیت {s['uptime']} ثانیه · به‌روزرسانی هر ۵ ثانیه</p><main>{tiles}</main>{table}
<p>آمار از زمان اجرای برنامه است. بررسی ارتباط تا خروجی انجام می‌شود و وضعیت سرویس مقصد را نشان نمی‌دهد.</p></html>"""


async def dashboard(port, snapshot):
    async def handle(r, w):
        try:
            async with a.timeout(3):
                lines = (await r.readuntil(b'\r\n\r\n')).decode('ascii').split('\r\n')
                if [x.lower() for x in lines if x.lower().startswith('host:')] != [f'host: 127.0.0.1:{port}']:
                    return
                if lines[0] == 'GET / HTTP/1.1':
                    mime, data = 'text/html', page(snapshot())
                elif lines[0] == 'GET /stats HTTP/1.1':
                    mime, data = 'application/json', json.dumps(snapshot())
                else:
                    return
                body = data.encode()
                w.write((f'HTTP/1.1 200 OK\r\nContent-Type: {mime}; charset=utf-8\r\n'
                         "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'\r\n"
                         f'Cache-Control: no-store\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n').encode()+body)
                await w.drain()
        except (ValueError, EOFError, OSError, a.LimitOverrunError):
            pass
        finally:
            w.close()
    async with await a.start_server(handle, '127.0.0.1', port, limit=8192) as server:
        await server.serve_forever()
END_NETSHIELD_FILE
cat > netshield@.service <<'END_NETSHIELD_FILE'
[Unit]
Description=NetShield Tunnel (%i)
After=network-online.target
Wants=network-online.target

[Service]
DynamicUser=yes
WorkingDirectory=/opt/netshield
LoadCredential=node.key:/etc/netshield/%i/node.key
LoadCredential=node.crt:/etc/netshield/%i/node.crt
LoadCredential=ca.crt:/etc/netshield/%i/ca.crt
LoadCredential=config.json:/etc/netshield/%i/config.json
ExecStart=/usr/bin/python3 /opt/netshield/netshield.py ${CREDENTIALS_DIRECTORY}
Restart=on-failure
RestartSec=4
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes

[Install]
WantedBy=multi-user.target
END_NETSHIELD_FILE
cat > setup.sh <<'END_NETSHIELD_FILE'
#!/bin/sh
set -eu
umask 077
host=${1:-127.0.0.1}
case "$host" in *[!A-Za-z0-9.-]*) echo "Expected exit IPv4 or hostname"; exit 1;; esac
mkdir entry exit
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
openssl req -new -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 400 -subj /CN=NetShield-CA -addext basicConstraints=critical,CA:TRUE -keyout "$tmp/ca.key" -out "$tmp/ca.crt"
for node in entry exit; do
    usage=clientAuth
    if [ "$node" = exit ]; then usage=serverAuth; fi
    printf 'basicConstraints=critical,CA:FALSE\nextendedKeyUsage=%s\nsubjectAltName=DNS:%s.netshield.internal\n' "$usage" "$node" > "$tmp/ext"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$node.netshield.internal" -keyout "$node/node.key" -out "$tmp/request"
    openssl x509 -req -in "$tmp/request" -CA "$tmp/ca.crt" -CAkey "$tmp/ca.key" -CAcreateserial -days 365 -extfile "$tmp/ext" -out "$node/node.crt"
    cp "$tmp/ca.crt" "$node/"
done
bind=0.0.0.0
if [ "$host" = 127.0.0.1 ]; then bind=127.0.0.1; fi
cat > exit/config.json <<EOF
{
  "role": "exit",
  "dashboard": 9182,
  "link": ["$bind", 7443],
  "routes": {
    "1": {"tcp": ["127.0.0.1", 8000], "udp": ["127.0.0.1", 8000]}
  }
}
EOF
cat > entry/config.json <<EOF
{
  "role": "entry",
  "dashboard": 9181,
  "alternates": [],
  "strategy": "priority",
  "link": ["$host", 7443],
  "routes": {
    "1": {"tcp": ["127.0.0.1", 8080], "udp": ["127.0.0.1", 8080]}
  }
}
EOF
echo 'NetShield Tunnel | entry/ and exit/ ready'
END_NETSHIELD_FILE
cat > install.sh <<'END_NETSHIELD_FILE'
#!/bin/sh
set -eu
role=${1:-}
case "$role" in entry|exit) ;; *) echo 'Usage: sudo sh install.sh entry|exit'; exit 2;; esac
[ "$(id -u)" = 0 ] || { echo "Run as root"; exit 1; }
/usr/bin/python3 -I -c 'import sys; assert sys.version_info >= (3,11)'
/usr/bin/python3 -B netshield.py "$role" --check
install -d -m 755 /opt/netshield
install -m 644 netshield.py monitor.py /opt/netshield/
install -d -m 700 "/etc/netshield/$role"
for f in node.key node.crt ca.crt config.json; do
    install -m 600 "$role/$f" "/etc/netshield/$role/"
done
install -m 644 netshield@.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable "netshield@$role"
systemctl restart "netshield@$role"
systemctl is-active "netshield@$role"
END_NETSHIELD_FILE
cat > test.py <<'END_NETSHIELD_FILE'
import json, http.client
import os, socket, subprocess, sys, tempfile, time, threading
from pathlib import Path
from contextlib import ExitStack

base = Path(__file__).resolve().parent
local = '127.0.0.1'
with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
    def launch(role, directory=tmp):
        p = subprocess.Popen([sys.executable, base/'netshield.py', role], cwd=directory)
        stack.callback(p.wait)
        stack.callback(p.terminate)
        time.sleep(1.2)
        assert p.poll() is None
        return p

    def echo():
        while True:
            c, _ = tcp.accept()
            with c:
                data = c.makefile('rb').read()
                c.sendall(data[::-1])

    tcp = stack.enter_context(socket.socket())
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((local, 8000))
    tcp.listen()
    threading.Thread(target=echo, daemon=True).start()
    udp = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
    udp.bind((local, 8000))
    udp.settimeout(4)
    subprocess.check_call(['sh', base/'setup.sh'], cwd=tmp)
    def config(role, **updates):
        path = Path(tmp)/role/'config.json'
        obj = json.loads(path.read_text())
        obj.update(updates)
        path.write_text(json.dumps(obj))
        return obj

    def get(path='/stats'):
        conn = http.client.HTTPConnection(local, 9181, timeout=3)
        conn.request('GET', path)
        response = conn.getresponse()
        assert response.status == 200
        data = response.read()
        conn.close()
        return json.loads(data) if path == '/stats' else data.decode()

    def check():
        return subprocess.run([sys.executable, base/'netshield.py','entry','--check'],
                              cwd=tmp, capture_output=True).returncode
    assert check() == 0
    config('entry', strategy='invalid')
    assert check() != 0
    config('entry', strategy='priority', link=[local,7444], alternates=[[local,7443]], probe_interval=1)
    print('Config validation OK')
    out=config('exit')['routes']
    out['2']={'tcp':[local,8000]}
    config('exit',routes=out)
    launch('exit')
    entry = launch('entry')
    for n in (1, 2000000):
        with socket.create_connection((local, 8080), timeout=5) as c:
            data = os.urandom(n)
            c.sendall(data)
            c.shutdown(socket.SHUT_WR)
            assert c.makefile('rb').read() == data[::-1]
    print('TCP + half-close OK')
    clients = [stack.enter_context(socket.socket(type=socket.SOCK_DGRAM)) for _ in range(3)]
    for i, client in enumerate(clients):
        client.settimeout(4)
        client.sendto(bytes([i])*1200, (local, 8080))
    for _ in clients:
        data, addr = udp.recvfrom(65535)
        udp.sendto(data, addr)
    for i, client in enumerate(clients):
        assert client.recv(65535) == bytes([i])*1200
    print('UDP 3 peers OK')
    assert 'نت شیلد' in get('/')
    st = get()
    assert st['health'][0] == -1 and st['health'][1] >= 0 and st['used'] == [0,5], st
    assert st['sent'] == st['received'] == 2003601, st
    print('Primary down / backup, dashboard counters OK')
    second = Path(tmp)/'exit2'
    import shutil
    shutil.copytree(Path(tmp)/'exit', second)
    config('exit2', dashboard=0, link=[local,7444])
    launch('exit2')
    time.sleep(1.2)
    assert get()['health'][0] >= 0
    def transfer(host=local, port=8080):
        with socket.create_connection((host,port),timeout=4) as c:
            c.sendall(b'hello')
            c.shutdown(socket.SHUT_WR)
            assert c.makefile('rb').read()==b'olleh'
    transfer()
    assert get()['used']==[1,5]
    print('Primary recovery OK')
    entry.terminate()
    entry.wait()
    routes=config('entry')['routes']
    routes['2']={'tcp':['::1',8081]}
    config('entry',strategy='round_robin',routes=routes)
    entry=launch('entry')
    for _ in range(4):
        transfer()
    assert get()['used']==[2,2]
    print('Round robin OK')
    transfer('::1',8081)
    print('IPv6 TCP listener OK')
    entry.terminate()
    entry.wait()
    other = Path(tmp)/'other'
    other.mkdir()
    subprocess.check_call(['sh', base/'setup.sh'], cwd=other)
    (other/'entry/ca.crt').write_bytes((Path(tmp)/'entry/ca.crt').read_bytes())
    launch('entry', other)
    with socket.create_connection((local, 8080), timeout=4) as c:
        c.sendall(b'bad')
        c.shutdown(socket.SHUT_WR)
        try:
            assert not c.recv(100)
        except ConnectionResetError:
            pass
    print('Untrusted client rejected')
END_NETSHIELD_FILE

if [ "$mode" = test ]; then
    python3 test.py
    exit 0
fi
if [ "$role" = exit ]; then
    sh setup.sh "$2"
    python3 netshield.py entry --check
    python3 -I - "$bundle" <<'PYEND'
import zipfile,sys
with zipfile.ZipFile(sys.argv[1],'x') as out:
    for name in ('node.key','node.crt','ca.crt','config.json'):
        out.write('entry/'+name,name)
PYEND
    echo "PRIVATE: securely transfer $bundle to the entry server. Never publish it."
else
    python3 -I - "$bundle" <<'PYEND'
import zipfile,sys,pathlib,json
folder=pathlib.Path('entry')
folder.mkdir(mode=0o700)
with open(sys.argv[1],'rb') as f:
    if f.seek(0,2)>65536: raise SystemExit('Bundle too large')
    with zipfile.ZipFile(f) as z:
        if sorted(z.namelist())!=['ca.crt','config.json','node.crt','node.key']:
            raise SystemExit('Unexpected bundle contents')
        for item in z.infolist():
            if item.file_size>16384: raise SystemExit('Invalid file size')
            (folder/item.filename).write_bytes(z.read(item))
if json.loads((folder/'config.json').read_text())['role']!='entry':
    raise SystemExit('Invalid role')
PYEND
    openssl verify -purpose sslclient -CAfile entry/ca.crt entry/node.crt
fi
python3 netshield.py "$role" --check
if [ "$mode" = prepare ]; then
    mkdir "$home/prepared-$role"
    cp -R "$role" netshield.py monitor.py install.sh netshield@.service "$home/prepared-$role/"
    echo "Prepared only: $home/prepared-$role"
    exit 0
fi
sh install.sh "$role"
sleep 2
systemctl is-active "netshield@$role"
echo "NetShield installed: /etc/netshield/$role/config.json"

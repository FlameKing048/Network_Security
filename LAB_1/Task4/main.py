import asyncio, hashlib, ssl
from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration

# Certificate generation terminal command:
# openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
#   -keyout key.pem -out cert.pem \
#   -subj "/CN=server.netsec.lab" \
#   -addext "subjectAltName=DNS:server.netsec.lab"


# Shared routing
def route(proto: str, path: str, body: bytes | None) -> bytes:
    if path == '/proto':
        return proto.encode()
    if path == '/hash' and body is not None:
        return hashlib.sha256(body).hexdigest().encode()
    return f'Welcome to {path}'.encode()


# HTTP/3
cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
cfg.load_cert_chain("cert.pem", "key.pem")

class H3(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._h3 = H3Connection(self._quic)
        self._buf: dict[int, dict] = {}

    def quic_event_received(self, event):
        for ev in self._h3.handle_event(event):
            if isinstance(ev, HeadersReceived):
                h = {k: v for k, v in ev.headers}
                path, method = h.get(b':path', b'/').decode(), h.get(b':method', b'GET').decode()
                print(f'[+] H3 {method} {path}')
                if method == 'POST':
                    self._buf[ev.stream_id] = {"path": path, "body": bytearray(),
                                               "n": int(h.get(b'content-length', b'0'))}
                else:
                    self._reply(ev.stream_id, route("HTTP/3", path, None))  # ← fix
            elif isinstance(ev, DataReceived):
                st = self._buf.get(ev.stream_id)
                if not st: return
                st["body"].extend(ev.data); st["n"] -= len(ev.data)
                if st["n"] <= 0:
                    self._reply(ev.stream_id, route("HTTP/3", st["path"], bytes(st["body"])))  # ← fix
                    del self._buf[ev.stream_id]

    def _reply(self, sid, body: bytes):
        self._h3.send_headers(sid, [(b':status', b'200'),
                                    (b'content-type', b'text/plain'),
                                    (b'content-length', str(len(body)).encode())])
        self._h3.send_data(sid, body, end_stream=True)
        self.transmit()


# HTTP/1.1
async def h1(reader, writer):
    data = await reader.read(4096)
    if not data:
        return writer.close()
    method, path = data.split(b'\r\n')[0].split()[:2]
    method, path = method.decode(), path.decode()
    print(f'[+] H1 {method} {path}')

    body = route("HTTP/1.1", path, None)  # ← fix
    writer.write(
        f'HTTP/1.1 200 OK\r\nContent-Length: {len(body)}\r\n'
        f'Alt-Svc: h3=":4433"\r\nConnection: close\r\n\r\n'.encode() + body
    )
    await writer.drain()
    writer.close()


async def main():
    await serve('0.0.0.0', 4433, configuration=cfg, create_protocol=H3)
    ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_ctx.load_cert_chain("cert.pem", "key.pem")
    await asyncio.start_server(h1, '0.0.0.0', 4433, ssl=ssl_ctx)
    await asyncio.Future()

asyncio.run(main())

# netsec{UDP_bu7_w1th_f33l1ng5_2fda76dd}
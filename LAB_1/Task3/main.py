import os
import ssl
import asyncio
import gc
from fastapi import FastAPI, Request, Response, Cookie
from hypercorn.config import Config
from hypercorn.asyncio import serve

sessions = {}
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# TLS server
app1 = FastAPI()

@app1.get("/")
def index():
    return Response(status_code=200)

@app1.post("/login")
async def login(request: Request):
    try:
        data = await request.json()
    except Exception:
        data = {}

    user = data.get('user')
    password = data.get('password')

    if password == 'netsec' and user:
        session_id = os.urandom(16).hex()
        sessions[session_id] = user
        res = Response(content="OK", status_code=200)
        res.set_cookie(key="session", value=session_id, secure=True, httponly=True)
        return res

    return Response(status_code=401)

@app1.get("/me")
async def me(session: str | None = Cookie(default=None)):
    if session and session in sessions:
        return {"user": sessions[session]}

    return Response(status_code=401)


# mTLS server
app2 = FastAPI()

def get_client_cert(host, port):
    for obj in gc.get_objects():
        if isinstance(obj, asyncio.BaseTransport):
            try:
                peer = obj.get_extra_info('peername')
                if peer and len(peer) >= 2 and peer[0] == host and peer[1] == port:
                    ssl_obj = obj.get_extra_info('ssl_object')
                    if ssl_obj:
                        return ssl_obj.getpeercert()
            except Exception:
                pass
    return None

@app2.get("/whoami")
async def whoami(request: Request):
    if not request.client:
        return Response(status_code=401)

    cert = get_client_cert(request.client.host, request.client.port)

    if not cert:
        return Response(content="No client certificate provided", status_code=401)

    cn = "Unknown"
    for sub in cert.get('subject', []):
        for key, value in sub:
            if key == 'commonName':
                cn = value
                break

    return Response(content=cn, status_code=200, media_type="text/plain")


class MTLSConfig(Config):
    def create_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.certfile, self.keyfile)
        if self.ca_certs:
            ctx.load_verify_locations(self.ca_certs)
        ctx.verify_mode = ssl.CERT_REQUIRED
        return ctx


async def main():
    config1 = Config()
    config1.bind = ["0.0.0.0:8443"]
    config1.certfile = os.path.join(BASE_DIR, 'server.crt')
    config1.keyfile = os.path.join(BASE_DIR, 'server.key')

    config2 = MTLSConfig()
    config2.bind = ["0.0.0.0:8444"]
    config2.certfile = os.path.join(BASE_DIR, 'server.crt')
    config2.keyfile = os.path.join(BASE_DIR, 'server.key')
    config2.ca_certs = os.path.join(BASE_DIR, 'ca.crt')

    await asyncio.gather(
        serve(app1, config1),
        serve(app2, config2)
    )


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass

# netsec{mTLS_wh0_4r3_y0u_4e754b49}
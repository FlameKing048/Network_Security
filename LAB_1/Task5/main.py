import os
import shutil
import subprocess
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN = b""

class OnionHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        print(f"[+] GET request: {self.path}")
        self.send_response(200)
        self.end_headers()

        response_content = TOKEN if self.path == "/claim" else b"OK"
        self.wfile.write(response_content)

    def do_POST(self) -> None:
        global TOKEN
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)

        print(f"[+] POST request: {self.path} | Body: {body.decode('utf-8', errors='ignore')}")

        if self.path == "/claim":
            TOKEN = body

        self.send_response(200)
        self.end_headers()

    def log_message(self, format: str, *args) -> None:
        pass


def setup_tor_environment() -> None:
    hs_dir = "hs"
    auth_dir = os.path.join(hs_dir, "authorized_clients")

    os.makedirs(auth_dir, exist_ok=True)
    os.chmod(hs_dir, 0o700)
    os.chmod(auth_dir, 0o700)

    source_auth = "netsec.auth"
    target_auth = os.path.join(auth_dir, "netsec.auth")

    if os.path.exists(source_auth) and not os.path.exists(target_auth):
        shutil.copy(source_auth, target_auth)
        os.chmod(target_auth, 0o600)

    torrc_content = (
        "SocksPort 0\n"
        "HiddenServiceDir hs\n"
        "HiddenServicePort 80 127.0.0.1:8090\n"
        "HiddenServiceAuthorizeClient descriptor client\n"
    )

    with open("torrc", "w") as torrc_file:
        torrc_file.write(torrc_content)


def main():
    setup_tor_environment()

    print("[*] Starting Tor daemon...")
    subprocess.Popen(["tor", "-f", "torrc"], stdout=subprocess.DEVNULL)

    hostname_path = os.path.join("hs", "hostname")
    print("[*] Waiting for onion address generation...")
    while not os.path.exists(hostname_path):
        time.sleep(1)

    with open(hostname_path, "r") as hostname_file:
        onion_address = hostname_file.read().strip()

    print(f"\n[+] Onion Address: {onion_address}")
    print("[+] HTTP server listening on 0.0.0.0:8090...\n")

    server = HTTPServer(("0.0.0.0", 8090), OnionHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()


if __name__ == "__main__":
    main()

# netsec{h1dd3n_bu7_n0t_f0rg0tt3n_543a97af}
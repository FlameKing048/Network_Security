import socket
import sys

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", 9101))
srv.listen(16)

print("Listening on 0.0.0.0:9101...", file=sys.stderr, flush=True)

try:
    while True:
        conn, addr = srv.accept()
        with conn:
            conn.settimeout(5.0)
            buf = b""
            while b"\n" not in buf:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                buf += chunk

            line = buf.decode().strip()
            if not line:
                continue

            print(f"[{addr[0]}:{addr[1]}] Received: {line}", file=sys.stderr, flush=True)

            sys.stdout.write(line + "\n")
            sys.stdout.flush()

            reply = sys.stdin.readline()
            if not reply:
                continue

            conn.sendall(reply.encode())

            try:
                while conn.recv(1024):
                    pass
            except (socket.timeout, OSError):
                pass
except KeyboardInterrupt:
    print("Closing listener...", file=sys.stderr)
finally:
    srv.close()

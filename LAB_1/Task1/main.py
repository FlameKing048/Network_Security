import socket
import threading

HOST = "0.0.0.0"
PORT = 9001

clients = []
database = {}
clients_lock = threading.Lock()
db_lock = threading.Lock()


def client_handler(conn, addr):
    print(f"[SERVER] {addr} connected.")

    with clients_lock:
        clients.append(conn)

    buffer = b""

    try:
        while True:
            data = conn.recv(1024)
            if not data:
                break

            buffer += data

            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                line = line.strip()

                if not line:
                    continue

                print(f"[SERVER] received {line}")

                if line == b"PING":
                    conn.sendall(b"PONG\n")
                    print("[SERVER] command: PING, answer: PONG")

                elif b" " in line:
                    command, args = line.split(b" ", 1)

                    if command == b"ECHO":
                        conn.sendall(args + b"\n")
                        print(f"[SERVER] command: ECHO, answer: {args}")

                    elif command == b"SET":
                        if b" " in args:
                            key, value = args.split(b" ", 1)
                            with db_lock:
                                database[key] = value
                            conn.sendall(b"OK\n")
                            print(f"[SERVER] command: SET, mapped {key} -> {value}")
                        else:
                            conn.sendall(b"ERR\n")

                    elif command == b"GET":
                        key = args
                        with db_lock:
                            value = database.get(key)

                        if value is not None:
                            conn.sendall(value + b"\n")
                            print(f"[SERVER] command: GET, answer: {value}")
                        else:
                            conn.sendall(b"NOT_FOUND\n")
                            print("[SERVER] command: GET, answer: NOT_FOUND")

                else:
                    conn.sendall(b"ERR\n")
                    print("[SERVER] command: UNKNOWN, answer: ERR")

    finally:
        with clients_lock:
            if conn in clients:
                clients.remove(conn)
        conn.close()
        print(f"[SERVER] {addr} disconnected.")


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen()
        print(f"[SERVER] listening on {HOST}:{PORT}")

        try:
            while True:
                conn, addr = s.accept()
                thread = threading.Thread(target=client_handler, args=(conn, addr))
                thread.start()
                print(f"[ACTIVE CONNECTIONS] {threading.active_count() - 1}")

        except KeyboardInterrupt:
            print("\n[SERVER] Shutting down.")


if __name__ == "__main__":
    main()

# netsec{0n3_l1n3_4t_4_t1m3_f459de78}
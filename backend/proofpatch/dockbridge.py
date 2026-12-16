"""Runs inside a throwaway Railway sandbox: exposes its Docker daemon on the private network, but only
to clients that send the per-run token.

The worker's Docker CLI adds `X-PP-Token: <token>` to every request (via a per-run DOCKER_CONFIG).
Each connection's first request must carry it, or the connection is closed before anything reaches
Docker. The sandbox is destroyed after the run, token and all.

Usage (in the sandbox): python3 dockbridge.py <bind-address> <port> <token> [docker-socket]
Standard library only: it is copied into the sandbox and run with the system python3.
"""
import hmac
import socket
import sys
import threading

HEADER_LIMIT = 64 * 1024


def _pipe(a: socket.socket, b: socket.socket) -> None:
    """Copy a -> b. On EOF, close only b's sending side: the other direction may still be streaming
    (`docker run` closes its stdin side long before the container's output arrives)."""
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    try:
        b.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _bridge(client: socket.socket, docker: socket.socket) -> None:
    up = threading.Thread(target=_pipe, args=(client, docker), daemon=True)
    down = threading.Thread(target=_pipe, args=(docker, client), daemon=True)
    up.start()
    down.start()
    up.join()
    down.join()
    client.close()
    docker.close()


DOCKER_SOCK = "/var/run/docker.sock"


def _serve(client: socket.socket, token: bytes, sock_path: str = DOCKER_SOCK) -> None:
    buf = b""
    try:
        while b"\r\n\r\n" not in buf:
            chunk = client.recv(4096)
            if not chunk or len(buf) > HEADER_LIMIT:
                client.close()
                return
            buf += chunk
        head = buf.split(b"\r\n\r\n", 1)[0]
        lines = [ln.split(b":", 1) for ln in head.split(b"\r\n")[1:] if b":" in ln]
        if not any(k.strip().lower() == b"x-pp-token" and hmac.compare_digest(v.strip(), token) for k, v in lines):
            client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            client.close()
            return
        docker = socket.socket(socket.AF_UNIX)
        docker.connect(sock_path)
        docker.sendall(buf)
    except OSError:
        client.close()
        return
    _bridge(client, docker)


def main() -> None:
    bind, port, token = sys.argv[1], int(sys.argv[2]), sys.argv[3].encode()
    sock_path = sys.argv[4] if len(sys.argv) > 4 else DOCKER_SOCK
    family = socket.AF_INET6 if ":" in bind else socket.AF_INET
    srv = socket.socket(family, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind, port))
    srv.listen(64)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=_serve, args=(c, token, sock_path), daemon=True).start()


if __name__ == "__main__":
    main()

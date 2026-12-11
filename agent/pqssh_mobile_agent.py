#!/usr/bin/env python3
"""
pqssh Mobile Reference Agent (PQSSH-AGENT/1.0)
Socket-based, token-authenticated on-device agent for Android (Termux/JNI) and iOS endpoints.
Bridges authenticated mobile agent connections to a remote pqssh daemon or WSS internet gateway.
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets
import socket
import sys
import threading


def handle_client(conn: socket.socket, addr, expected_token: str, upstream_host: str, upstream_port: int) -> None:
    try:
        conn.settimeout(30.0)
        buf = b""
        while b"\n" not in buf:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf += chunk

        line, remainder = buf.split(b"\n", 1)
        hello = json.loads(line.decode("utf-8"))
        token = str(hello.get("agent_token", ""))
        if not hmac.compare_digest(token.encode("utf-8"), expected_token.encode("utf-8")):
            conn.sendall(json.dumps({
                "type": "AGENT_ERROR",
                "error": "Unauthorized mobile agent token"
            }).encode("utf-8") + b"\n")
            return

        # Acknowledge token auth and bridge encrypted PQSSH/1.0 frames to upstream daemon
        upstream = socket.create_connection((upstream_host, upstream_port), timeout=15.0)
        conn.sendall(json.dumps({
            "type": "AGENT_READY",
            "protocol": "PQSSH-AGENT/1.0",
            "upstream": f"{upstream_host}:{upstream_port}",
            "peer": str(addr),
        }).encode("utf-8") + b"\n")

        if remainder:
            upstream.sendall(remainder)

        def forward(src: socket.socket, dst: socket.socket) -> None:
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t1 = threading.Thread(target=forward, args=(conn, upstream), daemon=True)
        t2 = threading.Thread(target=forward, args=(upstream, conn), daemon=True)
        t1.start()
        t2.start()
        t1.join()
        t2.join()
        upstream.close()
    except Exception as exc:
        try:
            conn.sendall(json.dumps({"type": "AGENT_ERROR", "error": str(exc)}).encode("utf-8") + b"\n")
        except OSError:
            pass
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="pqssh mobile reference agent")
    parser.add_argument("--socket", default="/tmp/pqssh-agent.sock", help="UNIX domain socket path")
    parser.add_argument("--tcp-port", type=int, default=0, help="Optional loopback TCP port instead of UNIX socket")
    parser.add_argument("--upstream-host", default="127.0.0.1", help="pqssh daemon host")
    parser.add_argument("--upstream-port", type=int, default=2222, help="pqssh daemon SSH port")
    parser.add_argument("--token", default=os.environ.get("PQSSH_AGENT_TOKEN", ""), help="Agent auth token")
    args = parser.parse_args()

    token = args.token or secrets.token_urlsafe(24)
    token_digest = hashlib.sha384(token.encode("utf-8")).hexdigest()[:16]

    if args.tcp_port:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", args.tcp_port))
        srv.listen(16)
        print(f"pqssh-mobile-agent listening on 127.0.0.1:{args.tcp_port} (token sha384:{token_digest})", flush=True)
    else:
        if os.path.exists(args.socket):
            os.unlink(args.socket)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(args.socket)
        os.chmod(args.socket, 0o600)
        srv.listen(16)
        print(f"pqssh-mobile-agent listening on {args.socket} (token sha384:{token_digest})", flush=True)

    if not args.token:
        print(f"Generated one-time agent token: {token}", flush=True)

    try:
        while True:
            conn, addr = srv.accept()
            t = threading.Thread(
                target=handle_client,
                args=(conn, addr, token, args.upstream_host, args.upstream_port),
                daemon=True,
            )
            t.start()
    except KeyboardInterrupt:
        print("\nShutting down mobile agent.", file=sys.stderr)
    finally:
        srv.close()


if __name__ == "__main__":
    main()

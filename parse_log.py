#!/usr/bin/env python3
import sys
import json
import base64
from datetime import datetime


def fmt_ts(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000.0).strftime("%H:%M:%S.%f")[:-3]


def preview_bytes(b64_str: str, limit: int = 160) -> str:
    if not b64_str:
        return ""
    raw = base64.b64decode(b64_str)
    try:
        txt = raw.decode("utf-8")
        if all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt[:80]):
            return txt[:limit].replace("\n", "\\n")
    except UnicodeDecodeError:
        pass
    return raw[:64].hex(" ") + (" ..." if len(raw) > 64 else "")


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <netmon.jsonl> [filter_kind]")
        sys.exit(1)

    path = sys.argv[1]
    kind_filter = sys.argv[2] if len(sys.argv) > 2 else None

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            ev = json.loads(line)
            kind = ev.get("kind", "")
            if kind_filter and kind != kind_filter:
                continue

            ts = fmt_ts(ev.get("ts", 0))
            if kind == "dns":
                print(f"[{ts}] DNS      {ev.get('host')}")
            elif kind == "connect":
                print(f"[{ts}] CONNECT  fd={ev.get('fd')} -> {ev.get('ip')}:{ev.get('port')}")
            elif kind in ("tcp_send", "tcp_recv", "udp_send", "udp_recv"):
                host = ev.get("host") or ev.get("ip")
                prev = preview_bytes(ev.get("payload_b64", ""))
                print(f"[{ts}] {kind.upper():8s} fd={ev.get('fd')} {host}:{ev.get('port')} ({ev.get('len')}B) | {prev}")
            elif kind == "http_req":
                prev = preview_bytes(ev.get("body_b64", ""))
                print(f"[{ts}] HTTP_REQ {ev.get('method')} {ev.get('url')} | {prev}")
            elif kind == "http_resp":
                prev = preview_bytes(ev.get("body_b64", ""))
                print(f"[{ts}] HTTP_RSP [{ev.get('status')}] {ev.get('url')} | {prev}")


if __name__ == "__main__":
    main()

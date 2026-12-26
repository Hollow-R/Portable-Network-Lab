import socket


def resolve_hostname(ipv4: str) -> str | None:
    try:
        hostname, _, _ = socket.gethostbyaddr(ipv4)
    except OSError:
        return None

    return hostname or None

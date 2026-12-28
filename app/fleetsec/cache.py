from redis import Redis


def build_redis(url: str) -> Redis:
    opciones: dict[str, object] = {"socket_timeout": 3, "socket_connect_timeout": 3}
    if url.lower().startswith("rediss://"):
        opciones |= {"ssl_cert_reqs": "required", "ssl_check_hostname": True}
    return Redis.from_url(url, **opciones)

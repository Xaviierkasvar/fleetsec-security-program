"""Límite de intentos de autenticación en Redis (ventana fija).

Tres contadores por ventana:
- IP: todos los intentos desde una dirección (LOGIN_MAX_ATTEMPTS x 4).
- Cuenta+IP: intentos de una dirección contra una cuenta (LOGIN_MAX_ATTEMPTS).
- Cuenta: fallos acumulados desde cualquier dirección (LOGIN_MAX_ATTEMPTS x 4).

Superado el umbral de cuenta, cada IP desconocida dispone de un solo intento por
ventana contra ella; las IP desde las que el titular ya entró conservan el límite normal.
Así los fallos hechos desde otras IP no dejan fuera al titular.

"IP" significa la IPv4 (también en forma ::ffff:a.b.c.d) o el prefijo /64 de la IPv6;
el log conserva la dirección completa. Quien controle un prefijo mayor (/56, /48) sigue
disponiendo de muchos /64.

Límite real: quien salga por la MISMA IP que el titular (CGNAT, proxy corporativo, Wi-Fi
compartida) comparte sus contadores de IP y de cuenta+IP, y puede agotarlos y dejarlo
fuera mientras mantenga el ataque. Detrás de un proxy sin TRUSTED_PROXY_HOPS correcto,
todos los clientes son la misma IP. Una botnet conserva un intento por IP y ventana
contra una cuenta. Ambos casos requieren MFA o CAPTCHA, que no están implementados.
"""

import hashlib
import ipaddress

from redis import Redis

FACTOR_GLOBAL = 4
_TTL_IP_CONOCIDA = 30 * 86400

# Reserva el intento antes de verificar la contraseña: las peticiones concurrentes no
# pueden adelantarse al contador. Un intento rechazado no alarga la ventana.
_RESERVAR = """
local ip_key, pair_key, account_key, known_key = KEYS[1], KEYS[2], KEYS[3], KEYS[4]
local max_pair, factor, window, ip = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3]), ARGV[4]
local function ttl(key)
  local t = redis.call('TTL', key)
  if t < 1 then return window end
  return t
end
if tonumber(redis.call('GET', ip_key) or '0') >= max_pair * factor then return ttl(ip_key) end
local pair = tonumber(redis.call('GET', pair_key) or '0')
if pair >= max_pair then return ttl(pair_key) end
if pair >= 1 and tonumber(redis.call('GET', account_key) or '0') >= max_pair * factor
   and redis.call('SISMEMBER', known_key, ip) == 0 then
  return ttl(pair_key)
end
for _, key in ipairs({ip_key, pair_key}) do
  if redis.call('INCR', key) == 1 then redis.call('EXPIRE', key, window) end
end
return 0
"""

# DECR sobre una clave ya expirada dejaría un contador negativo sin caducidad.
_DEVOLVER = "if redis.call('EXISTS', KEYS[1]) == 1 then redis.call('DECR', KEYS[1]) end return 0"


def _digest(valor: str) -> str:
    # Las claves de Redis no contienen el correo en claro.
    return hashlib.sha256(valor.encode()).hexdigest()[:32]


def rate_key(ip: str) -> str:
    """Unidad que se limita. Un cliente IPv6 dispone de un /64 entero: se cuenta el prefijo."""
    try:
        direccion = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if direccion.version == 4:
        return str(direccion)
    if direccion.ipv4_mapped:
        return str(direccion.ipv4_mapped)
    return str(ipaddress.ip_network((int(direccion) >> 64 << 64, 64)))


class LoginLimiter:
    def __init__(self, redis: Redis, max_attempts: int, window_seconds: int) -> None:
        self._redis = redis
        self._max = max_attempts
        self._window = window_seconds
        self._reservar = redis.register_script(_RESERVAR)

    def _keys(self, ip: str, account: str) -> list[str]:
        cuenta = _digest(account.lower())
        ip = rate_key(ip)
        return [f"rl:ip:{ip}", f"rl:pair:{cuenta}:{ip}", f"rl:acct:{cuenta}", f"rl:known:{cuenta}"]

    def reserve(self, ip: str, account: str) -> int:
        """Devuelve 0 si el intento se admite, o los segundos de espera."""
        return int(
            self._reservar(keys=self._keys(ip, account), args=[self._max, FACTOR_GLOBAL, self._window, rate_key(ip)])
        )

    def failure(self, ip: str, account: str) -> None:
        clave = self._keys(ip, account)[2]
        with self._redis.pipeline() as pipe:
            pipe.incr(clave)
            pipe.expire(clave, self._window, nx=True)
            pipe.execute()

    def release(self, ip: str, account: str) -> None:
        """Devuelve el intento reservado cuando no llegó a verificarse la contraseña."""
        for clave in self._keys(ip, account)[:2]:
            self._redis.eval(_DEVOLVER, 1, clave)

    def success(self, ip: str, account: str) -> None:
        ip_key, pair_key, _, known_key = self._keys(ip, account)
        with self._redis.pipeline() as pipe:
            pipe.delete(pair_key)
            pipe.eval(_DEVOLVER, 1, ip_key)
            pipe.sadd(known_key, rate_key(ip))
            pipe.expire(known_key, _TTL_IP_CONOCIDA)
            pipe.execute()

    def register_attempt(self, ip: str) -> int:
        """Límite de altas por IP, para frenar la creación masiva y la enumeración."""
        clave = f"rl:register:{rate_key(ip)}"
        with self._redis.pipeline() as pipe:
            pipe.incr(clave)
            pipe.expire(clave, self._window, nx=True)
            pipe.ttl(clave)
            total, _, ttl = pipe.execute()
        return max(int(ttl), 1) if total > self._max * FACTOR_GLOBAL else 0

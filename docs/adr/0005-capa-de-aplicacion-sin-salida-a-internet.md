# ADR-0005: Capa de aplicación sin salida a Internet

- Estado: aceptado
- Fecha: 2026-12-27

## Contexto
En el incidente, un host interno envió unos 49 GB a un nodo Tor por el puerto 443. Filtrar por puerto no lo habría evitado: es el mismo que usa el tráfico legítimo.

## Decisión
Las subredes de aplicación no tienen NAT ni ruta por defecto. Los servicios de AWS se alcanzan por endpoints privados, y el de S3 solo permite buckets de la propia cuenta.

## Alternativas descartadas
- **NAT con SG restrictivo:** los SG filtran por IP y puerto, no por dominio. Los destinos legítimos en la nube cambian de IP.
- **AWS Network Firewall con lista de dominios:** válido, pero añade coste y operación que el módulo base no necesita.

## Consecuencias
- Desaparece el camino usado para exfiltrar, y tampoco se pueden descargar imágenes de registros externos.
- La función de webhooks no puede alcanzar a terceros en AWS: `WEBHOOK_ALLOWED_HOSTS` va vacío. Activarla exige un proxy de salida con lista de destinos, que no está incluido.
- El DNS de AWS sigue disponible y no lo filtran ni los SG ni las NACL. La exfiltración por DNS requiere DNS Firewall, previsto como acción P2 en el plan de remediación.

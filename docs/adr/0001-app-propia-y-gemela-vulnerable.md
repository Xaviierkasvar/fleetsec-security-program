# ADR-0001: Aplicación propia con una gemela vulnerable separada

- Estado: aceptado
- Fecha: 2026-12-27

## Contexto
El pipeline exige cero hallazgos CRITICAL/HIGH, pero el VAPT necesita código explotable. En el mismo árbol, ambos requisitos se contradicen.

## Decisión
`app/` es la aplicación protegida y pasa todos los gates. `lab/vulnerable/` implementa el mismo contrato con fallas deliberadas, escucha solo en 127.0.0.1 y no se despliega. El pipeline la analiza en un job aparte que falla si las reglas **dejan de detectar** las fallas conocidas.

## Alternativas descartadas
- **OWASP Juice Shop:** no permite demostrar la corrección en código propio ni refleja el dominio FleetSec.
- **Suprimir hallazgos en una sola aplicación:** normaliza las excepciones y oculta fallas reales.

## Consecuencias
Hay dos implementaciones que mantener alineadas. A cambio, la exclusión del gate se compensa con una prueba de detección verificable.

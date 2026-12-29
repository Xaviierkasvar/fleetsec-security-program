# Respuesta al incidente INC-FLEETSEC-001

| Documento | Para quién |
|---|---|
| [resumen-ceo.md](resumen-ceo.md) | Dirección |
| [playbook.md](playbook.md) | Quien contiene el incidente |
| [iocs.md](iocs.md) | Detección e inteligencia |
| [attack-mapping.md](attack-mapping.md) | Detección y arquitectura |
| [rca.md](rca.md) | Ingeniería y auditoría |
| [plan-remediacion.md](plan-remediacion.md) | Dirección técnica |
| [threat-intel/](threat-intel/README.md) | Carga del Threat Intel Set |

`scripts/rehearse.sh` ensaya el playbook contra un AWS simulado (requiere Docker, AWS CLI v2, jq y Python 3). Incluye `scripts/check_scp.py`, que comprueba que la SCP de congelamiento deniega deshacer la contención y exime al rol de respuesta. `scripts/enrich.py` repite el enriquecimiento.

## Fuentes normativas y técnicas

- Plazo de 15 días hábiles: Circular Única de la SIC, Título V, numeral 2.1, literal f (ii). [Versión consultada: 29-09-2022](https://www.sic.gov.co/sites/default/files/normatividad/092022/T%C3%ADtulo%20V%20Versi%C3%B3n%2029-09-2022.pdf). No se encontró una modificación posterior del plazo; Legal debe confirmar la versión vigente.
- Deber de informar y sanciones: [Ley 1581 de 2012](http://www.secretariasenado.gov.co/senado/basedoc/ley_1581_2012.html), artículos 17 literal n y 23.
- Severidad y significado de los hallazgos: [GuardDuty, tipos de hallazgo de IAM](https://docs.aws.amazon.com/guardduty/latest/ug/guardduty_finding-types-iam.html).
- Conexiones que sobreviven a un cambio de SG: [Connection tracking en EC2](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html).
- NACL y DNS: [Network ACL basics](https://docs.aws.amazon.com/vpc/latest/userguide/nacl-basics.html).

# Threat Intel Set para GuardDuty

`fleetsec-threat-intel-set.txt` contiene las IP maliciosas confirmadas del incidente, una por línea, en formato `TXT` de GuardDuty. El formato no admite comentarios; el contexto está en [../iocs.md](../iocs.md). No incluye direcciones internas: 10.0.2.45 es un activo afectado, no una fuente de amenaza.

GuardDuty genera hallazgos de tipo `*.Custom` cuando hay actividad con estas IP. **No bloquea tráfico**: el bloqueo corresponde a NACL, WAF o Network Firewall.

## Carga con Terraform (recomendada)

**Alcance: solo la región principal** (`region`). En las demás regiones con GuardDuty, el conjunto no existe hasta cargarlo con la CLI, como se explica abajo.

El módulo `infra/modules/security-baseline` recibe el contenido del archivo en la variable `threat_intel_content`, valida cada línea y crea el `aws_guardduty_threatintelset`. Para actualizarlo se edita el TXT mediante PR y se aplica.

## Carga con AWS CLI (urgencia y demás regiones)

```bash
BUCKET=<bucket-privado-de-inteligencia>
REGION=us-east-1
aws s3 cp fleetsec-threat-intel-set.txt "s3://$BUCKET/threat-intel/fleetsec-threat-intel-set.txt"
DETECTOR_ID=$(aws guardduty list-detectors --region "$REGION" --query 'DetectorIds[0]' --output text)
aws guardduty create-threat-intel-set --region "$REGION" --detector-id "$DETECTOR_ID" \
  --name fleetsec-incident --format TXT --activate \
  --location "https://s3.amazonaws.com/$BUCKET/threat-intel/fleetsec-threat-intel-set.txt"
```

Comprobar que queda `ACTIVE`:

```bash
SET_ID=$(aws guardduty list-threat-intel-sets --region "$REGION" --detector-id "$DETECTOR_ID" --query 'ThreatIntelSetIds[0]' --output text)
aws guardduty get-threat-intel-set --region "$REGION" --detector-id "$DETECTOR_ID" --threat-intel-set-id "$SET_ID" --query Status
```

Tras cambiar el TXT hay que reactivarlo, porque GuardDuty no relee el archivo solo:

```bash
aws guardduty update-threat-intel-set --region "$REGION" --detector-id "$DETECTOR_ID" --threat-intel-set-id "$SET_ID" --activate
```

El conjunto es regional. Terraform cubre la principal; para cada una de las demás se repite `create-threat-intel-set` cambiando `REGION`. El archivo de S3 puede ser el mismo.

En la región principal, no crear con la CLI un conjunto que ya gestiona Terraform. Si se creó por urgencia, importarlo luego para evitar divergencias. Los de otras regiones quedan fuera de Terraform: registrarlos y actualizarlos a mano con cada cambio del TXT.

## Caducidad

Una salida Tor es infraestructura compartida y cambia de función. Revisar la lista cada 30 días con `ir/scripts/enrich.py` y retirar lo que ya no aplique.

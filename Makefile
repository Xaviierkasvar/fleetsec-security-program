.DEFAULT_GOAL := help
ENV_FILE ?= .env
LOGS = docker compose -f $(CURDIR)/docker-compose.yml logs --no-color --since 5m
.PHONY: help hooks test-hooks env up down test exploits exploits-secure sigma ir-rehearsal iac secrets gates semgrep sca dast report verify

help: ## Lista los comandos disponibles
	@grep -hE '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "%-14s %s\n", $$1, $$2}'

hooks: ## Instala los hooks de Git
	pre-commit install

test-hooks: ## Comprueba que los hooks bloquean secretos y mensajes inválidos
	./scripts/test-hooks.sh

env: ## Genera las variables locales con valores aleatorios
	./scripts/gen-env.sh

up: env ## Crea .env si falta, construye y levanta todo; espera a que esté sano
	docker compose up -d --build --wait

down: ## Detiene el entorno y borra sus datos
	docker compose down -v

test: ## Ejecuta las pruebas de seguridad contra PostgreSQL y Redis reales
	./tests/run.sh -q

exploits: ## Ataca el laboratorio: los 14 PoC deben explotarlo
	set -a; . $(abspath $(ENV_FILE)); set +a; \
	SEED_ADMIN_PASSWORD="$$LAB_SEED_ADMIN_PASSWORD" SEED_USER_PASSWORD="$$LAB_SEED_USER_PASSWORD" \
	POC_LOG_CMD="$(LOGS) lab" ./lab/exploits/run.sh

# Reiniciar Redis borra los intentos de login de una ejecución anterior.
exploits-secure: ## Repite los PoC contra la app segura: ninguno debe funcionar
	set -a; . $(abspath $(ENV_FILE)); set +a; docker compose restart redis && \
	docker compose up -d --wait redis app && \
	POC_LOG_CMD="$(LOGS) app" ./lab/exploits/run.sh --expect-blocked --base-url http://localhost:8000

sigma: ## Valida las reglas Sigma y las ejecuta contra eventos de prueba
	./detection/tests/run.sh

ir-rehearsal: ## Ensaya el playbook contra un AWS simulado
	./ir/scripts/rehearse.sh

iac: ## Valida Terraform, ejecuta sus pruebas y Checkov, y regenera las evidencias
	./infra/scripts/init.sh
	./infra/scripts/collect-evidence.sh

secrets: ## Busca secretos en el historial y en el árbol
	./security/tools/secretos.sh

gates: ## Prueba los gates y las reglas, y revisa supresiones, imágenes y workflows
	./security/tools/pruebas.sh
	./security/tools/politica.sh

semgrep: ## Analiza app/ y comprueba que las reglas detectan los fallos de lab/
	./security/semgrep/run.sh app
	./security/semgrep/run.sh lab

sca: ## Analiza las dependencias con Trivy
	./security/tools/sca.sh dependencias

dast: ## Ejecuta ZAP con sesión iniciada. Requiere el entorno detenido
	docker build -q -t fleetsec-app:local app
	./security/zap/run.sh

report: ## Regenera el informe VAPT en PDF
	./docs/vapt/build-pdf.sh

verify: secrets gates semgrep sca test sigma ir-rehearsal dast iac ## Ejecuta los controles locales, salvo la imagen y el SBOM. Requiere el entorno detenido

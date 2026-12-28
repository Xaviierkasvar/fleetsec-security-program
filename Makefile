.DEFAULT_GOAL := help
.PHONY: help hooks test-hooks env up down test sigma ir-rehearsal iac

help: ## Lista los comandos disponibles
	@grep -hE '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "%-14s %s\n", $$1, $$2}'

hooks: ## Instala los hooks de Git
	pre-commit install

test-hooks: ## Comprueba que los hooks bloquean secretos y mensajes inválidos
	./scripts/test-hooks.sh

env: ## Genera las variables locales con valores aleatorios
	./scripts/gen-env.sh

up: ## Construye y levanta el entorno completo; espera a que esté sano
	docker compose up -d --build --wait

down: ## Detiene el entorno y borra sus datos
	docker compose down -v

test: ## Ejecuta las pruebas de seguridad contra PostgreSQL y Redis reales
	./tests/run.sh -q

sigma: ## Valida las reglas Sigma y las ejecuta contra eventos de prueba
	./detection/tests/run.sh

ir-rehearsal: ## Ensaya el playbook contra un AWS simulado
	./ir/scripts/rehearse.sh

iac: ## Valida Terraform, ejecuta sus pruebas y Checkov, y regenera las evidencias
	./infra/scripts/init.sh
	./infra/scripts/collect-evidence.sh

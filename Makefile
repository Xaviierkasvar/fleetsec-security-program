.DEFAULT_GOAL := help
.PHONY: help hooks test-hooks

help: ## Lista los comandos disponibles
	@grep -hE '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "%-14s %s\n", $$1, $$2}'

hooks: ## Instala los hooks de Git
	pre-commit install

test-hooks: ## Comprueba que los hooks bloquean secretos y mensajes inválidos
	./scripts/test-hooks.sh

#!/usr/bin/env bash
# Valida Conventional Commits en la primera línea del mensaje.
set -euo pipefail
subject=$(head -n1 "$1")
re='^(feat|fix|docs|test|ci|build|chore|refactor|perf|security|revert)(\([a-z0-9-]+\))?!?: .{3,}$'
if [[ "$subject" =~ $re && ${#subject} -le 100 ]] || [[ "$subject" == Merge\ * ]]; then exit 0; fi
echo "Mensaje inválido: '$subject'" >&2
echo "Formato: tipo(alcance): descripción (máx. 100 caracteres)" >&2
exit 1

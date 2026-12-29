#!/usr/bin/env bash
# Genera informe-vapt.pdf desde informe-vapt.md con Pandoc en contenedor fijado
# por digest. Nota: la imagen fijada (pandoc/extra) incluye TeX Live, no Typst;
# por eso se usa el motor LaTeX incluido (pdflatex + Latin Modern), que resuelve
# acentos del español y evita depender de fuentes del sistema. fvextra ajusta el
# código para que no se corte. Portada, índice y secciones numeradas.
set -euo pipefail
cd "$(dirname "$0")"
IMG="pandoc/extra@sha256:71b049124b0a424bdaa89a7efb33c94f1d0fcde0801ebc6942a91bcd089fedbe"
cat > .header.tex <<'TEX'
\usepackage{fvextra}
\fvset{breaklines=true,breakanywhere=true}
\setlength{\emergencystretch}{3em}
\usepackage{etoolbox}
\AtBeginEnvironment{longtable}{\footnotesize}
\sloppy
% Cada sección empieza en página nueva: el resumen ejecutivo ocupa la suya.
\usepackage{titlesec}
\newcommand{\sectionbreak}{\clearpage}
TEX
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/data" -w /data "$IMG" \
  informe-vapt.md \
  --from gfm \
  --pdf-engine=pdflatex \
  --toc --toc-depth=2 --number-sections \
  -V papersize=a4 -V geometry:margin=2cm -V fontsize=10pt \
  -V colorlinks=true -V linkcolor=black -V toccolor=black \
  -H .header.tex \
  -o informe-vapt.pdf
rm -f .header.tex
echo "Generado: $PWD/informe-vapt.pdf"

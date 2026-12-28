import re

import pytest
import yaml

from fleetsec_gates.breakglass import CONTEXTO, EXIMIBLES
from fleetsec_gates.cambios import clasificar
from fleetsec_gates.comun import RAIZ
from fleetsec_gates.final import JOBS, evaluar

SI = {"completo": "false", "solo_break_glass": "false", "app": "true", "infra": "true", "lab": "true"}


def bloqueos(evento="pull_request", main=False, exime="", cambios=SI, **resultados):
    needs = {j: {"result": "success", "outputs": {}} for j in JOBS}
    needs["changes"]["outputs"] = cambios
    needs["exenciones"]["outputs"] = {"gates": exime}
    for j, r in resultados.items():
        needs[j.replace("_", "-")]["result"] = r
    return evaluar(needs, evento, main)[0]


def test_todo_correcto():
    assert bloqueos(issues="skipped") == []


@pytest.mark.parametrize("resultado", ["failure", "cancelled", "skipped"])
def test_cualquier_otro_resultado_bloquea(resultado):
    assert bloqueos(sast=resultado) == [f"sast: {resultado}"]


def test_omision_solo_si_el_pr_no_toca_el_area():
    assert bloqueos(iac="skipped", cambios={**SI, "infra": "false"}) == []
    assert bloqueos(iac="skipped")
    assert bloqueos(iac="skipped", evento="push", main=True, cambios={**SI, "infra": "false"})
    assert bloqueos(iac="skipped", cambios={})
    assert bloqueos(sca="skipped", cambios={**SI, "app": "false"})


def test_solicitud_sola_omite_analisis_pero_no_secretos():
    solo = {**SI, "solo_break_glass": "true"}
    assert bloqueos(sast="skipped", sca="skipped", iac="skipped", cambios=solo) == []
    assert bloqueos(secrets="skipped", cambios=solo)
    assert bloqueos(policy="skipped", cambios=solo)


def test_issues_solo_se_omiten_fuera_de_main():
    assert bloqueos(issues="skipped", evento="push", main=True)
    assert bloqueos(issues="skipped", evento="workflow_dispatch", main=False) == []


def test_break_glass_exime_solo_lo_listado():
    assert bloqueos(sca="failure", exime="sca") == []
    assert bloqueos(sca="failure", sast="failure", exime="sca") == ["sast: failure"]
    assert bloqueos(sca="cancelled", exime="sca")


@pytest.mark.parametrize("job", ["secrets", "policy", "gates-tests", "changes", "exenciones", "build"])
def test_nunca_eximibles(job):
    assert bloqueos(**{job: "failure"}, exime="secrets,policy,gates-tests,changes,exenciones,build")


def test_job_ausente_bloquea():
    assert evaluar({"sast": {"result": "success"}}, "pull_request", False, frozenset({"sast", "sca"}))[0] == ["sca: no figura en needs"]


def test_el_workflow_y_el_gate_conocen_los_mismos_jobs():
    jobs = yaml.safe_load((RAIZ / ".github/workflows/security.yml").read_text())["jobs"]
    # JOBS puede ir por detrás del workflow: en un PR el gate es el de main.
    assert JOBS <= set(jobs) - {"security-gate"} == set(jobs["security-gate"]["needs"])
    assert EXIMIBLES < JOBS
    assert CONTEXTO not in jobs
    assert all("timeout-minutes" in j and "permissions" in j for j in jobs.values())


def test_el_camino_critico_suma_15_minutos_o_menos():
    jobs = yaml.safe_load((RAIZ / ".github/workflows/security.yml").read_text())["jobs"]

    def total(nombre):
        previos = jobs[nombre].get("needs") or []
        previos = [previos] if isinstance(previos, str) else previos
        return jobs[nombre]["timeout-minutes"] + max(map(total, previos), default=0)

    assert total("security-gate") <= 15


def test_los_gates_se_ejecutan_desde_main():
    texto = (RAIZ / ".github/workflows/security.yml").read_text()
    # Solo las pruebas usan la copia del PR, en jobs sin ningún gate; lo demás sale de $GATES.
    propios = re.findall(r"(?<!GATES/)security/(?:tools|semgrep|zap)/\S+\.sh(?: \w+)?", texto)
    assert sorted(propios) == ["security/semgrep/run.sh lab", "security/tools/pruebas.sh"]
    jobs = yaml.safe_load(texto)["jobs"]
    for nombre in ("sast-lab", "gates-tests"):
        assert "$GATES" not in str(jobs[nombre])


def test_ningun_gate_comparte_cache_con_codigo_del_pr():
    """Una caché que escribe un job con código del PR puede alterar el gate que la restaura."""
    jobs = yaml.safe_load((RAIZ / ".github/workflows/security.yml").read_text())["jobs"]
    con_cache = {n: str(p["with"]["key"]) for n, j in jobs.items() for p in j["steps"] if "actions/cache" in p.get("uses", "")}
    assert set(con_cache) == {"sca", "image", "iac"}
    assert con_cache["iac"].split("-")[0] != con_cache["sca"].split("-")[0]
    assert "enable-cache: false" in (RAIZ / ".github/actions/preparar/action.yml").read_text()


SOL = "security/break-glass/requests/BG-20261227-01.yaml"


@pytest.mark.parametrize(
    ("cambios", "esperado"),
    [
        (None, {"completo": "true", "app": "true", "infra": "true"}),
        ([], {"completo": "true"}),
        ([("M", "docs/a.md")], {"completo": "false", "app": "false", "infra": "false", "solo_break_glass": "false"}),
        ([("M", "app/a.py")], {"app": "true", "infra": "false"}),
        ([("M", "security/gates/x.py")], {"completo": "true", "app": "true", "infra": "true"}),
        ([("M", ".github/workflows/security.yml")], {"completo": "true"}),
        ([("A", SOL)], {"solo_break_glass": "true", "app": "false", "completo": "false"}),
        ([("M", SOL)], {"solo_break_glass": "false"}),
        ([("A", SOL), ("M", "app/a.py")], {"solo_break_glass": "false", "app": "true"}),
    ],
)
def test_clasificacion(cambios, esperado):
    assert clasificar(cambios).items() >= esperado.items()

import pytest

from fleetsec_gates.comun import RAIZ, Supresiones
from fleetsec_gates.trivy import cvss3, directas_de, evaluar_imagen, evaluar_sca

NADA = Supresiones({"supresiones": []})


def informe(relacion, severidad="HIGH", **cvss):
    return {
        "Results": [{
            "Target": "app/uv.lock",
            "Packages": [{"Name": "paquete", "Version": "1.0", "Relationship": relacion}],
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-0001", "PkgName": "paquete", "InstalledVersion": "1.0",
                "Severity": severidad, "CVSS": {f: {"V3Score": n} for f, n in cvss.items()},
            }],
        }]
    }


@pytest.mark.parametrize(
    ("relacion", "nota", "bloquea"),
    [
        ("direct", 7.9, False),
        ("direct", 8.0, True),
        ("indirect", 8.0, False),
        ("indirect", 8.9, False),
        ("indirect", 9.0, True),
        (None, 7.9, False),
        (None, 8.0, True),
        ("unknown", 8.0, True),
    ],
)
def test_umbral_cvss(relacion, nota, bloquea):
    assert bool(evaluar_sca(informe(relacion, nvd=nota), NADA, {})[0]) is bloquea


@pytest.mark.parametrize(
    ("relacion", "severidad", "bloquea"),
    [
        ("direct", "MEDIUM", False),
        ("direct", "HIGH", True),
        ("direct", "UNKNOWN", True),
        ("indirect", "HIGH", False),
        ("indirect", "CRITICAL", True),
        ("indirect", "UNKNOWN", True),
        ("indirect", None, True),
    ],
)
def test_sin_cvss_decide_por_severidad(relacion, severidad, bloquea):
    assert bool(evaluar_sca(informe(relacion, severidad), NADA, {})[0]) is bloquea


def test_toma_la_puntuacion_mas_alta_entre_fuentes():
    assert cvss3({"CVSS": {"nvd": {"V3Score": 7.5}, "ghsa": {"V3Score": 8.1}, "otro": {"V40Score": 9.9}}}) == 8.1
    assert cvss3({"CVSS": {"ghsa": {"V40Score": 9.9}}}) is None


def test_bloquea_si_trivy_no_analizo_el_lock():
    assert "no informa como directas paquete" in evaluar_sca({"Results": []}, NADA, {"app/uv.lock": {"paquete"}})[0][0]
    assert evaluar_sca(informe("direct", nvd=1.0), NADA, {"app/uv.lock": {"paquete"}})[0] == []


def test_dos_resultados_con_el_mismo_target_no_se_pisan():
    grave, leve = informe("direct", nvd=9.8), informe("direct", nvd=1.0)
    for orden in ((grave, leve), (leve, grave)):
        junto = {"Results": [r for i in orden for r in i["Results"]]}
        assert len(evaluar_sca(junto, NADA, {"app/uv.lock": {"paquete"}})[0]) == 1


def test_trivy_no_carga_la_configuracion_del_repositorio():
    texto = (RAIZ / "security/tools/sca.sh").read_text()
    assert "-w /tmp" in texto and "--config /gates/tools/trivy-config.yaml" in texto
    assert texto.count("--ignorefile /dev/null") == 2


def test_supresion_vigente_y_vencida(supresion):
    datos = supresion(herramienta="trivy", regla="CVE-2026-0001", ambito=["paquete"])
    assert evaluar_sca(informe("direct", nvd=9.8), Supresiones(datos), {})[0] == []
    datos = supresion(herramienta="trivy", regla="CVE-2026-0001", ambito=["paquete"], vence_en=-1)
    assert evaluar_sca(informe("direct", nvd=9.8), Supresiones(datos), {})[0]


def test_imagen():
    def img(sev, **extra):
        return {"Results": [{"Class": "os-pkgs", "Vulnerabilities": [
            {"VulnerabilityID": "CVE-1", "PkgName": "libc6", "Severity": sev, **extra}]}]}

    assert evaluar_imagen(img("CRITICAL"), NADA)[0]
    assert evaluar_imagen(img("HIGH"), NADA)[0] == []
    assert evaluar_imagen(img("HIGH", FixedVersion="2.0"), NADA)[0]
    assert evaluar_imagen(img("MEDIUM", FixedVersion="2.0"), NADA)[0] == []
    bloqueos, notas = evaluar_imagen(img("UNKNOWN"), NADA)
    assert bloqueos == [] and any("AVISO" in n and "libc6" in n for n in notas)
    assert not any("AVISO" in n for n in evaluar_imagen(img("LOW"), NADA)[1])
    assert "sin analizar" in evaluar_imagen({"Results": []}, NADA)[0][0]


def test_directas_normaliza_extras_y_versiones(tmp_path):
    f = tmp_path / "pyproject.toml"
    f.write_text('[project]\ndependencies = ["psycopg[binary]>=3", "Pydantic_Settings~=2.0", "redis"]\n')
    assert directas_de(f) == {"psycopg", "pydantic-settings", "redis"}

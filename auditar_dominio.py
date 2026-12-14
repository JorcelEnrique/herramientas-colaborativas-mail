from datetime import datetime
import platform
import re
import socket
import subprocess
import sys

def verificar_conectividad_dns(host: str = "8.8.8.8", puerto: int = 53, timeout: float = 3.0) -> bool:
    """Verifica si existe salida de red hacia servidores DNS antes de iniciar la auditoría."""
    try:
        with socket.create_connection((host, puerto), timeout=timeout):
            return True
    except OSError:
        return False

def ejecutar_nslookup(tipo_registro: str, objetivo: str, timeout: int = 8) -> str:
    """
    Ejecuta una consulta DNS mediante la utilidad nativa nslookup.
    Compatible con Windows y distribuciones Linux (Ubuntu/Debian en GitHub Actions).
    """
    comando = ["nslookup", f"-type={tipo_registro}", objetivo]
    try:
        resultado = subprocess.run(
            comando,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace"
        )

        return f"{resultado.stdout}\n{resultado.stderr}"
    except subprocess.TimeoutExpired:
        return "ERROR_TIMEOUT"
    except FileNotFoundError:
        return "ERROR_NO_NSLOOKUP"
    except Exception as error:
        return f"ERROR_INESPERADO: {error}"

def extraer_registros_mx(salida_nslookup: str) -> list[str]:
    """Extrae los servidores intercambiadores de correo (MX) desde la salida de nslookup."""
    if salida_nslookup.startswith("ERROR_"):
        return []

    servidores_mx = []

    patron_mx = re.compile(
        r"mail exchanger\s*=\s*(?:(\d+)\s+)?([a-zA-Z0-9.-]+)",
        re.IGNORECASE
    )

    patron_pref = re.compile(
        r"MX preference\s*=\s*(\d+).*?mail exchanger\s*=\s*([a-zA-Z0-9.-]+)",
        re.IGNORECASE
    )

    for linea in salida_nslookup.splitlines():
        match_pref = patron_pref.search(linea)
        if match_pref:
            prioridad = match_pref.group(1)
            servidor = match_pref.group(2).rstrip(".")
            servidores_mx.append(f"[Prioridad {prioridad}] {servidor}")
            continue

        match_mx = patron_mx.search(linea)
        if match_mx:
            prioridad = match_mx.group(1) if match_mx.group(1) else "N/A"
            servidor = match_mx.group(2).rstrip(".")
            servidores_mx.append(f"[Prioridad {prioridad}] {servidor}")

    return list(dict.fromkeys(servidores_mx))

def extraer_politica_txt(salida_nslookup: str, prefijo_politica: str) -> str | None:
    """
    Extrae y reconstruye registros TXT específicos (como v=spf1 o v=DMARC1),
    uniendo cadenas divididas por DNS en bloques de 255 caracteres.
    """
    if salida_nslookup.startswith("ERROR_"):
        return None

    cadenas_entre_comillas = re.findall(r'"([^"]*)"', salida_nslookup)
    if cadenas_entre_comillas:

        texto_reconstruido = "".join(cadenas_entre_comillas)

        indice = texto_reconstruido.lower().find(prefijo_politica.lower())
        if indice != -1:
            subcadena = texto_reconstruido[indice:]

            for posible_fin in ["v=spf1", "v=DMARC1", "google-site-verification", "MS=", "v=DKIM1"]:
                if posible_fin.lower() != prefijo_politica.lower():
                    pos = subcadena.lower().find(posible_fin.lower(), len(prefijo_politica))
                    if pos != -1:
                        subcadena = subcadena[:pos]
            return subcadena.strip()

    for linea in salida_nslookup.splitlines():
        if prefijo_politica.lower() in linea.lower():
            limpia = re.sub(r"^.*?text\s*=\s*", "", linea, flags=re.IGNORECASE).strip()
            return limpia.strip('"')

    return None

def evaluar_nivel_seguridad(tiene_mx: bool, spf: str | None, dmarc: str | None) -> tuple[str, str]:
    """
    Clasifica el nivel de protección contra spoofing/phishing según estándares RFC 7208 y RFC 7489.
    """
    if not tiene_mx:
        return "SIN SERVICIO DE CORREO (NO MX)", "El dominio no publica servidores de recepción."

    if spf and dmarc:
        dmarc_lower = dmarc.lower()
        if "p=reject" in dmarc_lower:
            return (
                "ALTO (PROTECCIÓN ESTRICTA)",
                "SPF activo y DMARC con política p=reject (rechaza correos suplantados)."
            )
        if "p=quarantine" in dmarc_lower:
            return (
                "MEDIO-ALTO (PROTECCIÓN ACTIVA)",
                "SPF activo y DMARC con política p=quarantine (envía sospechosos a spam)."
            )
        if "p=none" in dmarc_lower:
            return (
                "MEDIO (SOLO MONITOREO)",
                "SPF activo, pero DMARC está en modo pasivo (p=none); no bloquea spoofing."
            )
        return (
            "MEDIO (CONFIGURACIÓN PARCIAL)",
            "SPF y DMARC detectados, requiere revisión de etiqueta de política (p=)."
        )

    if spf and not dmarc:
        return (
            "BAJO-MEDIO (VULNERABLE A SPOOFING DE CABECERA)",
            "Posee SPF, pero carece de registro DMARC para validar alineación de dominio."
        )

    return (
        "CRÍTICO (SIN AUTENTICACIÓN)",
        "No se detectaron políticas SPF ni DMARC; alto riesgo de suplantación de identidad."
    )


def auditar_dominio(dominio: str) -> dict:
    """Orquesta la auditoría completa (MX, SPF y DMARC) para un dominio dado."""
    dominio_limpio = dominio.strip().lower()

    raw_mx = ejecutar_nslookup("mx", dominio_limpio)
    lista_mx = extraer_registros_mx(raw_mx)

    raw_txt = ejecutar_nslookup("txt", dominio_limpio)
    politica_spf = extraer_politica_txt(raw_txt, "v=spf1")

    raw_dmarc = ejecutar_nslookup("txt", f"_dmarc.{dominio_limpio}")
    politica_dmarc = extraer_politica_txt(raw_dmarc, "v=DMARC1")

    nivel, diagnostico = evaluar_nivel_seguridad(
        tiene_mx=len(lista_mx) > 0,
        spf=politica_spf,
        dmarc=politica_dmarc
    )

    return {
        "dominio": dominio_limpio,
        "mx": lista_mx,
        "spf": politica_spf,
        "dmarc": politica_dmarc,
        "nivel": nivel,
        "diagnostico": diagnostico
    }

def imprimir_reporte(resultados: list[dict]) -> None:
    """Imprime un informe técnico legible en consola con los hallazgos de seguridad."""
    ancho = 78
    print("=" * ancho)
    print(" AUDITORÍA DE SEGURIDAD DNS PARA INFRAESTRUCTURA DE CORREO ELECTRÓNICO")
    print(f" Sistema Operativo : {platform.system()} {platform.release()} | Python {platform.python_version()}")
    print(f" Fecha de Ejecución: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * ancho)

    for res in resultados:
        print(f"\n[+] DOMINIO EVALUADO : {res['dominio'].upper()}")
        print("-" * ancho)

        if res["mx"]:
            print(f"  * Servidores MX    : {len(res['mx'])} encontrados")
            for mx in res["mx"][:3]:
                print(f"      - {mx}")
        else:
            print("  * Servidores MX    : [NO DETECTADOS]")

        print(f"  * Política SPF     : {res['spf'] if res['spf'] else '[NO CONFIGURADO]'}")
        print(f"  * Política DMARC   : {res['dmarc'] if res['dmarc'] else '[NO CONFIGURADO]'}")
        print(f"  * Nivel Seguridad  : {res['nivel']}")
        print(f"  * Diagnóstico      : {res['diagnostico']}")

    print("\n" + "=" * ancho)
    print(" Auditoría finalizada exitosamente.")
    print("=" * ancho)

def main() -> int:
    dominios_objetivo = ["gmail.com", "outlook.com", "unh.edu.pe"]

    if not verificar_conectividad_dns():
        print("[ADVERTENCIA] No se detectó conectividad directa al puerto DNS 53.", file=sys.stderr)
        print("Verifique su conexión a Internet antes de ejecutar consultas en vivo.", file=sys.stderr)
        return 1

    resultados = [auditar_dominio(dom) for dom in dominios_objetivo]
    imprimir_reporte(resultados)
    return 0

if __name__ == "__main__":
    sys.exit(main())

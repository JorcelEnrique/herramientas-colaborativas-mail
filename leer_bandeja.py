import os
import imaplib
import email
from email.header import decode_header
from datetime import datetime


def decodificar_texto(valor_encabezado: str | None) -> str:
    """Decodifica encabezados MIME (Asunto, Remitente) a texto legible UTF-8."""
    if not valor_encabezado:
        return "(Sin información)"
    partes_decodificadas = []
    for fragmento, codificacion in decode_header(valor_encabezado):
        if isinstance(fragmento, bytes):
            charset = codificacion if codificacion else "utf-8"
            try:
                partes_decodificadas.append(fragmento.decode(charset, errors="replace"))
            except LookupError:
                partes_decodificadas.append(fragmento.decode("utf-8", errors="replace"))
        else:
            partes_decodificadas.append(str(fragmento))
    return "".join(partes_decodificadas).strip()


def obtener_datos_simulados(filtro_asunto: str = "", solo_no_leidos: bool = True) -> list[dict]:
    """Genera mensajes simulados de un entorno de ingeniería para pruebas y CI/CD."""
    correos_base = [
        {
            "id": "101",
            "remitente": "Jorcel Enrique <jorcel.lider@unh.edu.pe>",
            "asunto": "[CI/CD] Revisión de Pull Request - Módulo 1",
            "fecha": "14 Dec 2026 09:15:22 -0500",
            "leido": False,
        },
        {
            "id": "102",
            "remitente": "Alertas Servidor <devops@sistemas-unh.org>",
            "asunto": "[ALERTA] Latencia elevada en nodo IMAP secundario",
            "fecha": "14 Dec 2026 10:42:05 -0500",
            "leido": False,
        },
        {
            "id": "103",
            "remitente": "Jhon Espezua <jhon.dev@unh.edu.pe>",
            "asunto": "Acta de reunión: Arquitectura de correo colaborativo",
            "fecha": "13 Dec 2026 18:30:00 -0500",
            "leido": True,
        },
        {
            "id": "104",
            "remitente": "GitHub Actions <notifications@github.com>",
            "asunto": "[herramientas-colaborativas-mail] Build #14 exitoso",
            "fecha": "14 Dec 2026 11:05:49 -0500",
            "leido": False,
        },
    ]

    resultados = []
    for correo in correos_base:
        if solo_no_leidos and correo["leido"]:
            continue
        if filtro_asunto and filtro_asunto.lower() not in correo["asunto"].lower():
            continue
        resultados.append(correo)
    return resultados


def leer_bandeja(
    filtro_asunto: str = "",
    solo_no_leidos: bool = True,
    limite: int = 10,
    modo_simulacion: bool = True,
) -> list[dict]:
    """
    Conecta mediante IMAP sobre SSL/TLS al servidor de correo, filtra mensajes
    y retorna una lista estructurada con remitente, fecha y asunto decodificado.
    """
    print("=" * 78)
    print("MÓDULO 2: LECTOR AUTOMATIZADO DE BANDEJA DE ENTRADA (IMAP4_SSL)")
    print(f"Fecha de ejecución : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Modo de operación  : {'SIMULACIÓN (Entorno seguro)' if modo_simulacion else 'PRODUCCIÓN (IMAP Real)'}")
    print(f"Filtro aplicado    : {'Solo no leídos' if solo_no_leidos else 'Todos'}"
          f"{f' | Asunto contiene: {filtro_asunto}' if filtro_asunto else ''}")
    print("=" * 78)

    mensajes_procesados: list[dict] = []

    if modo_simulacion:
        mensajes_procesados = obtener_datos_simulados(filtro_asunto, solo_no_leidos)[:limite]
    else:
        servidor_imap = os.getenv("IMAP_SERVER", "imap.gmail.com")
        usuario = os.getenv("EMAIL_USER")
        password = os.getenv("EMAIL_PASS")

        if not usuario or not password:
            raise ValueError(
                "Error de configuración: Defina las variables de entorno EMAIL_USER y EMAIL_PASS."
            )

        conexion = None
        try:
            conexion = imaplib.IMAP4_SSL(servidor_imap, 993)
            conexion.login(usuario, password)
            conexion.select("INBOX", readonly=True)

            criterio_busqueda = "UNSEEN" if solo_no_leidos else "ALL"
            estado, datos = conexion.search(None, criterio_busqueda)

            if estado != "OK" or not datos[0]:
                print("No se encontraron mensajes que coincidan con el criterio.")
                return []

            ids_correos = datos[0].split()[-limite:]

            for num_id in reversed(ids_correos):
                estado_fetch, datos_mensaje = conexion.fetch(num_id, "(RFC822)")
                if estado_fetch != "OK":
                    continue

                for parte in datos_mensaje:
                    if isinstance(parte, tuple):
                        mensaje_email = email.message_from_bytes(parte[1])
                        asunto = decodificar_texto(mensaje_email.get("Subject"))
                        remitente = decodificar_texto(mensaje_email.get("From"))
                        fecha = decodificar_texto(mensaje_email.get("Date"))

                        if filtro_asunto and filtro_asunto.lower() not in asunto.lower():
                            continue

                        mensajes_procesados.append(
                            {
                                "id": num_id.decode("utf-8"),
                                "remitente": remitente,
                                "asunto": asunto,
                                "fecha": fecha,
                                "leido": not solo_no_leidos,
                            }
                        )
        except imaplib.IMAP4.error as err_imap:
            print(f"[ERROR IMAP] Fallo de autenticación o protocolo: {err_imap}")
            return []
        except Exception as err_gral:
            print(f"[ERROR DE CONEXIÓN] No se pudo completar la lectura: {err_gral}")
            return []
        finally:
            if conexion is not None:
                try:
                    conexion.close()
                    conexion.logout()
                except Exception:
                    pass

    if not mensajes_procesados:
        print("Resultado: 0 mensajes encontrados con los filtros indicados.")
    else:
        print(f"Total de mensajes recuperados: {len(mensajes_procesados)}\n")
        for idx, msg in enumerate(mensajes_procesados, start=1):
            print(f"[{idx}] ID: {msg['id']} | Fecha: {msg['fecha']}")
            print(f"    De     : {msg['remitente']}")
            print(f"    Asunto : {msg['asunto']}")
            print("-" * 78)

    return mensajes_procesados


if __name__ == "__main__":
    leer_bandeja(filtro_asunto="", solo_no_leidos=True, limite=5, modo_simulacion=True)
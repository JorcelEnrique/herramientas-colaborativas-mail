import os
import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText


def crear_mensaje(remitente: str, destinatario: str, asunto: str, cuerpo_html: str) -> MIMEMultipart:
    """Construye un correo electrónico con estructura MIME y contenido HTML."""
    mensaje = MIMEMultipart("alternative")
    mensaje["From"] = remitente
    mensaje["To"] = destinatario
    mensaje["Subject"] = asunto
    mensaje.attach(MIMEText(cuerpo_html, "html", "utf-8"))
    return mensaje


def enviar_notificacion(destinatario: str, asunto: str, cuerpo_html: str, modo_simulacion: bool = True) -> bool:
    """
    Envía un correo electrónico mediante protocolo SMTP con cifrado STARTTLS.
    Las credenciales se obtienen de variables de entorno para evitar fugas en el repositorio.
    """
    servidor_smtp = os.getenv("SMTP_SERVER", "smtp.gmail.com")
    puerto_smtp = int(os.getenv("SMTP_PORT", "587"))
    remitente = os.getenv("EMAIL_USER", "equipo.sistemas@unh.edu.pe")
    password = os.getenv("EMAIL_PASS", "")

    mensaje = crear_mensaje(remitente, destinatario, asunto, cuerpo_html)

    if modo_simulacion or not password:
        print("=== MODO SIMULACIÓN SMTP ===")
        print(f"Servidor destino : {servidor_smtp}:{puerto_smtp} (STARTTLS)")
        print(f"De               : {remitente}")
        print(f"Para             : {destinatario}")
        print(f"Asunto           : {asunto}")
        print("Estado           : Mensaje MIME construido y validado correctamente.")
        return True

    with smtplib.SMTP(servidor_smtp, puerto_smtp) as servidor:
        servidor.starttls()
        servidor.login(remitente, password)
        servidor.send_message(mensaje)
        print(f"Correo enviado exitosamente a {destinatario}")
    return True


if __name__ == "__main__":
    html_ejemplo = """
    <html>
      <body>
        <h2>Reporte Automático - Proyecto Herramientas Colaborativas</h2>
        <p>El flujo de integración continua se ejecutó correctamente.</p>
      </body>
    </html>
    """
    enviar_notificacion(
        destinatario="docente.sistemas@unh.edu.pe",
        asunto="Prueba automatizada SMTP - Grupo Mail",
        cuerpo_html=html_ejemplo,
        modo_simulacion=True,
    )

Phishing Metadata Tool
======================

[English](README.md) | [Español](README.es.md)

Analiza adjuntos de correo electrónico y sus cabeceras para puntuar el riesgo
de phishing de 0 a 100, en texto o JSON.

Funciona 100% en local. La única petición de red es un hash a VirusTotal cuando
se proporciona una clave de API; el archivo nunca se sube.

<p align="center">
  <img src="docs/screenshot.png" alt="Interfaz de Phishing Metadata Tool">
</p>

Qué hace
--------

Lee dos fuentes y las compara:

- El adjunto: autor, comentarios, productor, título.
- El correo: From, Received-SPF, DKIM-Signature, Authentication-Results,
  Reply-To, Return-Path.

Notas técnicas
----------------

- Lee las cabeceras del mensaje: SPF, DKIM, DMARC, Reply-To, Return-Path,
  Authentication-Results, List-Id, Resent-*.
- Un SPF válido, un autor por defecto de Word o un Reply-To de lista con prueba
  consistente se reportan como notas de cero puntos, no como hallazgos.
- Antes de que una cabecera rebaje un hallazgo tiene que ser estructuralmente
  válida: DKIM con todas las etiquetas RFC 6376, ARC-Seal sin cv=fail,
  Resent-Date interpretable como fecha RFC 5322.
- Mira dentro del archivo: macros, contenido activo de PDF, .lnk reales (no por
  extensión), .url, archivos comprimidos, ejecutables, scripts de texto.
- Cada elemento del score aparece con su +N; el informe lleva SHA-256, tamaño,
  versión de la herramienta y fecha local con desfase.

Instalación
-----------

    py -m pip install git+https://github.com/n0hupsec/phishing_metadata_tool.git

Uso
---

    phishing-tool --files adjunto.docx --eml mensaje.eml

    phishing-tool --eml mensaje.eml          # analiza todos los adjuntos

    phishing-tool --files adjunto.docx --eml mensaje.eml --format json

    py -m phishing_metadata_tool.gui         # interfaz gráfica

Un ejemplo completo de detección de VBA con el informe que produce está en
docs/vba-example.md.

Licencia
--------

[MIT](LICENSE)

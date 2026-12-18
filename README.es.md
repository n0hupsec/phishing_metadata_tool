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

La puntuación sale de los metadatos, las cabeceras SMTP (SPF, DKIM, DMARC) y la
estructura del adjunto (macros, contenido activo de PDF, accesos directos,
archivos comprimidos, mensajes anidados, ejecutables, scripts de texto).

Notas técnicas
----------------

- La puntuación es la suma de hallazgos ponderados, acotada a 0-100. Las señales
  atenuantes (SPF válido, autor por defecto de Word, Reply-To de lista) se reportan
  como notas de cero puntos, no como hallazgos.
- Misma entrada, misma puntuación. Sin acceso a red salvo que se pase
  `--api-key`, y entonces solo viaja el SHA-256.
- Cada archivo se analiza en un proceso hijo con un límite de 30 segundos; un
  cuelgue o un cierre del parser no puede tumbar el proceso principal.
- Las cabeceras DKIM, ARC y Resent deben ser estructuralmente válidas
  (etiquetas RFC 6376, ARC-Seal cv, fecha RFC 5322) antes de rebajar un hallazgo.
- Los informes JSON llevan `schema_version`, SHA-256, tamaño, versión de la
  herramienta y fecha local con desfase.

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

MIT

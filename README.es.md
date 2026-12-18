Phishing Metadata Tool
======================

[English](README.md) | [Espanol](README.es.md)

Analiza adjuntos de correo electronico y sus cabeceras para puntuar el riesgo
de phishing de 0 a 100, en texto o JSON.

Funciona 100% en local. La unica peticion de red es un hash a VirusTotal cuando
se proporciona una clave de API; el archivo nunca se sube.

<p align="center">
  <img src="docs/screenshot.png" alt="Interfaz de Phishing Metadata Tool">
</p>

Que hace
--------

Lee dos fuentes y las compara:

- El adjunto: autor, comentarios, productor, titulo.
- El correo: From, Received-SPF, DKIM-Signature, Authentication-Results,
  Reply-To, Return-Path.

La puntuacion sale de los metadatos, las cabeceras SMTP (SPF, DKIM, DMARC) y la
estructura del adjunto (macros, contenido activo de PDF, accesos directos,
archivos comprimidos, mensajes anidados, ejecutables, scripts de texto).

Instalacion
-----------

    py -m pip install git+https://github.com/n0hupsec/phishing_metadata_tool.git

Uso
---

    phishing-tool --files adjunto.docx --eml mensaje.eml

    phishing-tool --eml mensaje.eml          # analiza todos los adjuntos

    phishing-tool --files adjunto.docx --eml mensaje.eml --format json

    py -m phishing_metadata_tool.gui         # interfaz grafica

Un ejemplo completo de deteccion de VBA con el informe que produce esta en
docs/vba-example.md.

Licencia
--------

MIT

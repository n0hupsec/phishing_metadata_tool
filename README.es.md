Phishing Metadata Tool
======================

[English](README.md) | [Espanol](README.es.md)

Analiza adjuntos de correo electronico y sus cabeceras para puntuar el riesgo de phishing de 0 a 100, en texto o JSON.

<p align="center">
  <img src="docs/screenshot.png" alt="Interfaz de Phishing Metadata Tool">
</p>

Que hace
--------

Lee dos fuentes y las compara:

- El adjunto: autor, comentarios, productor, titulo.
- El correo: From, Received-SPF, DKIM-Signature, Authentication-Results, Reply-To, Return-Path.

Las combinaciones sospechosas suben la puntuacion: el dominio del remitente no coincide con el autor del adjunto, DKIM ausente o invalido, SPF fallido, DMARC fallido, Reply-To o Return-Path desalineados con el remitente, extension ejecutable, doble extension, override derecha-a-izquierda en el nombre, lenguaje de urgencia escondido en los metadatos.

El adjunto tambien se inspecciona por dentro: macros VBA (se reporta la macro, y las llamadas sospechosas dentro de ella suben la puntuacion), contenido activo de PDF (JavaScript, OpenAction, Launch, ficheros embebidos), accesos directos de Windows (`.lnk` interpretado con el formato MS-SHLLINK para exponer el destino, los argumentos y los nombres de shell items; `.url` comprobado por esquemas `file:`, `javascript:` y `data:`), documentos de Office con contrasena y archivos cifrados, adjuntos anidados (un zip dentro del correo que lleva un ejecutable, o un correo entero pegado dentro de otro correo) y ejecutables portables (firma Authenticode embebida con firmante y emisor, y secciones de entropia alta que apuntan a empaquetado).

Los scripts de texto (.bat, .cmd, .vbs, .js, .ps1, .hta, .wsf) se leen y se buscan comandos peligrosos, de modo que un script benigno no se juzga solo por su extension.

Los autores que Word y Acrobat escriben por defecto se reportan como notas en lugar de hallazgos, la ausencia de DKIM es una nota cuando el dominio remitente pasa SPF, y la comparacion de dominios admite subdominios de la misma organizacion. Los desajustes de Reply-To y Return-Path son notas en correo de lista solo cuando List-Id apunta a un dominio relacionado y hay una cabecera de lista companera. Los fallos de SPF son notas en correo reenviado cuando Resent-Date acompania a Resent-From o cuando la cadena ARC (ARC-Authentication-Results y ARC-Seal) esta intacta. Una cabecera Precedence o List-Id suelta no suprime un hallazgo.

Se pueden ejecutar reglas YARA opcionales contra cada archivo con ``--yara-rules``; hay dos reglas de ejemplo en ``rules/``.

Un ejemplo completo de deteccion de VBA con el informe que produce esta en [docs/vba-example.md](docs/vba-example.md).

Si se proporciona una clave de API de VirusTotal, el archivo se consulta por SHA-256 y no se sube nada.

Instalacion
-----------

    py -m pip install git+https://github.com/n0hupsec/phishing_metadata_tool.git

Uso
---

Linea de comandos:

    phishing-tool --files adjunto.docx --eml mensaje.eml

    phishing-tool --files a.docx b.pdf c.bat --eml mensaje.eml --format json --output informe.json

Documentos de Office con contrasena y reglas YARA opcionales:

    phishing-tool --files locked.docm --password SECRET --yara-rules rules

Interfaz grafica:

    py -m phishing_metadata_tool.gui

Licencia
--------

MIT

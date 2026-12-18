Phishing Metadata Tool
======================

[English](README.md) | [Espanol](README.es.md)

Analisis forense de adjuntos de correo electronico. Correlaciona los metadatos del adjunto con las cabeceras SMTP y devuelve una puntuacion de riesgo de 0 a 100, en texto o JSON.

Que hace
--------

Se leen dos fuentes y se comparan:

1. El adjunto: autor, comentarios, productor, titulo.
2. El correo: From, Received-SPF, DKIM-Signature.

Las combinaciones sospechosas suben la puntuacion: el dominio del remitente no coincide con el dominio del autor del adjunto, falta la cabecera DKIM, SPF fallido, extension ejecutable, lenguaje de urgencia escondido en los metadatos.

Caracteristicas
---------------

- Extraccion de metadatos para DOCX, PDF y OLE antiguo (.doc, .xls, .ppt)
- Analisis de cabeceras SMTP: From, To, Subject, Received-SPF, DKIM-Signature, Reply-To, Return-Path
- Deteccion de Domain Mismatch entre remitente y autor del adjunto
- Deteccion de extensiones peligrosas: .exe .bat .cmd .com .scr .pif .msi .vbs .vbe .js .jse .wsf .hta .ps1 .psm1 .lnk .jar .reg .chm .iso
- Deteccion de doble extension y override derecha-a-izquierda en el nombre
- Comprobaciones de alineacion DMARC, Reply-To y Return-Path
- Puntuacion de riesgo 0-100 con bandas de severidad
- Consulta opcional a VirusTotal por SHA-256; el archivo nunca se sube
- Informes en texto y JSON, con salida opcional a fichero
- Interfaz grafica en Tkinter con tabla de resultados

Requisitos
----------

Python 3.10 o superior. En Windows los bindings de magic vienen de python-magic-bin. En Linux y macOS vienen de python-magic mas la libreria de sistema libmagic.

Instalacion
-----------

Desde un clon:

    py -m pip install .

Directamente desde el repositorio:

    py -m pip install git+https://github.com/n0hupsec/phishing_metadata_tool.git

Instalacion editable con los tests:

    py -m pip install -e ".[dev]"

Uso
---

Linea de comandos:

    phishing-tool --files adjunto.docx --eml mensaje.eml

Varios adjuntos, informe JSON escrito a fichero:

    phishing-tool --files a.docx b.pdf c.bat --eml mensaje.eml --format json --output informe.json

Opciones:

    --files         uno o mas archivos a analizar
    --eml           mensaje .eml de origen para correlacionar cabeceras
    --api-key       clave de API de VirusTotal (o variable VT_API_KEY)
    --format        text (por defecto) o json
    --output, -o    escribe el informe a fichero en vez de stdout

Interfaz grafica:

    py -m phishing_metadata_tool.gui

El codigo de salida es 1 si algun archivo no se pudo analizar, 0 en caso contrario.

VirusTotal
----------

Las consultas son solo por hash. Se pide el SHA-256 del archivo a /api/v3/files/{hash} y el contenido nunca sale del host. Los hashes desconocidos se reportan como unknown y no se suben.

La clave se pasa con la variable de entorno VT_API_KEY o con --api-key.

Puntuacion
----------

| Senal | Puntos |
| --- | --- |
| Extension peligrosa | +50 |
| Doble extension | +45 |
| Override derecha-a-izquierda en el nombre | +45 |
| Domain mismatch | +40 |
| SPF fallido | +30 |
| DMARC fallido | +30 |
| Firma DKIM invalida | +25 |
| Reply-To distinto del remitente | +25 |
| DKIM ausente | +20 |
| Autor generico | +20 |
| Lenguaje de urgencia | +15 |
| SPF softfail | +15 |
| Return-Path distinto del remitente | +10 |
| Deteccion en VirusTotal | +10 por motor, tope 50 |
| Sin metadatos utiles | +5 |

Bandas: 0 seguro, 1-29 bajo, 30-69 sospechoso, 70-100 peligroso.

Estructura del proyecto
-----------------------

    phishing_metadata_tool/
      __init__.py
      main.py          punto de entrada de linea de comandos
      gui.py           interfaz Tkinter
      assets/          icono de la aplicacion
      core/
        extract.py     metadatos de adjuntos
        headers.py     analisis de cabeceras SMTP
        scoring.py     modelo de riesgo
        virustotal.py  consulta solo por hash
        report.py      construccion y render del informe
    tests/
      test_scoring.py
      test_gui_smoke.py
      malicious/       adjuntos y mensajes de muestra
    tools/
      make_icon.py     regenera el icono de la aplicacion (necesita Pillow)

Tests
-----

    py -m pip install -e ".[dev]"
    py -m pytest -q

Icono
-----

    py -m pip install -e ".[icon]"
    py tools/make_icon.py

Autor
-----

n0hupsec - https://github.com/n0hupsec

Licencia
--------

MIT

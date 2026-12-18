Phishing Metadata Tool v2.1
============================

[English](README.md) | [Espanol](README.es.md)

Analisis forense de adjuntos de correo electronico. Correlaciona los metadatos del archivo con las cabeceras SMTP y devuelve una puntuacion de riesgo de 0 a 100.

Que hace
--------

La herramienta lee dos fuentes y las compara:

1. El adjunto: autor, comentarios, productor, titulo.
2. El correo: From, Received-SPF, DKIM-Signature.

Cuando el dominio del autor del archivo no coincide con el del remitente, la puntuacion sube. Lo mismo con una cabecera DKIM ausente, un SPF fallido, extensiones ejecutables y lenguaje de urgencia escondido en los metadatos.

Caracteristicas
---------------

- Extraccion de metadatos para DOCX, PDF y OLE
- Analisis de cabeceras SMTP (SPF, DKIM)
- Deteccion de Domain Mismatch entre remitente y autor del archivo
- Deteccion de extensiones peligrosas (.exe, .bat, .vbs, .js, .ps1, .lnk)
- Puntuacion de riesgo 0-100 con bandas de severidad
- Consulta opcional a VirusTotal
- Interfaz grafica en Tkinter

Requisitos
----------

Python 3.10 o superior. En Windows los bindings de magic vienen de python-magic-bin. En Linux y macOS vienen de python-magic mas la libreria de sistema libmagic.

Instalacion
-----------

    py -m pip install -r requirements.txt

O instala el paquete con su entry point de consola:

    py -m pip install .

    phishing-tool --files archivo.docx --eml correo.eml

Uso
---

Interfaz grafica:

    py src\gui.py

Linea de comandos:

    py src\main.py --files archivo.docx --eml correo.eml

Varios adjuntos y consulta a VirusTotal:

    py src\main.py --files a.docx b.pdf c.bat --eml correo.eml --api_key TU_CLAVE

La clave tambien puede venir de la variable de entorno VT_API_KEY.

Puntuacion
----------

| Senal | Puntos |
| --- | --- |
| Domain mismatch | +40 |
| Extension peligrosa | +50 |
| SPF fallido | +30 |
| DKIM ausente | +20 |
| Autor generico | +20 |
| Lenguaje de urgencia | +15 |
| Sin metadatos utiles | +5 |

Bandas: 0-29 seguro, 30-69 sospechoso, 70-100 peligroso.

Estructura del proyecto
-----------------------

    Phishing/
      src/          main.py, gui.py
      tests/        run_tests.py, malicious/
      requirements.txt
      pyproject.toml
      LICENSE

Tests
-----

    py tests\run_tests.py

Autor
-----

n0hupsec - https://github.com/n0hupsec

Licencia
--------

MIT

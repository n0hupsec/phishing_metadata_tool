# Phishing Metadata Tool v2.1

**[English](README.md)** \| **[Español](README.es.md)**

Herramienta automatizada de análisis forense para correo electrónico diseñada para detectar amenazas a través de la inspección profunda de metadatos y cabeceras SMTP.

## Descripción

Este proyecto implementa un pipeline de análisis inteligente que correlaciona información del archivo adjunto con los encabezados del correo electrónico. Utiliza técnicas heurísticas y reglas de negocio para evaluar el riesgo de seguridad de cada adjunto antes de que el usuario final lo abra.

## Qué hace la herramienta

El objetivo es prevenir la descarga de archivos infectados o falsificados. La herramienta analiza dos fuentes diferentes:
1. **El archivo adjunto**: Sus metadatos, tipo y autor.
2. **El correo electrónico**: Sus encabezados SMTP (SPF, DKIM) y remitente.

Si hay una inconsistencia, el sistema alerta automáticamente.

## Características Principales

- **Extracción de Metadatos**: Lee información oculta en DOCX, PDF y otros formatos (autor, comentarios, fecha).
- **Análisis de Headers**: Verifica la autenticidad del correo (SPF y DKIM).
- **Detección de Domain Mismatch**: Detecta cuando el autor del archivo no coincide con el remitente del correo.
- **Riesgo de Ejecución**: Identifica archivos peligrosos como .exe, .bat, .vbs, .js, .ps1 o .lnk.
- **Puntuación de Riesgo**: Asigna un puntaje (0-100) para priorizar la acción.
- **Interfaz Gráfica (GUI)**: Interfaz moderna para uso fácil.
- **VirusTotal**: (Opcional) Consulta la nube para verificar el archivo.

## Stack Tecnológico

- **Python 3.x**: Lenguaje principal
- **olefile**: Lectura de archivos binarios de Office
- **python-docx**: Procesamiento de documentos Word
- **python-magic**: Identificación de tipos de archivo
- **requests**: API de VirusTotal
- **tkinter**: Interfaz gráfica

## Instalación

`powershell
py -m pip install -r requirements.txt
Uso
Interfaz Gráfica (Recomendada)
powershell
py src\gui.py
Línea de Comandos (CLI)
powershell
py src\main.py --files archivo.docx --eml correo.eml
Estructura del Proyecto
Phishing/
├── src/           # Código fuente
│   ├── main.py    # Motor CLI
│   ├── gui.py     # Interfaz gráfica
│   └── install.py # Instalador
├── tests/         # Archivos de prueba
├── bin/          # Utilidades
├── docs/         # Documentación
└── requirements.txt
Proceso de Análisis
El sistema evalúa 4 vectores de seguridad en tiempo real:

Validación de Origen: ¿El autor del archivo coincide con el remitente?
Integridad del Correo: ¿El correo tiene firmas SPF y DKIM válidas?
Heurística de Archivo: ¿Hay palabras clave sospechosas en comentarios o atributos?
Riesgo de Ejecución: ¿Es el archivo un ejecutable oculto?
Autor
@n0hupsec - https://github.com/n0hupsec

Licencia
MIT License

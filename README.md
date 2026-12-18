# Phishing Metadata Tool v2.1

**[English](README.md)** \| **[Español](README.es.md)**

Herramienta automatizada de análisis forense para correo electrónico diseñada para detectar amenazas a través de la inspección profunda de metadatos y cabeceras SMTP.

## Descripción

Este proyecto implementa un pipeline de análisis inteligente que correlaciona información del archivo adjunto con los encabezados del correo electrónico. Utiliza técnicas heurísticas y reglas de negocio para evaluar el riesgo de seguridad de cada adjunto antes de que el usuario final lo abra.

## Características Principales

- **Extracción de Metadatos**: Lee información oculta en DOCX, PDF y otros formatos.
- **Análisis de Headers**: Verifica la autenticidad del correo (SPF y DKIM).
- **Detección de Domain Mismatch**: Detecta cuando el autor del archivo no coincide con el remitente.
- **Riesgo de Ejecución**: Identifica archivos peligrosos (.exe, .bat, .vbs).
- **Interfaz Gráfica (GUI)**: Interfaz moderna para uso fácil.
- **VirusTotal**: (Opcional) Consulta en la nube.

## Instalación

`powershell
py -m pip install -r requirements.txt
Uso
Interfaz Gráfica
powershell
py src\gui.py
Línea de Comandos
powershell
py src\main.py --files archivo.docx --eml correo.eml
Autor
@n0hupsec - https://github.com/n0hupsec

Licencia
MIT License

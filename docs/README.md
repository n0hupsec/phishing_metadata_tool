# Phishing Metadata Tool v2.1

Herramienta de análisis de correo phishing que detecta archivos maliciosos mediante metadatos y headers.

## Estructura
src/          : Código principal
tests/        : Archivos de prueba
bin/          : Scripts de utilidad
docs/         : Documentación

## Instalación
py -m pip install -r requirements.txt

## Uso
py src\main.py --files archivo.docx --eml prueba_correo.eml
py src\gui.py

# -*- coding: utf-8 -*-
# Script para corregir gui.py

with open("gui.py", "r", encoding="utf-8") as f:
    content = f.read()

# Corregir la línea problemática
old_line = 'cmd = [sys.executable, "main.py", "--files"] + self.selected_files'
new_line = 'cmd = [sys.executable, "main.py", "--files"] + list(self.selected_files)'

content = content.replace(old_line, new_line)

with open("gui.py", "w", encoding="utf-8") as f:
    f.write(content)

print("gui.py corregido exitosamente")

import sys
import os

# Le decimos a Python que entre a la carpeta de tu backend
ruta_backend = os.path.join(os.path.dirname(__file__), 'CENTINELA DIGITAL VERSION FINAL', 'centinela_corregido', 'centinela', 'backend')
sys.path.append(ruta_backend)

# Importamos la app real
from app import app

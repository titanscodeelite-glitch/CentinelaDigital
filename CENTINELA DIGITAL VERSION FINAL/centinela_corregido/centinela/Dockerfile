FROM python:3.10-slim

# Definimos el directorio de trabajo
WORKDIR /app

# Copiamos los requerimientos (que deben estar en la raíz)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiamos TODO el proyecto
COPY . .

# Le decimos a Python que entre a la carpeta de la app
WORKDIR "/app/CENTINELA DIGITAL VERSION FINAL/centinela_corregido/centinela/backend"

# Exponemos el puerto (Render usa el 10000 por defecto)
EXPOSE 10000

# Comando de inicio
CMD gunicorn app:app --bind 0.0.0.0:10000

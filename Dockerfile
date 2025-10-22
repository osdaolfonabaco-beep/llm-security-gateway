# --- Fase 1: La Base ---
# Usamos la imagen oficial de Python 3.12 (ligera pero completa)
FROM python:3.12-slim

# Establecemos el directorio de trabajo dentro del contenedor
WORKDIR /app

# --- Fase 2: Instalación de Dependencias ---
# Copiamos solo el manifiesto de requisitos primero
COPY requirements.txt .

# Instalamos las dependencias
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# --- Fase 3: Copia del Código ---
# Copiamos el resto de nuestro código fuente (main.py, .env, y el script)
COPY . .

# --- FASE 4 (NUEVA): Descarga de Modelos ---
# ¡Aquí está la corrección! Ejecutamos el script de descarga AHORA.
# Esto "quema" los modelos en la imagen, para que el inicio sea instantáneo.
RUN python3 download_models.py

# --- Fase 5: Ejecución ---
# Exponemos el puerto 8000
EXPOSE 8000

# El comando para iniciar la aplicación (sin cambios)
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
-- Esquema de referencia INFERIDO del código. Compáralo con tu base actual:
-- usa CREATE TABLE IF NOT EXISTS, así que no pisa tablas existentes.
CREATE DATABASE IF NOT EXISTS centinela_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE centinela_db;

CREATE TABLE IF NOT EXISTS usuarios (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nombre VARCHAR(100) NOT NULL,
  correo VARCHAR(150) NOT NULL UNIQUE,
  password VARCHAR(255) NOT NULL,
  rol ENUM('user','admin') NOT NULL DEFAULT 'user',
  fecha_registro TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS reportes (
  id INT AUTO_INCREMENT PRIMARY KEY,
  usuario_id INT NOT NULL,
  incidente TEXT NOT NULL,
  categoria VARCHAR(60),
  fecha_incidente DATE,
  ubicacion VARCHAR(255),
  urgencia_reportada ENUM('Baja','Media','Alta','Crítica') DEFAULT 'Baja',
  fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (usuario_id) REFERENCES usuarios(id)
);
CREATE TABLE IF NOT EXISTS evaluaciones (
  id INT AUTO_INCREMENT PRIMARY KEY,
  reporte_id INT NOT NULL UNIQUE,
  nivel_riesgo ENUM('Baja','Media','Alta','Crítica') NOT NULL,
  prioridad TINYINT NOT NULL,
  FOREIGN KEY (reporte_id) REFERENCES reportes(id)
);
CREATE TABLE IF NOT EXISTS instituciones (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nombre_institucion VARCHAR(150) NOT NULL,
  especialidad VARCHAR(150) NOT NULL,
  contacto VARCHAR(150) NOT NULL
);
CREATE TABLE IF NOT EXISTS canalizaciones (
  id INT AUTO_INCREMENT PRIMARY KEY,
  reporte_id INT NOT NULL,
  institucion_id INT NOT NULL,
  fecha_canalizacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE (reporte_id, institucion_id),
  FOREIGN KEY (reporte_id) REFERENCES reportes(id),
  FOREIGN KEY (institucion_id) REFERENCES instituciones(id)
);
CREATE TABLE IF NOT EXISTS casos (
  id INT AUTO_INCREMENT PRIMARY KEY,
  reporte_id INT NOT NULL UNIQUE,
  responsable VARCHAR(120) NOT NULL,
  estatus_caso ENUM('Abierto','En proceso','Cerrado') NOT NULL DEFAULT 'Abierto',
  fecha_apertura TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (reporte_id) REFERENCES reportes(id)
);
CREATE TABLE IF NOT EXISTS seguimiento_tiempo (
  id INT AUTO_INCREMENT PRIMARY KEY,
  caso_id INT NOT NULL,
  comentario_avance TEXT NOT NULL,
  fecha_avance TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (caso_id) REFERENCES casos(id)
);
CREATE TABLE IF NOT EXISTS comunicaciones (
  id INT AUTO_INCREMENT PRIMARY KEY,
  caso_id INT NOT NULL,
  remitente ENUM('ciudadano','oficial') NOT NULL,
  mensaje TEXT NOT NULL,
  fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (caso_id) REFERENCES casos(id)
);
CREATE TABLE IF NOT EXISTS documentos_evidencia (
  id INT AUTO_INCREMENT PRIMARY KEY,
  caso_id INT NOT NULL,
  ruta_archivo VARCHAR(255) NOT NULL,
  tipo_evidencia VARCHAR(100),
  fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (caso_id) REFERENCES casos(id)
);
CREATE TABLE IF NOT EXISTS cierres_retroalimentacion (
  id INT AUTO_INCREMENT PRIMARY KEY,
  caso_id INT NOT NULL UNIQUE,
  calificacion_satisfaccion TINYINT NOT NULL,
  lecciones_aprendidas TEXT,
  fecha_cierre TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (caso_id) REFERENCES casos(id)
);
CREATE TABLE IF NOT EXISTS zonas_riesgo (
  id INT AUTO_INCREMENT PRIMARY KEY,
  colonia VARCHAR(120) NOT NULL,
  latitud DECIMAL(9,6) NOT NULL,
  longitud DECIMAL(9,6) NOT NULL,
  nivel_riesgo ENUM('Baja','Media','Alta','Crítica') NOT NULL,
  descripcion VARCHAR(255)
);

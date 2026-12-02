-- ============================================================================
-- MIGRACIÓN Y CORRECCIÓN DE ESQUEMA PARA centinela_db
-- Compatible con tu dump actual (centinela_db.sql) y con app.py
-- ============================================================================
CREATE DATABASE IF NOT EXISTS centinela_db CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE centinela_db;

-- 1) Tablas base (por si se instala desde cero)
CREATE TABLE IF NOT EXISTS usuarios (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nombre VARCHAR(100) NOT NULL,
  correo VARCHAR(150) NOT NULL UNIQUE,
  password VARCHAR(255) NOT NULL,
  rol ENUM('user','admin') NOT NULL DEFAULT 'user',
  fecha_registro TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS reportes (
  id INT AUTO_INCREMENT PRIMARY KEY,
  usuario_id INT NULL,
  incidente TEXT NOT NULL,
  categoria VARCHAR(60) NULL,
  fecha_incidente DATE NULL,
  ubicacion VARCHAR(255) NULL,
  urgencia_reportada ENUM('Baja','Media','Alta','Crítica') DEFAULT 'Baja',
  fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_reportes_usuario FOREIGN KEY (usuario_id) REFERENCES usuarios(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS evaluaciones (
  id INT AUTO_INCREMENT PRIMARY KEY,
  reporte_id INT NOT NULL UNIQUE,
  nivel_riesgo ENUM('Baja','Media','Alta','Crítica') NOT NULL,
  prioridad TINYINT NOT NULL,
  CONSTRAINT fk_eval_reporte FOREIGN KEY (reporte_id) REFERENCES reportes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS instituciones (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nombre_institucion VARCHAR(150) NOT NULL,
  especialidad VARCHAR(150) NOT NULL,
  contacto VARCHAR(150) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS canalizaciones (
  id INT AUTO_INCREMENT PRIMARY KEY,
  reporte_id INT NOT NULL,
  institucion_id INT NOT NULL,
  fecha_canalizacion TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_canalizacion (reporte_id, institucion_id),
  CONSTRAINT fk_canal_reporte FOREIGN KEY (reporte_id) REFERENCES reportes(id) ON DELETE CASCADE,
  CONSTRAINT fk_canal_inst FOREIGN KEY (institucion_id) REFERENCES instituciones(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS casos (
  id INT AUTO_INCREMENT PRIMARY KEY,
  reporte_id INT NOT NULL UNIQUE,
  responsable VARCHAR(120) NOT NULL,
  estatus_caso ENUM('Abierto','En proceso','Cerrado') NOT NULL DEFAULT 'Abierto',
  fecha_apertura TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_casos_reporte FOREIGN KEY (reporte_id) REFERENCES reportes(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS seguimiento_tiempo (
  id INT AUTO_INCREMENT PRIMARY KEY,
  caso_id INT NOT NULL,
  comentario_avance TEXT NOT NULL,
  fecha_avance TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_seg_caso FOREIGN KEY (caso_id) REFERENCES casos(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS comunicaciones (
  id INT AUTO_INCREMENT PRIMARY KEY,
  caso_id INT NOT NULL,
  remitente ENUM('ciudadano','oficial') NOT NULL,
  mensaje TEXT NOT NULL,
  fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_com_caso FOREIGN KEY (caso_id) REFERENCES casos(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS documentos_evidencia (
  id INT AUTO_INCREMENT PRIMARY KEY,
  caso_id INT NOT NULL,
  ruta_archivo VARCHAR(255) NOT NULL,
  tipo_evidencia VARCHAR(100),
  fecha TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_ev_caso FOREIGN KEY (caso_id) REFERENCES casos(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS cierres_retroalimentacion (
  id INT AUTO_INCREMENT PRIMARY KEY,
  caso_id INT NOT NULL UNIQUE,
  calificacion_satisfaccion TINYINT NOT NULL,
  lecciones_aprendidas TEXT,
  fecha_cierre TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_cierre_caso FOREIGN KEY (caso_id) REFERENCES casos(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS zonas_riesgo (
  id INT AUTO_INCREMENT PRIMARY KEY,
  colonia VARCHAR(120) NOT NULL,
  latitud DECIMAL(10,7) NOT NULL,
  longitud DECIMAL(10,7) NOT NULL,
  nivel_riesgo ENUM('Baja','Media','Alta','Crítica') NOT NULL DEFAULT 'Media',
  descripcion VARCHAR(255),
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ============================================================================
-- 2) ACTUALIZACIÓN DE TU BASE DE DATOS EXISTENTE (centinela_db.sql)
-- Ejecuta estas sentencias sobre tu BD importada de phpMyAdmin:
-- ============================================================================

-- reportes: agregar columnas faltantes y renombrar fecha_creacion -> fecha
ALTER TABLE reportes
  ADD COLUMN usuario_id INT NULL AFTER id,
  ADD COLUMN categoria VARCHAR(60) NULL AFTER incidente,
  ADD COLUMN fecha_incidente DATE NULL AFTER categoria,
  ADD COLUMN ubicacion VARCHAR(255) NULL AFTER fecha_incidente,
  ADD COLUMN urgencia_reportada ENUM('Baja','Media','Alta','Crítica') DEFAULT 'Baja' AFTER ubicacion,
  CHANGE COLUMN fecha_creacion fecha TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- Asignar reportes huérfanos existentes al usuario 1 (o al primer usuario)
UPDATE reportes SET usuario_id = 1 WHERE usuario_id IS NULL;

-- seguimiento_tiempo: fecha_registro -> fecha_avance
ALTER TABLE seguimiento_tiempo
  CHANGE COLUMN fecha_registro fecha_avance TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- comunicaciones: fecha_envio -> fecha
ALTER TABLE comunicaciones
  CHANGE COLUMN fecha_envio fecha TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- documentos_evidencia: agregar fecha
ALTER TABLE documentos_evidencia
  ADD COLUMN fecha TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- cierres_retroalimentacion: agregar fecha_cierre
ALTER TABLE cierres_retroalimentacion
  ADD COLUMN fecha_cierre TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- casos: agregar fecha_apertura y restricción UNIQUE en reporte_id
ALTER TABLE casos
  ADD COLUMN fecha_apertura TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  ADD UNIQUE KEY uq_casos_reporte (reporte_id);

-- evaluaciones: restricción UNIQUE en reporte_id
ALTER TABLE evaluaciones
  ADD UNIQUE KEY uq_eval_reporte (reporte_id);

-- canalizaciones: evitar duplicados (reporte_id, institucion_id)
ALTER TABLE canalizaciones
  ADD UNIQUE KEY uq_canal_rep_inst (reporte_id, institucion_id);

-- zonas_riesgo: pasar de MyISAM/latin1 a InnoDB/utf8mb4 para conservar acentos (Chimalhuacán, Crítica)
ALTER TABLE zonas_riesgo CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci, ENGINE=InnoDB;

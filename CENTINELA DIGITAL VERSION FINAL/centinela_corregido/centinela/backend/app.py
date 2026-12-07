import os
import re
import hmac
import time
import uuid
import secrets
import threading
from contextlib import contextmanager
from datetime import date, timedelta
from functools import wraps

import pymysql
from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, send_from_directory, abort)
from werkzeug.utils import secure_filename

from database.bd import obtener_conexion

# ---------------------------------------------------------------------------
# CONFIGURACIÓN
# ---------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
FRONTEND_DIR = os.path.join(BASE_DIR, 'frontend')
STATIC_DIR = os.path.join(FRONTEND_DIR, 'static')
UPLOAD_DIR = os.path.join(BASE_DIR, 'uploads_privados')
LEGACY_UPLOAD_DIR = os.path.join(STATIC_DIR, 'uploads')
os.makedirs(UPLOAD_DIR, exist_ok=True)

ALLOWED_EXT = {'png', 'jpg', 'jpeg', 'gif', 'webp', 'pdf', 'doc', 'docx', 'mp4', 'mov'}
NIVELES = ('Baja', 'Media', 'Alta', 'Crítica')
CATEGORIAS = ('Violencia física', 'Violencia psicológica', 'Violencia doméstica',
              'Acoso escolar', 'Acoso laboral', 'Violencia sexual', 'Otro')
ESTATUS_INICIAL = ('Abierto', 'En proceso')
ROLES = ('user', 'admin')
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
MIN_PASSWORD = 8


app = Flask(__name__, template_folder=FRONTEND_DIR, static_folder=STATIC_DIR)
app.config.update(
    SECRET_KEY=os.getenv('SECRET_KEY', '6a3f2b9c8d4e1f7a0b5c2d9e6f3a8b1c4d7e0f2a5b8c1d4e7f0a3b6c9d2e5f8a'),
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=False,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=4),
    DEBUG=True
)

# ---------------------------------------------------------------------------
# BASE DE DATOS
# ---------------------------------------------------------------------------
@contextmanager
def db():
    try:
        conexion = obtener_conexion()
    except Exception as e:
        app.logger.error(f"Error crítico de conexión a la BD: {e}")
        raise Exception("No se pudo conectar a la base de datos de Aiven.")
        
    try:
        with conexion.cursor() as cursor:
            yield cursor
        conexion.commit()
    except Exception:
        conexion.rollback()
        raise
    finally:
        conexion.close()


def _contar(c, sql, params=()):
    try:
        c.execute(sql, params)
        return c.fetchone()['t']
    except Exception:
        return 0


REPORTE_SQL = """
SELECT r.*,
  (SELECT e.nivel_riesgo FROM evaluaciones e
    WHERE e.reporte_id = r.id ORDER BY e.id DESC LIMIT 1) AS nivel_riesgo,
  (SELECT ca.estatus_caso FROM casos ca
    WHERE ca.reporte_id = r.id ORDER BY ca.id DESC LIMIT 1) AS estatus_caso,
  (SELECT ca.id FROM casos ca
    WHERE ca.reporte_id = r.id ORDER BY ca.id DESC LIMIT 1) AS caso_id
FROM reportes r
"""

# ---------------------------------------------------------------------------
# SEGURIDAD: CSRF, cabeceras, decoradores
# ---------------------------------------------------------------------------
def _get_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']


@app.context_processor
def inject_globals():
    return {'csrf_token': _get_csrf_token}


def _error(codigo, titulo, mensaje):
    return render_template('404.html', codigo=codigo, titulo=titulo, mensaje=mensaje), codigo


@app.before_request
def csrf_protect():
    if request.method == 'POST':
        token_session = session.get('csrf_token', '')
        token_form = request.form.get('csrf_token', '') or request.headers.get('X-CSRF-Token', '')
        if not token_session or not hmac.compare_digest(token_session, token_form):
            return _error(400, 'Solicitud no válida', 'Tu sesión expiró. Recarga la página e intenta de nuevo.')


@app.after_request
def cabeceras_seguridad(resp):
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
    resp.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    return resp


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get('usuario_id'):
            destino = request.full_path.rstrip('?') if request.method == 'GET' else None
            return redirect(url_for('login', next=destino) if destino else url_for('login'))
        return f(*args, **kwargs)
    return wrapper


def admin_required(f):
    @wraps(f)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get('rol') != 'admin':
            flash('No tienes permiso para acceder a esa sección.', 'error')
            return redirect(url_for('inicio'))
        return f(*args, **kwargs)
    return wrapper


def _destino_seguro(destino):
    if destino and destino.startswith('/') and not destino.startswith('//') and '\\' not in destino:
        return destino
    return None


def _texto(nombre, maximo=None):
    valor = (request.form.get(nombre) or '').strip()
    return valor[:maximo] if maximo else valor


def _entero(nombre):
    try:
        return int(request.form.get(nombre, ''))
    except (TypeError, ValueError):
        return None


def _totales():
    try:
        with db() as c:
            return {
                'reportes': _contar(c, "SELECT COUNT(*) AS t FROM reportes"),
                'instituciones': _contar(c, "SELECT COUNT(*) AS t FROM instituciones"),
                'cerrados': _contar(c, "SELECT COUNT(*) AS t FROM casos WHERE estatus_caso='Cerrado'"),
                'usuarios': _contar(c, "SELECT COUNT(*) AS t FROM usuarios"),
            }
    except Exception as e:
        app.logger.error("Error de BD: %s", e)
        return {'reportes': 0, 'instituciones': 0, 'cerrados': 0, 'usuarios': 0}


def _zonas_para_mapa(filas):
    return [{
        'id': z.get('id', 0),
        'colonia': z.get('colonia') or '',
        'latitud': float(z.get('latitud') or 0),
        'longitud': float(z.get('longitud') or 0),
        'nivel_riesgo': z.get('nivel_riesgo') or 'Baja',
        'descripcion': z.get('descripcion') or '',
        'reportes': int(z.get('reportes') or 0),
    } for z in filas]


# ---------------------------------------------------------------------------
# RUTAS PÚBLICAS
# ---------------------------------------------------------------------------
@app.route('/')
def inicio():
    t = _totales()
    return render_template('dashboard_inicio.html', total_reportes=t['reportes'],
                           total_instituciones=t['instituciones'], cerrados=t['cerrados'])


@app.route('/nosotros')
def nosotros():
    t = _totales()
    zonas = []
    try:
        with db() as c:
            c.execute("SELECT *, 0 as reportes FROM zonas_riesgo ORDER BY id DESC")
            zonas = _zonas_para_mapa(c.fetchall())
    except Exception as e:
        app.logger.warning("Error zonas: %s", e)
    return render_template('nosotros.html', total_reportes=t['reportes'], total_instituciones=t['instituciones'],
                           cerrados=t['cerrados'], total_usuarios=t['usuarios'], zonas=zonas)


@app.route('/privacidad')
def privacidad():
    return render_template('privacidad.html')


# ---------------------------------------------------------------------------
# AUTENTICACIÓN
# ---------------------------------------------------------------------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('usuario_id'):
        return redirect(url_for('inicio'))
    destino = _destino_seguro(request.values.get('next'))
    
    if request.method == 'POST':
        correo = _texto('correo', 150).lower()
        password = request.form.get('password', '')
        
        try:
            with db() as c:
                c.execute("SELECT * FROM usuarios WHERE correo=%s", (correo,))
                u = c.fetchone()
                valido = (u['password'] == password) if u else False
                
            if valido:
                session.clear()
                session.permanent = True
                session['usuario_id'] = u['id']
                session['nombre'] = u['nombre']
                session['rol'] = u.get('rol') or 'user'
                
                flash(f'¡BIENVENIDO, {u["nombre"].upper()}! Nos alegra tenerte de vuelta.', 'exito')
                
                if destino:
                    return redirect(destino)
                return redirect(url_for('inicio'))
                
            return render_template('login.html', destino=destino, error='Correo o contraseña incorrectos')
            
        except Exception as e:
            app.logger.error(f"Error en Login: {e}")
            return render_template('login.html', destino=destino, error='Error de conexión con la Base de Datos. Intenta más tarde.')
            
    return render_template('login.html', destino=destino)


@app.route('/registro', methods=['GET', 'POST'])
def registro():
    if session.get('usuario_id'):
        return redirect(url_for('inicio'))
    if request.method == 'POST':
        nombre = _texto('nombre', 100)
        correo = _texto('correo', 150).lower()
        password = request.form.get('password', '')
        confirmar = request.form.get('confirmar', '')
        
        if len(password) < MIN_PASSWORD:
            return render_template('registro.html', error='La contraseña debe tener al menos 8 caracteres.')
        if password != confirmar:
            return render_template('registro.html', error='Las contraseñas no coinciden.')
            
        try:
            with db() as c:
                c.execute("INSERT INTO usuarios (nombre, correo, password, rol) VALUES (%s,%s,%s,'user')",
                          (nombre, correo, password))
                nuevo_id = c.lastrowid
        except pymysql.err.IntegrityError:
            return render_template('registro.html', error='Ese correo ya está registrado.')
        except Exception as e:
            app.logger.error(f"Error en Registro: {e}")
            return render_template('registro.html', error='Error al conectar con la base de datos.')
            
        # --- LOGIN AUTOMÁTICO ---
        session.clear()
        session.permanent = True
        session['usuario_id'] = nuevo_id
        session['nombre'] = nombre
        session['rol'] = 'user'
        
        flash(f'¡BIENVENIDO, {nombre.upper()}! Tu cuenta ha sido creada con éxito.', 'exito')
        return redirect(url_for('inicio'))
    return render_template('registro.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('inicio'))


# ---------------------------------------------------------------------------
# REPORTES
# ---------------------------------------------------------------------------
@app.route('/nuevo-reporte', methods=['GET', 'POST'])
@login_required
def nuevo_reporte():
    if request.method == 'POST':
        incidente = _texto('incidente', 5000)
        categoria = _texto('categoria', 60)
        fecha_txt = _texto('fecha', 10)
        ubicacion = _texto('ubicacion', 255) or None
        urgencia = _texto('urgencia_reportada', 10)
        
        try:
            fecha_inc = date.fromisoformat(fecha_txt)
        except ValueError:
            flash('La fecha del incidente no es válida.', 'error')
            return redirect(url_for('nuevo_reporte'))
            
        with db() as c:
            # 1. Insertar el reporte
            c.execute("""INSERT INTO reportes
                         (incidente, categoria, fecha_incidente, ubicacion, urgencia_reportada, usuario_id)
                         VALUES (%s,%s,%s,%s,%s,%s)""",
                      (incidente, categoria, fecha_inc.isoformat(), ubicacion, urgencia, session['usuario_id']))
            reporte_id = c.lastrowid
            
            # 2. Crear un caso automáticamente para que la evidencia tenga dónde guardarse
            c.execute("INSERT INTO casos (reporte_id, responsable, estatus_caso) VALUES (%s, 'Por asignar', 'Abierto')", (reporte_id,))
            caso_id = c.lastrowid
            
            # 3. Procesar y guardar los archivos adjuntos
            archivos = request.files.getlist('archivos_evidencia')
            for archivo in archivos:
                if archivo and archivo.filename != '':
                    ext = os.path.splitext(archivo.filename)[1].lower().lstrip('.')
                    if ext in ALLOWED_EXT:
                        nombre_archivo = f"{uuid.uuid4().hex[:12]}_{secure_filename(archivo.filename)}"
                        archivo.save(os.path.join(UPLOAD_DIR, nombre_archivo))
                        
                        c.execute("""INSERT INTO documentos_evidencia 
                                     (caso_id, ruta_archivo, tipo_evidencia) 
                                     VALUES (%s, %s, %s)""", 
                                  (caso_id, nombre_archivo, 'Evidencia del ciudadano'))
                        
        flash('Reporte registrado correctamente con sus evidencias.', 'exito')
        return redirect(url_for('mis_reportes'))
    return render_template('nuevo_reporte.html', hoy=date.today().isoformat())


@app.route('/mis-reportes')
@login_required
def mis_reportes():
    with db() as c:
        c.execute(REPORTE_SQL + " WHERE r.usuario_id=%s ORDER BY r.id DESC", (session['usuario_id'],))
        todos = c.fetchall()

    pendientes = sum(1 for r in todos if not r.get('estatus_caso'))
    en_proceso = sum(1 for r in todos if r.get('estatus_caso') in ('Abierto', 'En proceso'))
    resueltos = sum(1 for r in todos if r.get('estatus_caso') == 'Cerrado')

    estado = request.args.get('estado')
    if estado == 'pendiente': reportes = [r for r in todos if not r.get('estatus_caso')]
    elif estado == 'proceso': reportes = [r for r in todos if r.get('estatus_caso') in ('Abierto', 'En proceso')]
    elif estado == 'resuelto': reportes = [r for r in todos if r.get('estatus_caso') == 'Cerrado']
    else: reportes = todos
    
    return render_template('mis_reportes.html', reportes=reportes, total=len(todos),
                           pendientes=pendientes, en_proceso=en_proceso, resueltos=resueltos)


@app.route('/reporte/<int:rid>', methods=['GET', 'POST'])
@login_required
def detalle_reporte(rid):
    es_admin = session.get('rol') == 'admin'
    with db() as c:
        c.execute(REPORTE_SQL + " WHERE r.id=%s", (rid,))
        reporte = c.fetchone()
        if not reporte or not (es_admin or reporte.get('usuario_id') == session['usuario_id']):
            abort(404)

        if request.method == 'POST':
            mensaje = _texto('mensaje', 1000)
            if mensaje and reporte['caso_id'] and reporte.get('estatus_caso') != 'Cerrado':
                c.execute("INSERT INTO comunicaciones (caso_id, remitente, mensaje) VALUES (%s,%s,%s)",
                          (reporte['caso_id'], 'oficial' if es_admin else 'ciudadano', mensaje))
            return redirect(url_for('detalle_reporte', rid=rid))

        c.execute("SELECT * FROM comunicaciones c JOIN casos ca ON ca.id = c.caso_id WHERE ca.reporte_id=%s ORDER BY c.id", (rid,))
        comunicaciones = c.fetchall()
        c.execute("SELECT d.* FROM documentos_evidencia d JOIN casos ca ON ca.id = d.caso_id WHERE ca.reporte_id=%s ORDER BY d.id", (rid,))
        evidencias = c.fetchall()
        c.execute("SELECT i.nombre_institucion FROM canalizaciones cn JOIN instituciones i ON i.id = cn.institucion_id WHERE cn.reporte_id=%s ORDER BY cn.id DESC LIMIT 1", (rid,))
        inst = c.fetchone()
        
        # Nuevo: Buscamos si ya tiene una reseña (cierre)
        cierre = None
        if reporte['caso_id']:
            c.execute("SELECT * FROM cierres_retroalimentacion WHERE caso_id=%s", (reporte['caso_id'],))
            cierre = c.fetchone()
        
    return render_template('detalle_reporte.html', reporte=reporte, comunicaciones=comunicaciones,
                           evidencias=evidencias, canalizado=inst is not None,
                           institucion=inst['nombre_institucion'] if inst else None, 
                           es_admin=es_admin, cierre=cierre)


@app.route('/buscar')
@login_required
def buscar():
    q = (request.args.get('q') or '').strip()[:100]
    reportes = []
    if q:
        patron = '%' + q + '%'
        sql = REPORTE_SQL + " WHERE (r.incidente LIKE %s OR r.categoria LIKE %s OR r.ubicacion LIKE %s OR CAST(r.id AS CHAR) = %s)"
        params = [patron, patron, patron, q.lstrip('#')]
        if session.get('rol') != 'admin':
            sql += " AND r.usuario_id=%s"
            params.append(session['usuario_id'])
        sql += " ORDER BY r.id DESC LIMIT 50"
        with db() as c:
            c.execute(sql, params)
            reportes = c.fetchall()
    return render_template('buscar.html', q=q, reportes=reportes)


# ---------------------------------------------------------------------------
# ADMIN: PANEL Y CASOS
# ---------------------------------------------------------------------------
@app.route('/panel')
@admin_required
def panel_reportes():
    with db() as c:
        c.execute(REPORTE_SQL + " ORDER BY r.id DESC")
        reportes = c.fetchall()
    return render_template('panel_reportes.html', reportes=reportes, total=len(reportes),
        criticos=sum(1 for r in reportes if r.get('nivel_riesgo') == 'Crítica'),
        casos_abiertos=sum(1 for r in reportes if r.get('estatus_caso') in ('Abierto', 'En proceso')),
        cerrados=sum(1 for r in reportes if r.get('estatus_caso') == 'Cerrado'))


@app.route('/casos')
@admin_required
def casos():
    with db() as c:
        c.execute("SELECT * FROM casos ORDER BY id DESC")
        lista = c.fetchall()
    return render_template('casos.html', casos=lista)


@app.route('/nuevo-caso', methods=['GET', 'POST'])
@admin_required
def nuevo_caso():
    if request.method == 'POST':
        reporte_id, responsable, estatus = _entero('reporte_id'), _texto('responsable', 120), _texto('estatus_caso', 20) or 'Abierto'
        with db() as c:
            c.execute("INSERT INTO casos (reporte_id, responsable, estatus_caso) VALUES (%s,%s,%s)", (reporte_id, responsable, estatus))
            nuevo_id = c.lastrowid
        flash('Caso creado correctamente.', 'exito')
        return redirect(url_for('detalle_caso', cid=nuevo_id))

    with db() as c:
        # 1. Reportes que aún no tienen caso
        c.execute("SELECT * FROM reportes r WHERE NOT EXISTS (SELECT 1 FROM casos ca WHERE ca.reporte_id = r.id) ORDER BY r.id DESC")
        reportes_sin_caso = c.fetchall()

        # 2. Casos recientes
        c.execute("""SELECT ca.*, r.incidente FROM casos ca 
                     JOIN reportes r ON r.id = ca.reporte_id 
                     ORDER BY ca.id DESC LIMIT 5""")
        casos_recientes = c.fetchall()

        # 3. Reportes sin evaluar
        c.execute("""SELECT r.* FROM reportes r 
                     WHERE NOT EXISTS (SELECT 1 FROM evaluaciones e WHERE e.reporte_id = r.id) 
                     ORDER BY r.id DESC LIMIT 5""")
        reportes_sin_evaluar = c.fetchall()

    return render_template('nuevo_caso.html', 
                           reportes_sin_caso=reportes_sin_caso, 
                           casos_recientes=casos_recientes,
                           reportes_sin_evaluar=reportes_sin_evaluar,
                           sel=request.args.get('reporte_id', type=int))


@app.route('/caso/<int:cid>')
@admin_required
def detalle_caso(cid):
    with db() as c:
        c.execute("SELECT ca.*, r.incidente, r.categoria, r.ubicacion, r.urgencia_reportada FROM casos ca JOIN reportes r ON r.id = ca.reporte_id WHERE ca.id=%s", (cid,))
        caso = c.fetchone()
        if not caso: abort(404)
        c.execute("SELECT * FROM seguimiento_tiempo WHERE caso_id=%s ORDER BY id", (cid,))
        seguimiento = c.fetchall()
        c.execute("SELECT * FROM comunicaciones WHERE caso_id=%s ORDER BY id", (cid,))
        comunicaciones = c.fetchall()
        c.execute("SELECT * FROM documentos_evidencia WHERE caso_id=%s ORDER BY id", (cid,))
        evidencias = c.fetchall()
        c.execute("SELECT * FROM cierres_retroalimentacion WHERE caso_id=%s", (cid,))
        cierre = c.fetchone()
    return render_template('detalle_caso.html', caso=caso, seguimiento=seguimiento,
                           comunicaciones=comunicaciones, evidencias=evidencias, cierre=cierre)


@app.route('/caso/<int:cid>/seguimiento', methods=['POST'])
@admin_required
def agregar_seguimiento(cid):
    comentario = _texto('comentario_avance', 1000)
    with db() as c:
        c.execute("INSERT INTO seguimiento_tiempo (caso_id, comentario_avance) VALUES (%s,%s)", (cid, comentario))
        c.execute("UPDATE casos SET estatus_caso='En proceso' WHERE id=%s AND estatus_caso='Abierto'", (cid,))
    return redirect(url_for('detalle_caso', cid=cid, tab='seguimiento'))


@app.route('/caso/<int:cid>/mensaje', methods=['POST'])
@admin_required
def mensaje_caso(cid):
    mensaje = _texto('mensaje', 1000)
    if mensaje:
        with db() as c:
            c.execute("INSERT INTO comunicaciones (caso_id, remitente, mensaje) VALUES (%s,'oficial',%s)", (cid, mensaje))
    if request.form.get('volver') == 'mensajes': return redirect(url_for('mensajes'))
    return redirect(url_for('detalle_caso', cid=cid, tab='mensajes'))


@app.route('/caso/<int:cid>/cerrar', methods=['POST'])
@login_required
def cerrar_caso(cid):
    # Verificamos que el usuario sea admin o el dueño del reporte
    es_admin = session.get('rol') == 'admin'
    
    with db() as c:
        c.execute("""SELECT ca.estatus_caso, r.usuario_id FROM casos ca 
                     JOIN reportes r ON r.id = ca.reporte_id WHERE ca.id=%s""", (cid,))
        caso = c.fetchone()
        
        if not caso:
            abort(404)
            
        if not es_admin and caso['usuario_id'] != session['usuario_id']:
            abort(403) # No es su reporte
            
        if caso['estatus_caso'] == 'Cerrado':
            flash('Este caso ya estaba cerrado.', 'aviso')
            return redirect(request.referrer or url_for('inicio'))

    calif, lecciones = _entero('calificacion'), _texto('lecciones', 2000)
    if calif is None or not 1 <= calif <= 5 or not lecciones:
        flash('Indica una calificación de 1 a 5 y las lecciones aprendidas.', 'error')
        return redirect(request.referrer or url_for('inicio'))

    with db() as c:
        c.execute("INSERT INTO cierres_retroalimentacion (caso_id, calificacion_satisfaccion, lecciones_aprendidas) VALUES (%s,%s,%s)", (cid, calif, lecciones))
        c.execute("UPDATE casos SET estatus_caso='Cerrado' WHERE id=%s", (cid,))
        
    flash('¡Gracias por tu retroalimentación! El caso ha sido cerrado.', 'exito')
    return redirect(request.referrer or url_for('inicio'))


# ---------------------------------------------------------------------------
# ADMIN: EXTRAS
# ---------------------------------------------------------------------------
@app.route('/instituciones', methods=['GET', 'POST'])
@admin_required
def instituciones():
    if request.method == 'POST':
        with db() as c:
            c.execute("INSERT INTO instituciones (nombre_institucion, especialidad, contacto) VALUES (%s,%s,%s)", (_texto('nombre'), _texto('especialidad'), _texto('contacto')))
        return redirect(url_for('instituciones'))
    with db() as c:
        c.execute("SELECT * FROM instituciones ORDER BY id DESC")
        lista = c.fetchall()
    return render_template('instituciones.html', instituciones=lista)


@app.route('/institucion/<int:iid>')
@admin_required
def detalle_institucion(iid):
    with db() as c:
        c.execute("SELECT * FROM instituciones WHERE id=%s", (iid,))
        institucion = c.fetchone()
        c.execute("SELECT * FROM canalizaciones WHERE institucion_id=%s ORDER BY id DESC", (iid,))
        lista = c.fetchall()
    return render_template('detalle_institucion.html', institucion=institucion, canalizaciones=lista, cerrados=0)


@app.route('/canalizaciones', methods=['GET', 'POST'])
@admin_required
def canalizaciones():
    if request.method == 'POST':
        with db() as c:
            c.execute("INSERT IGNORE INTO canalizaciones (reporte_id, institucion_id) VALUES (%s,%s)", (_entero('reporte_id'), _entero('institucion_id')))
        return redirect(url_for('canalizaciones'))
    with db() as c:
        c.execute("SELECT ca.*, i.nombre_institucion FROM canalizaciones ca JOIN instituciones i ON i.id = ca.institucion_id ORDER BY ca.id DESC")
        lista = c.fetchall()
        c.execute("SELECT * FROM instituciones ORDER BY nombre_institucion")
        insts = c.fetchall()
        c.execute("SELECT id, incidente FROM reportes ORDER BY id DESC")
        reportes = c.fetchall()
    return render_template('canalizaciones.html', canalizaciones=lista, instituciones=insts, reportes=reportes, sel=request.args.get('reporte_id', type=int))


@app.route('/evaluaciones')
@admin_required
def evaluaciones():
    with db() as c:
        c.execute("SELECT e.*, r.incidente FROM evaluaciones e JOIN reportes r ON r.id = e.reporte_id ORDER BY e.prioridad ASC, e.id DESC")
        lista = c.fetchall()
    return render_template('evaluaciones.html', evaluaciones=lista)


@app.route('/evaluaciones/nueva', methods=['GET', 'POST'])
@admin_required
def nueva_evaluacion():
    if request.method == 'POST':
        with db() as c:
            c.execute("INSERT INTO evaluaciones (reporte_id, nivel_riesgo, prioridad) VALUES (%s,%s,%s)", (_entero('reporte_id'), _texto('nivel_riesgo'), _entero('prioridad')))
        return redirect(url_for('evaluaciones'))
    with db() as c:
        c.execute("SELECT * FROM reportes r WHERE NOT EXISTS (SELECT 1 FROM evaluaciones e WHERE e.reporte_id = r.id) ORDER BY r.id DESC")
        reportes = c.fetchall()
    return render_template('nueva_evaluacion.html', reportes=reportes, sel=request.args.get('reporte_id', type=int))


@app.route('/cierres')
@admin_required
def cierres():
    with db() as c:
        c.execute("SELECT cr.*, ca.reporte_id, ca.responsable FROM cierres_retroalimentacion cr JOIN casos ca ON ca.id = cr.caso_id ORDER BY cr.id DESC")
        lista = c.fetchall()
    promedio = f"{sum(x['calificacion_satisfaccion'] for x in lista) / len(lista):.1f}" if lista else '—'
    return render_template('cierres.html', cierres=lista, promedio=promedio, cinco_estrellas=0)


@app.route('/mensajes')
@admin_required
def mensajes():
    with db() as c:
        c.execute("SELECT ca.id AS caso_id, ca.reporte_id, ca.responsable FROM casos ca WHERE EXISTS (SELECT 1 FROM comunicaciones m WHERE m.caso_id = ca.id) ORDER BY ca.id DESC")
        casos_msg = c.fetchall()
        c.execute("SELECT * FROM comunicaciones ORDER BY id")
        todos = c.fetchall()
    por_caso = {}
    for m in todos: por_caso.setdefault(m['caso_id'], []).append(m)
    return render_template('mensajes.html', conversaciones=[{**caso, 'mensajes': por_caso.get(caso['caso_id'], [])} for caso in casos_msg])


@app.route('/seguimientos')
@admin_required
def seguimientos():
    with db() as c:
        c.execute("SELECT st.*, ca.responsable FROM seguimiento_tiempo st JOIN casos ca ON ca.id = st.caso_id ORDER BY st.id DESC")
        lista = c.fetchall()
    return render_template('seguimientos.html', seguimientos=lista)


@app.route('/evidencias', methods=['GET', 'POST'])
@admin_required
def evidencias():
    if request.method == 'POST':
        archivo = request.files.get('archivo')
        if archivo:
            nombre = f"{uuid.uuid4().hex[:12]}_{secure_filename(archivo.filename)}"
            archivo.save(os.path.join(UPLOAD_DIR, nombre))
            with db() as c:
                c.execute("INSERT INTO documentos_evidencia (caso_id, ruta_archivo, tipo_evidencia) VALUES (%s,%s,%s)", (_entero('caso_id'), nombre, _texto('tipo_evidencia')))
        return redirect(url_for('evidencias'))
    with db() as c:
        c.execute("SELECT * FROM documentos_evidencia ORDER BY id DESC")
        lista = c.fetchall()
        c.execute("SELECT id, reporte_id FROM casos ORDER BY id DESC")
        casos_lista = c.fetchall()
    return render_template('evidencias.html', evidencias=lista, casos=casos_lista, casos_con_evidencia=0)


@app.route('/evidencia/<int:eid>')
@login_required
def ver_evidencia(eid):
    with db() as c:
        c.execute("""SELECT d.ruta_archivo, r.usuario_id FROM documentos_evidencia d
                     JOIN casos ca ON ca.id = d.caso_id
                     JOIN reportes r ON r.id = ca.reporte_id
                     WHERE d.id=%s""", (eid,))
        fila = c.fetchone()
    
    if not fila:
        abort(404)
        
    es_admin = session.get('rol') == 'admin'
    es_dueno = (fila['usuario_id'] == session['usuario_id'])
    
    if es_admin or es_dueno:
        if os.path.isfile(os.path.join(UPLOAD_DIR, fila['ruta_archivo'])):
            return send_from_directory(UPLOAD_DIR, fila['ruta_archivo'])
            
    abort(404)


@app.route('/zonas', methods=['GET', 'POST'])
@admin_required
def admin_zonas():
    if request.method == 'POST':
        with db() as c:
            c.execute("INSERT INTO zonas_riesgo (colonia, latitud, longitud, nivel_riesgo, descripcion) VALUES (%s,%s,%s,%s,%s)", (_texto('colonia'), float(request.form['latitud']), float(request.form['longitud']), _texto('nivel_riesgo'), _texto('descripcion')))
        return redirect(url_for('admin_zonas'))
    with db() as c:
        c.execute("SELECT * FROM zonas_riesgo ORDER BY id DESC")
        zonas = _zonas_para_mapa(c.fetchall())
    return render_template('zonas.html', zonas=zonas)


@app.route('/zonas/<int:zid>/eliminar', methods=['POST'])
@admin_required
def eliminar_zona(zid):
    with db() as c: c.execute("DELETE FROM zonas_riesgo WHERE id=%s", (zid,))
    return redirect(url_for('admin_zonas'))


@app.route('/usuarios')
@admin_required
def admin_usuarios():
    with db() as c:
        c.execute("SELECT id, nombre, correo, rol, password FROM usuarios ORDER BY id DESC")
        lista = c.fetchall()
    return render_template('admin_usuarios.html', usuarios=lista)


@app.route('/usuarios/nuevo', methods=['POST'])
@admin_required
def admin_nuevo_usuario():
    with db() as c:
        c.execute("INSERT INTO usuarios (nombre, correo, password, rol) VALUES (%s,%s,%s,%s)", (_texto('nombre'), _texto('correo'), request.form.get('password',''), _texto('rol')))
    return redirect(url_for('admin_usuarios'))


@app.route('/usuarios/<int:uid>/rol', methods=['POST'])
@admin_required
def cambiar_rol(uid):
    with db() as c: c.execute("UPDATE usuarios SET rol=%s WHERE id=%s", (_texto('rol'), uid))
    return redirect(url_for('admin_usuarios'))


@app.route('/usuarios/<int:uid>/eliminar', methods=['POST'])
@admin_required
def eliminar_usuario(uid):
    with db() as c: c.execute("DELETE FROM usuarios WHERE id=%s", (uid,))
    return redirect(url_for('admin_usuarios'))


@app.route('/perfil', methods=['GET', 'POST'])
@login_required
def perfil():
    uid = session['usuario_id']
    if request.method == 'POST':
        with db() as c:
            c.execute("UPDATE usuarios SET nombre=%s, correo=%s WHERE id=%s", (_texto('nombre'), _texto('correo'), uid))
        session['nombre'] = _texto('nombre')
        return redirect(url_for('perfil'))
    with db() as c:
        c.execute("SELECT * FROM usuarios WHERE id=%s", (uid,))
        usuario = c.fetchone()
        total = _contar(c, "SELECT COUNT(*) AS t FROM reportes WHERE usuario_id=%s", (uid,))
    return render_template('perfil.html', usuario=usuario, total_reportes=total, resueltos=0)


@app.route('/estadisticas')
def estadisticas():
    with db() as c:
        t = {'reportes': _contar(c, "SELECT COUNT(*) AS t FROM reportes"), 'usuarios': _contar(c, "SELECT COUNT(*) AS t FROM usuarios"), 'instituciones': _contar(c, "SELECT COUNT(*) AS t FROM instituciones"), 'cerrados': _contar(c, "SELECT COUNT(*) AS t FROM casos WHERE estatus_caso='Cerrado'")}
        datos_riesgo = [{'nivel_riesgo': 'Baja', 'total': 0}]
        datos_estados = [{'estatus_caso': 'Abierto', 'total': 0}]
    return render_template('estadisticas.html', total_reportes=t['reportes'], total_usuarios=t['usuarios'], total_instituciones=t['instituciones'], cerrados=t['cerrados'], datos_riesgo=datos_riesgo, datos_estados=datos_estados, total_casos=1)

# ---------------------------------------------------------------------------
# ERRORES
# ---------------------------------------------------------------------------
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.getenv('PORT', 5000)), debug=False, use_reloader=False)

import os
import re
import hmac
import time
import uuid
import secrets
from contextlib import contextmanager
from datetime import date, timedelta
from functools import wraps

import pymysql
from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash, send_from_directory, abort)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

try:  # opcional: carga variables desde un archivo .env
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from database.bd import obtener_conexion

# ---------------------------------------------------------------------------
# CONFIGURACIÓN
# ---------------------------------------------------------------------------
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
FRONTEND_DIR = os.path.join(BASE_DIR, 'frontend')
STATIC_DIR = os.path.join(FRONTEND_DIR, 'static')
# Las evidencias se guardan FUERA de /static para que no sean públicas.
UPLOAD_DIR = os.path.join(BASE_DIR, 'uploads_privados')
# Carpeta antigua (pública). Solo se lee para no perder evidencias ya subidas.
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


def _cargar_secret_key():
    """Usa SECRET_KEY del entorno; si no existe la genera una vez y la guarda,
    para que las sesiones no se pierdan al reiniciar el servidor."""
    clave = os.getenv('SECRET_KEY')
    if clave:
        return clave
    ruta = os.path.join(os.path.dirname(__file__), '.secret_key')
    if os.path.exists(ruta):
        with open(ruta, encoding='utf-8') as f:
            return f.read().strip()
    clave = secrets.token_hex(32)
    with open(ruta, 'w', encoding='utf-8') as f:
        f.write(clave)
    return clave


app = Flask(__name__, template_folder=FRONTEND_DIR, static_folder=STATIC_DIR)
app.config.update(
    SECRET_KEY=_cargar_secret_key(),
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,  # 16 MB
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax',
    SESSION_COOKIE_SECURE=os.getenv('SESSION_COOKIE_SECURE') == '1',  # actívalo con HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(hours=4),
)


# ---------------------------------------------------------------------------
# BASE DE DATOS
# ---------------------------------------------------------------------------
@contextmanager
def db():
    """Entrega un cursor; hace commit al salir bien, rollback si hay error
    y SIEMPRE cierra la conexión."""
    conexion = obtener_conexion()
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
    c.execute(sql, params)
    return c.fetchone()['t']


# Reporte + último nivel de riesgo evaluado + estatus/id del caso (sin filas duplicadas)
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
            return _error(400, 'Solicitud no válida',
                          'Tu sesión expiró o el formulario no es válido. '
                          'Recarga la página e inténtalo de nuevo.')


@app.after_request
def cabeceras_seguridad(resp):
    resp.headers.setdefault('X-Content-Type-Options', 'nosniff')
    resp.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    resp.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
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
    """Evita redirecciones abiertas: solo rutas internas."""
    if destino and destino.startswith('/') and not destino.startswith('//') and '\\' not in destino:
        return destino
    return None


# Límite simple de intentos de login (en memoria; suficiente para un solo proceso)
_intentos = {}
MAX_INTENTOS = 5
BLOQUEO_SEG = 300


def _bloqueado(clave):
    ahora = time.time()
    recientes = [t for t in _intentos.get(clave, []) if ahora - t < BLOQUEO_SEG]
    _intentos[clave] = recientes
    return len(recientes) >= MAX_INTENTOS


def _registrar_fallo(clave):
    _intentos.setdefault(clave, []).append(time.time())


# ---------------------------------------------------------------------------
# UTILIDADES DE FORMULARIO
# ---------------------------------------------------------------------------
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
        app.logger.error("Error de BD al calcular totales: %s", e)
        return {'reportes': 0, 'instituciones': 0, 'cerrados': 0, 'usuarios': 0}


def _zonas_para_mapa(filas):
    return [{
        'id': z.get('id'),
        'colonia': z.get('colonia') or '',
        'latitud': float(z.get('latitud') or 0),
        'longitud': float(z.get('longitud') or 0),
        'nivel_riesgo': z.get('nivel_riesgo') or 'Baja',
        'descripcion': z.get('descripcion') or '',
        'reportes': int(z.get('reportes') or 0),
    } for z in filas]


# ---------------------------------------------------------------------------
# PÚBLICAS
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
            c.execute("""SELECT z.*,
                         (SELECT COUNT(*) FROM reportes r
                           WHERE z.colonia <> ''
                             AND (LOCATE(z.colonia, r.incidente) > 0
                                  OR LOCATE(z.colonia, COALESCE(r.ubicacion, '')) > 0)) AS reportes
                         FROM zonas_riesgo z ORDER BY z.id DESC""")
            zonas = _zonas_para_mapa(c.fetchall())
    except Exception as e:
        app.logger.warning("No se pudieron cargar las zonas de riesgo: %s", e)
    return render_template('nosotros.html', total_reportes=t['reportes'],
                           total_instituciones=t['instituciones'], cerrados=t['cerrados'],
                           total_usuarios=t['usuarios'], zonas=zonas)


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
        clave = f"{request.remote_addr}|{correo}"
        if _bloqueado(clave):
            return render_template('login.html', destino=destino, error=(
                'Demasiados intentos fallidos. Espera unos minutos e inténtalo de nuevo.')), 429
        with db() as c:
            c.execute("SELECT * FROM usuarios WHERE correo=%s", (correo,))
            u = c.fetchone()
        if u and check_password_hash(u['password'], password):
            _intentos.pop(clave, None)
            session.clear()  # evita fijación de sesión
            session.permanent = True
            session['usuario_id'] = u['id']
            session['nombre'] = u['nombre']
            session['rol'] = u.get('rol') or 'user'
            if destino:
                return redirect(destino)
            return redirect(url_for('panel_reportes') if session['rol'] == 'admin'
                            else url_for('mis_reportes'))
        _registrar_fallo(clave)
        return render_template('login.html', destino=destino, error='Correo o contraseña incorrectos')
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
        error = None
        if not nombre:
            error = 'Escribe tu nombre completo.'
        elif not EMAIL_RE.match(correo):
            error = 'Escribe un correo electrónico válido.'
        elif len(password) < MIN_PASSWORD:
            error = f'La contraseña debe tener al menos {MIN_PASSWORD} caracteres.'
        elif password != confirmar:
            error = 'Las contraseñas no coinciden.'
        if error:
            return render_template('registro.html', error=error)
        try:
            with db() as c:
                c.execute("INSERT INTO usuarios (nombre, correo, password, rol) VALUES (%s,%s,%s,'user')",
                          (nombre, correo, generate_password_hash(password)))
        except pymysql.err.IntegrityError:
            return render_template('registro.html', error='Ese correo ya está registrado. Prueba con otro.')
        flash('Cuenta creada. Ya puedes iniciar sesión.', 'exito')
        return redirect(url_for('login'))
    return render_template('registro.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('inicio'))


# ---------------------------------------------------------------------------
# REPORTES (ciudadano)
# ---------------------------------------------------------------------------
@app.route('/nuevo-reporte', methods=['GET', 'POST'])
@login_required
def nuevo_reporte():
    if request.method == 'POST':
        incidente = _texto('incidente', 5000)
        categoria = _texto('categoria', 60)
        fecha_txt = _texto('fecha', 10)
        ubicacion = _texto('ubicacion', 255) or None
        urgencia = _texto('nivel_riesgo', 10)
        error = None
        fecha_inc = None
        if len(incidente) < 10:
            error = 'Describe el incidente con un poco más de detalle (mínimo 10 caracteres).'
        elif categoria not in CATEGORIAS:
            error = 'Selecciona un tipo de incidente válido.'
        elif urgencia not in NIVELES:
            error = 'Selecciona un nivel de urgencia.'
        else:
            try:
                fecha_inc = date.fromisoformat(fecha_txt)
                if fecha_inc > date.today():
                    error = 'La fecha del incidente no puede ser futura.'
            except ValueError:
                error = 'La fecha del incidente no es válida.'
        if error:
            flash(error, 'error')
            return redirect(url_for('nuevo_reporte'))
        with db() as c:
            c.execute("""INSERT INTO reportes
                         (incidente, categoria, fecha_incidente, ubicacion, urgencia_reportada, usuario_id)
                         VALUES (%s,%s,%s,%s,%s,%s)""",
                      (incidente, categoria, fecha_inc.isoformat(), ubicacion, urgencia, session['usuario_id']))
        flash('Reporte registrado correctamente. Te avisaremos por aquí cuando avance.', 'exito')
        return redirect(url_for('mis_reportes'))
    return render_template('nuevo_reporte.html', hoy=date.today().isoformat())


@app.route('/mis-reportes')
@login_required
def mis_reportes():
    with db() as c:
        c.execute(REPORTE_SQL + " WHERE r.usuario_id=%s ORDER BY r.id DESC", (session['usuario_id'],))
        todos = c.fetchall()

    # Las estadísticas se calculan sobre TODOS los reportes, no sobre el filtro.
    def _proceso(r):
        return r.get('estatus_caso') in ('Abierto', 'En proceso')

    pendientes = sum(1 for r in todos if not r.get('estatus_caso'))
    en_proceso = sum(1 for r in todos if _proceso(r))
    resueltos = sum(1 for r in todos if r.get('estatus_caso') == 'Cerrado')

    estado = request.args.get('estado')
    if estado == 'pendiente':
        reportes = [r for r in todos if not r.get('estatus_caso')]
    elif estado == 'proceso':
        reportes = [r for r in todos if _proceso(r)]
    elif estado == 'resuelto':
        reportes = [r for r in todos if r.get('estatus_caso') == 'Cerrado']
    else:
        reportes = todos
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
            if not mensaje:
                flash('Escribe un mensaje antes de enviarlo.', 'error')
            elif not reporte['caso_id']:
                flash('Aún no hay un caso asignado; tu mensaje no se envió.', 'aviso')
            else:
                c.execute("INSERT INTO comunicaciones (caso_id, remitente, mensaje) VALUES (%s,%s,%s)",
                          (reporte['caso_id'], 'oficial' if es_admin else 'ciudadano', mensaje))
            return redirect(url_for('detalle_reporte', rid=rid))

        c.execute("""SELECT c.* FROM comunicaciones c
                     JOIN casos ca ON ca.id = c.caso_id
                     WHERE ca.reporte_id=%s ORDER BY c.id""", (rid,))
        comunicaciones = c.fetchall()
        c.execute("""SELECT d.* FROM documentos_evidencia d
                     JOIN casos ca ON ca.id = d.caso_id
                     WHERE ca.reporte_id=%s ORDER BY d.id""", (rid,))
        evidencias = c.fetchall()
        c.execute("""SELECT i.nombre_institucion FROM canalizaciones cn
                     JOIN instituciones i ON i.id = cn.institucion_id
                     WHERE cn.reporte_id=%s ORDER BY cn.id DESC LIMIT 1""", (rid,))
        inst = c.fetchone()
    return render_template('detalle_reporte.html', reporte=reporte,
                           comunicaciones=comunicaciones, evidencias=evidencias,
                           canalizado=inst is not None,
                           institucion=inst['nombre_institucion'] if inst else None,
                           es_admin=es_admin)


@app.route('/buscar')
@login_required
def buscar():
    q = (request.args.get('q') or '').strip()[:100]
    reportes = []
    if q:
        patron = '%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
        sql = REPORTE_SQL + """ WHERE (r.incidente LIKE %s OR r.categoria LIKE %s
                                  OR r.ubicacion LIKE %s OR CAST(r.id AS CHAR) = %s)"""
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
# ADMIN: PANEL, CASOS
# ---------------------------------------------------------------------------
@app.route('/panel')
@admin_required
def panel_reportes():
    with db() as c:
        c.execute(REPORTE_SQL + " ORDER BY r.id DESC")
        reportes = c.fetchall()
    return render_template(
        'panel_reportes.html', reportes=reportes, total=len(reportes),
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
        reporte_id = _entero('reporte_id')
        responsable = _texto('responsable', 120)
        estatus = _texto('estatus_caso', 20) or 'Abierto'
        if not reporte_id or not responsable or estatus not in ESTATUS_INICIAL:
            flash('Revisa los datos del formulario.', 'error')
            return redirect(url_for('nuevo_caso'))
        error, nuevo_id = None, None
        try:
            with db() as c:
                c.execute("SELECT id FROM reportes WHERE id=%s", (reporte_id,))
                if not c.fetchone():
                    error = 'El reporte seleccionado no existe.'
                else:
                    c.execute("SELECT id FROM casos WHERE reporte_id=%s", (reporte_id,))
                    if c.fetchone():
                        error = 'Ese reporte ya tiene un caso asignado.'
                    else:
                        c.execute("INSERT INTO casos (reporte_id, responsable, estatus_caso) VALUES (%s,%s,%s)",
                                  (reporte_id, responsable, estatus))
                        nuevo_id = c.lastrowid
        except pymysql.err.IntegrityError:
            error = 'Ese reporte ya tiene un caso asignado.'
        if error:
            flash(error, 'error')
            return redirect(url_for('nuevo_caso'))
        flash('Caso creado correctamente.', 'exito')
        return redirect(url_for('detalle_caso', cid=nuevo_id))

    with db() as c:
        c.execute("""SELECT r.* FROM reportes r
                     WHERE NOT EXISTS (SELECT 1 FROM casos ca WHERE ca.reporte_id = r.id)
                     ORDER BY r.id DESC""")
        reportes_sin_caso = c.fetchall()
    return render_template('nuevo_caso.html', reportes_sin_caso=reportes_sin_caso,
                           sel=request.args.get('reporte_id', type=int))


@app.route('/caso/<int:cid>')
@admin_required
def detalle_caso(cid):
    with db() as c:
        c.execute("""SELECT ca.*, r.incidente, r.categoria, r.ubicacion, r.urgencia_reportada
                     FROM casos ca JOIN reportes r ON r.id = ca.reporte_id
                     WHERE ca.id=%s""", (cid,))
        caso = c.fetchone()
        if not caso:
            abort(404)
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
        c.execute("SELECT estatus_caso FROM casos WHERE id=%s", (cid,))
        caso = c.fetchone()
        if not caso:
            abort(404)
        if caso['estatus_caso'] == 'Cerrado':
            flash('El caso ya está cerrado; no se pueden registrar más avances.', 'aviso')
        elif not comentario:
            flash('Escribe el avance antes de guardarlo.', 'error')
        else:
            c.execute("INSERT INTO seguimiento_tiempo (caso_id, comentario_avance) VALUES (%s,%s)",
                      (cid, comentario))
            if caso['estatus_caso'] == 'Abierto':  # primer avance => en proceso
                c.execute("UPDATE casos SET estatus_caso='En proceso' WHERE id=%s", (cid,))
            flash('Avance registrado.', 'exito')
    return redirect(url_for('detalle_caso', cid=cid, tab='seguimiento'))


@app.route('/caso/<int:cid>/mensaje', methods=['POST'])
@admin_required
def mensaje_caso(cid):
    mensaje = _texto('mensaje', 1000)
    with db() as c:
        c.execute("SELECT id FROM casos WHERE id=%s", (cid,))
        if not c.fetchone():
            abort(404)
        if mensaje:
            c.execute("INSERT INTO comunicaciones (caso_id, remitente, mensaje) VALUES (%s,'oficial',%s)",
                      (cid, mensaje))
        else:
            flash('Escribe un mensaje antes de enviarlo.', 'error')
    if request.form.get('volver') == 'mensajes':
        return redirect(url_for('mensajes'))
    return redirect(url_for('detalle_caso', cid=cid, tab='mensajes'))


@app.route('/caso/<int:cid>/cerrar', methods=['POST'])
@admin_required
def cerrar_caso(cid):
    calif = _entero('calificacion')
    lecciones = _texto('lecciones', 2000)
    if calif is None or not 1 <= calif <= 5 or not lecciones:
        flash('Indica una calificación de 1 a 5 y las lecciones aprendidas.', 'error')
        return redirect(url_for('detalle_caso', cid=cid, tab='cierre'))
    with db() as c:
        c.execute("SELECT estatus_caso FROM casos WHERE id=%s", (cid,))
        caso = c.fetchone()
        if not caso:
            abort(404)
        if caso['estatus_caso'] == 'Cerrado':
            flash('Este caso ya estaba cerrado.', 'aviso')
        else:
            c.execute("""INSERT INTO cierres_retroalimentacion
                         (caso_id, calificacion_satisfaccion, lecciones_aprendidas) VALUES (%s,%s,%s)""",
                      (cid, calif, lecciones))
            c.execute("UPDATE casos SET estatus_caso='Cerrado' WHERE id=%s", (cid,))
            c.execute("INSERT INTO comunicaciones (caso_id, remitente, mensaje) VALUES (%s,'oficial',%s)",
                      (cid, 'Tu caso fue marcado como cerrado. Si necesitas más apoyo, '
                            'puedes registrar un nuevo reporte en cualquier momento.'))
            flash('Caso cerrado correctamente.', 'exito')
    return redirect(url_for('detalle_caso', cid=cid, tab='cierre'))


# ---------------------------------------------------------------------------
# ADMIN: INSTITUCIONES Y CANALIZACIONES
# ---------------------------------------------------------------------------
@app.route('/instituciones', methods=['GET', 'POST'])
@admin_required
def instituciones():
    if request.method == 'POST':
        nombre, esp, contacto = _texto('nombre', 150), _texto('especialidad', 150), _texto('contacto', 150)
        if not (nombre and esp and contacto):
            flash('Completa nombre, especialidad y contacto.', 'error')
        else:
            with db() as c:
                c.execute("INSERT INTO instituciones (nombre_institucion, especialidad, contacto) VALUES (%s,%s,%s)",
                          (nombre, esp, contacto))
            flash('Institución registrada.', 'exito')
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
        if not institucion:
            abort(404)
        c.execute("SELECT * FROM canalizaciones WHERE institucion_id=%s ORDER BY id DESC", (iid,))
        lista = c.fetchall()
        cerrados = _contar(c, """SELECT COUNT(DISTINCT ca.id) AS t FROM casos ca
                                 JOIN canalizaciones cn ON cn.reporte_id = ca.reporte_id
                                 WHERE cn.institucion_id=%s AND ca.estatus_caso='Cerrado'""", (iid,))
    return render_template('detalle_institucion.html', institucion=institucion,
                           canalizaciones=lista, cerrados=cerrados)


@app.route('/canalizaciones', methods=['GET', 'POST'])
@admin_required
def canalizaciones():
    if request.method == 'POST':
        reporte_id, inst_id = _entero('reporte_id'), _entero('institucion_id')
        error = None
        if not reporte_id or not inst_id:
            error = 'Selecciona un reporte y una institución.'
        else:
            with db() as c:
                c.execute("SELECT id FROM reportes WHERE id=%s", (reporte_id,))
                existe_r = c.fetchone()
                c.execute("SELECT id FROM instituciones WHERE id=%s", (inst_id,))
                existe_i = c.fetchone()
                c.execute("SELECT id FROM canalizaciones WHERE reporte_id=%s AND institucion_id=%s",
                          (reporte_id, inst_id))
                duplicada = c.fetchone()
                if not existe_r or not existe_i:
                    error = 'El reporte o la institución no existen.'
                elif duplicada:
                    error = 'Ese reporte ya fue canalizado a esa institución.'
                else:
                    c.execute("INSERT INTO canalizaciones (reporte_id, institucion_id) VALUES (%s,%s)",
                              (reporte_id, inst_id))
        flash(error or 'Reporte canalizado correctamente.', 'error' if error else 'exito')
        return redirect(url_for('canalizaciones'))
    with db() as c:
        c.execute("""SELECT ca.*, i.nombre_institucion FROM canalizaciones ca
                     JOIN instituciones i ON i.id = ca.institucion_id
                     ORDER BY ca.id DESC""")
        lista = c.fetchall()
        c.execute("SELECT * FROM instituciones ORDER BY nombre_institucion")
        insts = c.fetchall()
        c.execute("SELECT id, incidente FROM reportes ORDER BY id DESC")
        reportes = c.fetchall()
    return render_template('canalizaciones.html', canalizaciones=lista, instituciones=insts,
                           reportes=reportes, sel=request.args.get('reporte_id', type=int))


# ---------------------------------------------------------------------------
# ADMIN: EVALUACIONES, CIERRES, MENSAJES, SEGUIMIENTOS
# ---------------------------------------------------------------------------
@app.route('/evaluaciones')
@admin_required
def evaluaciones():
    with db() as c:
        # prioridad 1 = más urgente  => orden ASCENDENTE
        c.execute("""SELECT e.*, r.incidente FROM evaluaciones e
                     JOIN reportes r ON r.id = e.reporte_id
                     WHERE e.nivel_riesgo IS NOT NULL
                     ORDER BY e.prioridad ASC, e.id DESC""")
        lista = c.fetchall()
    return render_template('evaluaciones.html', evaluaciones=lista)


@app.route('/evaluaciones/nueva', methods=['GET', 'POST'])
@admin_required
def nueva_evaluacion():
    if request.method == 'POST':
        reporte_id, prioridad = _entero('reporte_id'), _entero('prioridad')
        nivel = _texto('nivel_riesgo', 10)
        if not reporte_id or nivel not in NIVELES or prioridad is None or not 1 <= prioridad <= 4:
            flash('Revisa el reporte, el nivel de riesgo y la prioridad (1 a 4).', 'error')
            return redirect(url_for('nueva_evaluacion'))
        with db() as c:
            c.execute("SELECT id FROM reportes WHERE id=%s", (reporte_id,))
            if not c.fetchone():
                flash('El reporte seleccionado no existe.', 'error')
                return redirect(url_for('nueva_evaluacion'))
            c.execute("SELECT id FROM evaluaciones WHERE reporte_id=%s", (reporte_id,))
            if c.fetchone():
                flash('Ese reporte ya fue evaluado.', 'aviso')
                return redirect(url_for('evaluaciones'))
            c.execute("INSERT INTO evaluaciones (reporte_id, nivel_riesgo, prioridad) VALUES (%s,%s,%s)",
                      (reporte_id, nivel, prioridad))
        flash('Evaluación guardada.', 'exito')
        return redirect(url_for('evaluaciones'))
    with db() as c:
        c.execute("""SELECT r.* FROM reportes r
                     WHERE NOT EXISTS (SELECT 1 FROM evaluaciones e WHERE e.reporte_id = r.id)
                     ORDER BY r.id DESC""")
        reportes = c.fetchall()
    return render_template('nueva_evaluacion.html', reportes=reportes,
                           sel=request.args.get('reporte_id', type=int))


@app.route('/cierres')
@admin_required
def cierres():
    with db() as c:
        c.execute("""SELECT cr.*, ca.reporte_id, ca.responsable
                     FROM cierres_retroalimentacion cr
                     JOIN casos ca ON ca.id = cr.caso_id
                     ORDER BY cr.id DESC""")
        lista = c.fetchall()
    if lista:
        promedio = f"{sum(x['calificacion_satisfaccion'] for x in lista) / len(lista):.1f}"
        cinco = sum(1 for x in lista if x['calificacion_satisfaccion'] == 5)
    else:
        promedio, cinco = '—', 0
    return render_template('cierres.html', cierres=lista, promedio=promedio, cinco_estrellas=cinco)


@app.route('/mensajes')
@admin_required
def mensajes():
    with db() as c:
        c.execute("""SELECT ca.id AS caso_id, ca.reporte_id, ca.responsable FROM casos ca
                     WHERE EXISTS (SELECT 1 FROM comunicaciones m WHERE m.caso_id = ca.id)
                     ORDER BY ca.id DESC""")
        casos_msg = c.fetchall()
        c.execute("SELECT * FROM comunicaciones ORDER BY id")
        todos = c.fetchall()
    por_caso = {}
    for m in todos:
        por_caso.setdefault(m['caso_id'], []).append(m)
    conversaciones = [{**caso, 'mensajes': por_caso.get(caso['caso_id'], [])} for caso in casos_msg]
    return render_template('mensajes.html', conversaciones=conversaciones)


@app.route('/seguimientos')
@admin_required
def seguimientos():
    with db() as c:
        c.execute("""SELECT st.*, ca.responsable FROM seguimiento_tiempo st
                     JOIN casos ca ON ca.id = st.caso_id ORDER BY st.id DESC""")
        lista = c.fetchall()
    return render_template('seguimientos.html', seguimientos=lista)


# ---------------------------------------------------------------------------
# ADMIN: EVIDENCIAS (archivos privados)
# ---------------------------------------------------------------------------
@app.route('/evidencias', methods=['GET', 'POST'])
@admin_required
def evidencias():
    if request.method == 'POST':
        caso_id = _entero('caso_id')
        tipo = _texto('tipo_evidencia', 100)
        archivo = request.files.get('archivo')
        if not caso_id or not tipo or not archivo or not archivo.filename:
            flash('Selecciona un caso, indica el tipo y elige un archivo.', 'error')
            return redirect(url_for('evidencias'))
        ext = os.path.splitext(archivo.filename)[1].lower().lstrip('.')
        if ext not in ALLOWED_EXT:
            flash('Tipo de archivo no permitido. Usa: ' + ', '.join(sorted(ALLOWED_EXT)), 'error')
            return redirect(url_for('evidencias'))
        base = secure_filename(archivo.filename) or 'archivo'
        if not base.lower().endswith('.' + ext):
            base += '.' + ext
        nombre = f"{uuid.uuid4().hex[:12]}_{base}"  # nunca sobrescribe otro archivo
        with db() as c:
            c.execute("SELECT id FROM casos WHERE id=%s", (caso_id,))
            if not c.fetchone():
                flash('El caso seleccionado no existe.', 'error')
                return redirect(url_for('evidencias'))
            archivo.save(os.path.join(UPLOAD_DIR, nombre))
            c.execute("INSERT INTO documentos_evidencia (caso_id, ruta_archivo, tipo_evidencia) VALUES (%s,%s,%s)",
                      (caso_id, nombre, tipo))
        flash('Evidencia registrada.', 'exito')
        return redirect(url_for('evidencias'))

    with db() as c:
        c.execute("SELECT * FROM documentos_evidencia ORDER BY id DESC")
        lista = c.fetchall()
        c.execute("SELECT id, reporte_id FROM casos ORDER BY id DESC")
        casos_lista = c.fetchall()
        con_evidencia = _contar(c, "SELECT COUNT(DISTINCT caso_id) AS t FROM documentos_evidencia")
    return render_template('evidencias.html', evidencias=lista, casos=casos_lista,
                           casos_con_evidencia=con_evidencia)


@app.route('/evidencia/<int:eid>')
@login_required
def ver_evidencia(eid):
    """Entrega el archivo solo al administrador o al dueño del reporte."""
    with db() as c:
        c.execute("""SELECT d.ruta_archivo, r.usuario_id
                     FROM documentos_evidencia d
                     JOIN casos ca ON ca.id = d.caso_id
                     JOIN reportes r ON r.id = ca.reporte_id
                     WHERE d.id=%s""", (eid,))
        fila = c.fetchone()
    if not fila or not (session.get('rol') == 'admin' or fila['usuario_id'] == session['usuario_id']):
        abort(404)
    nombre = os.path.basename(fila['ruta_archivo'] or '')  # también sirve para rutas antiguas
    if not nombre:
        abort(404)
    for carpeta in (UPLOAD_DIR, LEGACY_UPLOAD_DIR):
        if os.path.isfile(os.path.join(carpeta, nombre)):
            return send_from_directory(carpeta, nombre)
    abort(404)


# ---------------------------------------------------------------------------
# ADMIN: ZONAS DE RIESGO (alimentan el mapa de "Nosotros")
# ---------------------------------------------------------------------------
@app.route('/zonas', methods=['GET', 'POST'])
@admin_required
def admin_zonas():
    if request.method == 'POST':
        colonia = _texto('colonia', 120)
        nivel = _texto('nivel_riesgo', 10)
        descripcion = _texto('descripcion', 255)
        try:
            lat, lng = float(request.form['latitud']), float(request.form['longitud'])
        except (KeyError, ValueError):
            lat = lng = None
        if not colonia or nivel not in NIVELES or lat is None or not (-90 <= lat <= 90 and -180 <= lng <= 180):
            flash('Completa la colonia, el nivel y marca el punto en el mapa.', 'error')
        else:
            with db() as c:
                c.execute("""INSERT INTO zonas_riesgo (colonia, latitud, longitud, nivel_riesgo, descripcion)
                             VALUES (%s,%s,%s,%s,%s)""", (colonia, lat, lng, nivel, descripcion))
            flash('Zona registrada.', 'exito')
        return redirect(url_for('admin_zonas'))
    with db() as c:
        c.execute("SELECT * FROM zonas_riesgo ORDER BY id DESC")
        zonas = _zonas_para_mapa(c.fetchall())
    return render_template('zonas.html', zonas=zonas)


@app.route('/zonas/<int:zid>/eliminar', methods=['POST'])
@admin_required
def eliminar_zona(zid):
    with db() as c:
        c.execute("DELETE FROM zonas_riesgo WHERE id=%s", (zid,))
    flash('Zona eliminada.', 'exito')
    return redirect(url_for('admin_zonas'))


# ---------------------------------------------------------------------------
# ADMIN: USUARIOS
# ---------------------------------------------------------------------------
@app.route('/usuarios')
@admin_required
def admin_usuarios():
    with db() as c:
        c.execute("SELECT id, nombre, correo, rol FROM usuarios ORDER BY id DESC")
        lista = c.fetchall()
    return render_template('admin_usuarios.html', usuarios=lista)


@app.route('/usuarios/nuevo', methods=['POST'])
@admin_required
def admin_nuevo_usuario():
    nombre = _texto('nombre', 100)
    correo = _texto('correo', 150).lower()
    password = request.form.get('password', '')
    rol = _texto('rol', 10)
    if rol not in ROLES:
        rol = 'user'
    if not nombre or not EMAIL_RE.match(correo):
        flash('Escribe un nombre y un correo válido.', 'error')
    elif len(password) < MIN_PASSWORD:
        flash(f'La contraseña debe tener al menos {MIN_PASSWORD} caracteres.', 'error')
    else:
        try:
            with db() as c:
                c.execute("INSERT INTO usuarios (nombre, correo, password, rol) VALUES (%s,%s,%s,%s)",
                          (nombre, correo, generate_password_hash(password), rol))
            flash('Usuario creado correctamente.', 'exito')
        except pymysql.err.IntegrityError:
            flash('Ese correo ya existe.', 'error')
    return redirect(url_for('admin_usuarios'))


@app.route('/usuarios/<int:uid>/rol', methods=['POST'])
@admin_required
def cambiar_rol(uid):
    rol = _texto('rol', 10)
    if rol not in ROLES:
        flash('Rol no válido.', 'error')
    elif uid == session['usuario_id']:
        flash('No puedes cambiar tu propio rol.', 'error')
    else:
        with db() as c:
            c.execute("UPDATE usuarios SET rol=%s WHERE id=%s", (rol, uid))
        flash('Rol actualizado.', 'exito')
    return redirect(url_for('admin_usuarios'))


@app.route('/usuarios/<int:uid>/eliminar', methods=['POST'])
@admin_required
def eliminar_usuario(uid):
    if uid == session['usuario_id']:
        flash('No puedes eliminar tu propia cuenta.', 'error')
        return redirect(url_for('admin_usuarios'))
    try:
        with db() as c:
            c.execute("DELETE FROM usuarios WHERE id=%s", (uid,))
        flash('Usuario eliminado.', 'exito')
    except pymysql.err.IntegrityError:
        flash('No se puede eliminar: el usuario tiene reportes u otros datos asociados.', 'error')
    return redirect(url_for('admin_usuarios'))


# ---------------------------------------------------------------------------
# PERFIL Y ESTADÍSTICAS
# ---------------------------------------------------------------------------
@app.route('/perfil', methods=['GET', 'POST'])
@login_required
def perfil():
    uid = session['usuario_id']
    if request.method == 'POST':
        nombre = _texto('nombre', 100)
        correo = _texto('correo', 150).lower()
        nueva = request.form.get('password', '')
        actual = request.form.get('password_actual', '')
        error = None
        if not nombre or not EMAIL_RE.match(correo):
            error = 'Escribe un nombre y un correo válido.'
        elif nueva and len(nueva) < MIN_PASSWORD:
            error = f'La nueva contraseña debe tener al menos {MIN_PASSWORD} caracteres.'
        try:
            if not error:
                with db() as c:
                    c.execute("SELECT password FROM usuarios WHERE id=%s", (uid,))
                    u = c.fetchone()
                    if nueva and not check_password_hash(u['password'], actual):
                        error = 'La contraseña actual no es correcta.'
                    elif nueva:
                        c.execute("UPDATE usuarios SET nombre=%s, correo=%s, password=%s WHERE id=%s",
                                  (nombre, correo, generate_password_hash(nueva), uid))
                    else:
                        c.execute("UPDATE usuarios SET nombre=%s, correo=%s WHERE id=%s", (nombre, correo, uid))
        except pymysql.err.IntegrityError:
            error = 'Ese correo ya está en uso por otra cuenta.'
        if error:
            flash(error, 'error')
        else:
            session['nombre'] = nombre
            flash('Datos actualizados.', 'exito')
        return redirect(url_for('perfil'))

    with db() as c:
        c.execute("SELECT * FROM usuarios WHERE id=%s", (uid,))
        usuario = c.fetchone()
        total = _contar(c, "SELECT COUNT(*) AS t FROM reportes WHERE usuario_id=%s", (uid,))
        resueltos = _contar(c, """SELECT COUNT(*) AS t FROM casos ca
                                  JOIN reportes r ON r.id = ca.reporte_id
                                  WHERE r.usuario_id=%s AND ca.estatus_caso='Cerrado'""", (uid,))
    return render_template('perfil.html', usuario=usuario, total_reportes=total, resueltos=resueltos)


@app.route('/estadisticas')
def estadisticas():
    with db() as c:
        t = {
            'reportes': _contar(c, "SELECT COUNT(*) AS t FROM reportes"),
            'usuarios': _contar(c, "SELECT COUNT(*) AS t FROM usuarios"),
            'instituciones': _contar(c, "SELECT COUNT(*) AS t FROM instituciones"),
            'cerrados': _contar(c, "SELECT COUNT(*) AS t FROM casos WHERE estatus_caso='Cerrado'"),
        }
        c.execute("""SELECT nivel_riesgo, COUNT(*) AS total FROM evaluaciones
                     WHERE nivel_riesgo IS NOT NULL GROUP BY nivel_riesgo
                     ORDER BY FIELD(nivel_riesgo,'Baja','Media','Alta','Crítica')""")
        datos_riesgo = c.fetchall()
        c.execute("""SELECT estatus_caso, COUNT(*) AS total FROM casos
                     WHERE estatus_caso IS NOT NULL GROUP BY estatus_caso""")
        datos_estados = c.fetchall()
    total_casos = sum(d['total'] for d in datos_estados) or 1
    return render_template('estadisticas.html', total_reportes=t['reportes'], total_usuarios=t['usuarios'],
                           total_instituciones=t['instituciones'], cerrados=t['cerrados'],
                           datos_riesgo=datos_riesgo, datos_estados=datos_estados, total_casos=total_casos)


# ---------------------------------------------------------------------------
# ERRORES
# ---------------------------------------------------------------------------
@app.errorhandler(404)
def not_found(e):
    return _error(404, 'Página no encontrada', 'Lo sentimos, no pudimos encontrar lo que buscas.')


@app.errorhandler(413)
def too_large(e):
    return _error(413, 'Archivo demasiado grande', 'El archivo supera el límite de 16 MB.')


@app.errorhandler(500)
def server_error(e):
    return _error(500, 'Algo salió mal', 'Ocurrió un error inesperado. Inténtalo de nuevo en unos minutos.')


if __name__ == '__main__':
    app.run(host=os.getenv('FLASK_HOST', '127.0.0.1'), port=int(os.getenv('FLASK_PORT', '5000')),
            debug=os.getenv('FLASK_DEBUG') == '1', use_reloader=False)

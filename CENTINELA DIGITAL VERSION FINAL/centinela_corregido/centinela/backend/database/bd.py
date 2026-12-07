import os
import pymysql
import pymysql.cursors

def obtener_conexion():
    # Obtenemos la ruta absoluta de la carpeta donde está este archivo (database)
    directorio_actual = os.path.dirname(os.path.abspath(__file__))
    
    # Subimos un nivel para llegar a la carpeta 'backend' y buscamos 'ca.pem'
    ruta_ca = os.path.join(directorio_actual, '..', 'ca.pem')

    return pymysql.connect(
        host=os.getenv('DB_HOST', '127.0.0.1'),
        port=int(os.getenv('DB_PORT', 3306)),
        user=os.getenv('DB_USER', 'root'),
        password=os.getenv('DB_PASSWORD', ''),
        database=os.getenv('DB_NAME', 'centinela_db'),
        charset='utf8mb4',
        cursorclass=pymysql.cursors.DictCursor,
        connect_timeout=5,
        autocommit=False,
        # Le pasamos el certificado para la conexión SSL obligatoria de Aiven
        ssl={'ca': ruta_ca} 
    )

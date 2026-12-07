import os
import pymysql
import pymysql.cursors

def obtener_conexion():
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
        # ESTA ES LA LÍNEA MÁGICA PARA QUE RENDER ACEPTE AIVEN:
        ssl_verify_cert=False 
    )

import os
import json
import datetime
import numpy as np
import statsmodels.api as sm
import jwt
import bcrypt
import pymysql
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from typing import List, Optional
from dotenv import load_dotenv

load_dotenv()

JWT_SECRET = os.getenv("JWT_SECRET", "clave_secreta_muy_segura_logit_probit_2026_lp2")
JWT_ALGORITHM = "HS256"
DB_HOST = os.getenv("DB_HOST", "")
DB_PORT = int(os.getenv("DB_PORT", "4000"))
DB_USER = os.getenv("DB_USER", "")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_NAME = os.getenv("DB_NAME", "logit_probit_db")

app = FastAPI(title="API Regresión Logit y Probit - LP2")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def obtener_conexion():
    if not DB_HOST or not DB_USER:
        raise HTTPException(
            status_code=500,
            detail={
                "estado": "error",
                "mensaje": "Faltan los datos de conexión a la base de datos en las variables de entorno.",
                "errores": [{"campo": "database", "detalle": "Configure DB_HOST, DB_USER y DB_PASSWORD"}],
            },
        )
    return pymysql.connect(
        host=DB_HOST,
        port=DB_PORT,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME,
        cursorclass=pymysql.cursors.DictCursor,
        ssl={"ssl": {}},
    )


def hashear_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verificar_password(password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))


def crear_token(datos: dict) -> str:
    payload = datos.copy()
    payload["exp"] = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def obtener_usuario_actual(authorization: Optional[str] = Header(None)):
    if not authorization:
        raise HTTPException(
            status_code=401,
            detail={"estado": "error", "mensaje": "Debe iniciar sesión primero (falta el token)."},
        )
    partes = authorization.split()
    if len(partes) != 2 or partes[0].lower() != "bearer":
        raise HTTPException(
            status_code=401,
            detail={"estado": "error", "mensaje": "Formato de token inválido."},
        )
    try:
        return jwt.decode(partes[1], JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail={"estado": "error", "mensaje": "Su sesión expiró. Vuelva a iniciar sesión."},
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail={"estado": "error", "mensaje": "Token no válido."},
        )


def solo_admin(usuario: dict = Depends(obtener_usuario_actual)):
    if usuario.get("rol") != "admin":
        raise HTTPException(
            status_code=403,
            detail={"estado": "error", "mensaje": "Acceso denegado. Solo el Administrador puede hacer esto."},
        )
    return usuario


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=3, max_length=100)


class RegistroUsuarioRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=4, max_length=100)
    nombre_completo: str = Field(..., min_length=3, max_length=100)
    rol: str = Field(default="usuario", pattern="^(admin|usuario)$")


class AnalisisRequest(BaseModel):
    modelo: str = Field(..., pattern="^(logit|probit)$")
    x: List[float] = Field(..., min_length=6)
    y: List[int] = Field(..., min_length=6)


@app.get("/", response_class=HTMLResponse)
def mostrar_interfaz():
    ruta_html = os.path.join(os.path.dirname(os.path.dirname(__file__)), "index.html")
    if os.path.exists(ruta_html):
        with open(ruta_html, "r", encoding="utf-8") as f:
            return f.read()
    return "<h1>API Regresión Logit y Probit activa. Visita /docs</h1>"


@app.post("/inicializar-demo")
def inicializar_demo():
    try:
        conn = obtener_conexion()
        with conn.cursor() as cursor:
            usuarios_demo = [
                ("admin", "admin123", "Administrador del Sistema", "admin"),
                ("jhosselin", "lp2026", "Jhosselin Huaman", "usuario"),
            ]
            for user, pwd, nombre, rol in usuarios_demo:
                cursor.execute("SELECT id FROM usuarios WHERE username = %s", (user,))
                if not cursor.fetchone():
                    cursor.execute(
                        "INSERT INTO usuarios (username, password_hash, nombre_completo, rol) VALUES (%s, %s, %s, %s)",
                        (user, hashear_password(pwd), nombre, rol),
                    )
        conn.commit()
        conn.close()
        return {"estado": "success", "mensaje": "Usuarios de prueba verificados correctamente."}
    except Exception as e:
        raise HTTPException(status_code=500, detail={"estado": "error", "mensaje": f"Error de BD: {str(e)}"})


@app.post("/login")
def login(datos: LoginRequest):
    try:
        conn = obtener_conexion()
        with conn.cursor() as cursor:
            cursor.execute("SELECT id, username, password_hash, nombre_completo, rol FROM usuarios WHERE username = %s", (datos.username,))
            user = cursor.fetchone()
        conn.close()
    except Exception as e:
        raise HTTPException(status_code=500, detail={"estado": "error", "mensaje": f"Error al conectar con la BD: {str(e)}"})

    if not user or not verificar_password(datos.password, user["password_hash"]):
        raise HTTPException(
            status_code=401,
            detail={"estado": "error", "mensaje": "Usuario o contraseña incorrectos."},
        )

    token = crear_token({
        "id": user["id"],
        "username": user["username"],
        "nombre_completo": user["nombre_completo"],
        "rol": user["rol"],
    })
    return {
        "estado": "success",
        "mensaje": "Inicio de sesión correcto",
        "resultados": {
            "access_token": token,
            "token_type": "bearer",
            "usuario": {
                "id": user["id"],
                "username": user["username"],
                "nombre_completo": user["nombre_completo"],
                "rol": user["rol"],
            },
        },
    }


@app.post("/analisis")
def ejecutar_analisis(datos: AnalisisRequest, usuario: dict = Depends(obtener_usuario_actual)):
    if len(datos.x) != len(datos.y):
        raise HTTPException(
            status_code=400,
            detail={
                "estado": "error",
                "mensaje": "Los datos enviados son incorrectos",
                "errores": [{"campo": "x, y", "detalle": "La lista de X y la lista de Y deben tener la misma cantidad de números."}],
            },
        )
    if any(val not in (0, 1) for val in datos.y):
        raise HTTPException(
            status_code=400,
            detail={
                "estado": "error",
                "mensaje": "Los datos enviados son incorrectos",
                "errores": [{"campo": "y", "detalle": "La variable Y solo puede tener valores 0 (No) y 1 (Sí)."}],
            },
        )
    if len(set(datos.y)) < 2:
        raise HTTPException(
            status_code=400,
            detail={
                "estado": "error",
                "mensaje": "Los datos enviados son incorrectos",
                "errores": [{"campo": "y", "detalle": "Debe haber al menos un 0 y un 1 en la variable Y."}],
            },
        )

    try:
        X = sm.add_constant(np.array(datos.x, dtype=float))
        y = np.array(datos.y, dtype=float)

        if datos.modelo == "logit":
            modelo_ajustado = sm.Logit(y, X).fit(disp=False)
        else:
            modelo_ajustado = sm.Probit(y, X).fit(disp=False)

        probabilidades = modelo_ajustado.predict(X)
        predicciones = (probabilidades >= 0.5).astype(int)
        exactitud = float(np.mean(predicciones == y) * 100)

        b0 = float(modelo_ajustado.params[0])
        b1 = float(modelo_ajustado.params[1])
        p_val_b1 = float(modelo_ajustado.pvalues[1])
        pseudo_r2 = float(modelo_ajustado.prsquared)

        significativo = "Sí es significativo (p < 0.05)" if p_val_b1 < 0.05 else "No es estadísticamente significativo (p >= 0.05)"
        conclusion = (
            f"Con un modelo {datos.modelo.upper()}, la variable X influye con un coeficiente de {b1:.4f}. "
            f"El modelo acierta el {exactitud:.1f}% de los casos. {significativo}."
        )

        resultado_final = {
            "modelo": datos.modelo.upper(),
            "observaciones": len(datos.y),
            "intercepto_b0": round(b0, 4),
            "coeficiente_b1": round(b1, 4),
            "p_valor": round(p_val_b1, 4),
            "pseudo_r2": round(pseudo_r2, 4),
            "exactitud_porcentaje": round(exactitud, 2),
            "probabilidades_predichas": [round(float(p), 4) for p in probabilidades],
            "conclusion_simple": conclusion,
        }

        conn = obtener_conexion()
        with conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO analisis (usuario_id, modelo, datos_entrada, resultados) VALUES (%s, %s, %s, %s)",
                (usuario["id"], datos.modelo, json.dumps(datos.model_dump()), json.dumps(resultado_final)),
            )
        conn.commit()
        conn.close()

        return {
            "estado": "success",
            "mensaje": f"Análisis {datos.modelo.upper()} realizado y guardado correctamente.",
            "resultados": resultado_final,
        }
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail={
                "estado": "error",
                "mensaje": "No se pudo calcular el modelo estadístico con esos datos.",
                "errores": [{"campo": "calculo", "detalle": str(e)}],
            },
        )


@app.get("/analisis")
def listar_analisis(usuario: dict = Depends(obtener_usuario_actual)):
    try:
        conn = obtener_conexion()
        with conn.cursor() as cursor:
            if usuario["rol"] == "admin":
                cursor.execute(
                    "SELECT a.id, u.username, a.modelo, a.resultados, a.fecha_ejecucion FROM analisis a JOIN usuarios u ON a.usuario_id = u.id ORDER BY a.id DESC"
                )
            else:
                cursor.execute(
                    "SELECT a.id, u.username, a.modelo, a.resultados, a.fecha_ejecucion FROM analisis a JOIN usuarios u ON a.usuario_id = u.id WHERE a.usuario_id = %s ORDER BY a.id DESC",
                    (usuario["id"],),
                )
            filas = cursor.fetchall()
        conn.close()
        for fila in filas:
            fila["resultados"] = json.loads(fila["resultados"])
            fila["fecha_ejecucion"] = str(fila["fecha_ejecucion"])
        return {"estado": "success", "mensaje": "Historial obtenido", "resultados": filas}
    except Exception as e:
        raise HTTPException(status_code=500, detail={"estado": "error", "mensaje": str(e)})


@app.get("/usuarios")
def listar_usuarios(admin: dict = Depends(solo_admin)):
    conn = obtener_conexion()
    with conn.cursor() as cursor:
        cursor.execute("SELECT id, username, nombre_completo, rol FROM usuarios ORDER BY id ASC")
        usuarios = cursor.fetchall()
    conn.close()
    return {"estado": "success", "mensaje": "Lista de usuarios", "resultados": usuarios}


@app.post("/usuarios", status_code=201)
def crear_usuario(datos: RegistroUsuarioRequest, admin: dict = Depends(solo_admin)):
    conn = obtener_conexion()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                "INSERT INTO usuarios (username, password_hash, nombre_completo, rol) VALUES (%s, %s, %s, %s)",
                (datos.username, hashear_password(datos.password), datos.nombre_completo, datos.rol),
            )
        conn.commit()
        return {"estado": "success", "mensaje": f"Usuario '{datos.username}' creado correctamente."}
    except pymysql.IntegrityError:
        raise HTTPException(status_code=409, detail={"estado": "error", "mensaje": "Ese nombre de usuario ya existe."})
    finally:
        conn.close()


@app.delete("/usuarios/{usuario_id}")
def eliminar_usuario(usuario_id: int, admin: dict = Depends(solo_admin)):
    conn = obtener_conexion()
    with conn.cursor() as cursor:
        cursor.execute("DELETE FROM usuarios WHERE id = %s", (usuario_id,))
        borrados = cursor.rowcount
    conn.commit()
    conn.close()
    if borrados == 0:
        raise HTTPException(status_code=404, detail={"estado": "error", "mensaje": "Usuario no encontrado."})
    return {"estado": "success", "mensaje": "Usuario eliminado correctamente."}
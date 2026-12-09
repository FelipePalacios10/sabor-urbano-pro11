import hashlib
import json
import os
import uuid
from datetime import timedelta
from django.conf import settings
from django.db import transaction
from django.utils import timezone
from inocuidad.models import (
    Caso,
    EvidenciaFoto,
    HistorialEstado,
    Inspeccion,
    Local,
    LogAuditoria,
    MatrizRiesgo,
    Usuario,
)

MAX_FOTO_BYTES = 25 * 1024 * 1024
EXTENSIONES_PERMITIDAS = {'.jpg', '.jpeg', '.png', '.webp'}

TRANSICIONES_POR_ROL = {
    'JEFE_LOCAL': {
        'CON_DESVIACION': ['EN_CORRECCION'],
    },
    'SUPERVISOR': {
        'CON_DESVIACION': ['EN_CORRECCION', 'ESCALADO_SEREMI'],
        'EN_CORRECCION': ['CON_DESVIACION', 'CERRADO_EXITOSO', 'ESCALADO_SEREMI'],
    },
    'ADMIN': {
        'CON_DESVIACION': ['EN_CORRECCION', 'ESCALADO_SEREMI'],
        'EN_CORRECCION': ['CON_DESVIACION', 'CERRADO_EXITOSO', 'ESCALADO_SEREMI'],
    },
}


class ErrorValidacionInspeccion(Exception):
    pass


def evaluar_matriz_riesgo(area_protocolo: str, temperatura: float) -> MatrizRiesgo:
    regla = MatrizRiesgo.objects.filter(
        area_protocolo=area_protocolo,
        temp_min__lte=temperatura,
        temp_max__gte=temperatura,
    ).order_by('id_matriz').first()

    if not regla:
        reglas_area = list(MatrizRiesgo.objects.filter(area_protocolo=area_protocolo).order_by('id_matriz'))
        if not reglas_area:
            raise ErrorValidacionInspeccion(
                f'No existe una regla en la Matriz de Riesgo para el área "{area_protocolo}".'
            )

        def distancia_al_rango(r: MatrizRiesgo) -> float:
            if temperatura < r.temp_min:
                return r.temp_min - temperatura
            if temperatura > r.temp_max:
                return temperatura - r.temp_max
            return 0.0

        regla = min(reglas_area, key=distancia_al_rango)

    return regla


def validar_y_guardar_foto(archivo_foto) -> tuple[str, str, int]:
    if not archivo_foto:
        raise ErrorValidacionInspeccion(
            'La fotografía de evidencia es obligatoria para registrar la medición.'
        )

    tamano = archivo_foto.size
    if tamano <= 0:
        raise ErrorValidacionInspeccion('El archivo adjunto está vacío.')
    if tamano > MAX_FOTO_BYTES:
        raise ErrorValidacionInspeccion(
            f'La imagen supera el límite máximo de 25 MB ({tamano / (1024 * 1024):.2f} MB).'
        )

    ext = os.path.splitext(archivo_foto.name)[1].lower()
    if ext not in EXTENSIONES_PERMITIDAS:
        raise ErrorValidacionInspeccion(
            'Formato no permitido. Usa JPG, JPEG, PNG o WEBP.'
        )

    sha256 = hashlib.sha256()
    chunks = []
    for chunk in archivo_foto.chunks():
        sha256.update(chunk)
        chunks.append(chunk)
    hash_hex = sha256.hexdigest()

    uploads_dir = os.path.join(settings.BASE_DIR, 'uploads')
    os.makedirs(uploads_dir, exist_ok=True)

    nombre_unico = f'{timezone.now().strftime("%Y%m%d_%H%M%S")}_{uuid.uuid4().hex[:8]}{ext}'
    ruta_absoluta = os.path.join(uploads_dir, nombre_unico)
    ruta_relativa = f'uploads/{nombre_unico}'

    with open(ruta_absoluta, 'wb') as destino:
        for chunk in chunks:
            destino.write(chunk)

    return ruta_relativa, hash_hex, tamano


def escribir_bitacora_json(inspeccion: Inspeccion, caso: Caso, evidencia: EvidenciaFoto) -> str:
    bitacora_dir = os.path.join(settings.BASE_DIR, 'bitacora_json')
    os.makedirs(bitacora_dir, exist_ok=True)

    payload = {
        'id_inspeccion': inspeccion.id_inspeccion,
        'id_caso': caso.id_caso,
        'fecha_hora': inspeccion.fecha_hora.isoformat(),
        'local': {
            'id_local': inspeccion.local.id_local,
            'nombre_local': inspeccion.local.nombre_local,
            'direccion': inspeccion.local.direccion,
        },
        'inspector': {
            'id_usuario': inspeccion.usuario.id_usuario,
            'nombre': inspeccion.usuario.nombre,
            'email': inspeccion.usuario.email,
            'rol': inspeccion.usuario.rol,
        },
        'medicion': {
            'area_protocolo': inspeccion.area_protocolo,
            'temperatura_celsius': inspeccion.temperatura,
            'observaciones': inspeccion.observaciones,
        },
        'evaluacion_riesgo': {
            'severidad': caso.matriz.severidad,
            'plazo_horas': caso.matriz.plazo_horas,
            'estado_inicial': caso.estado_actual,
            'fecha_limite': caso.fecha_limite.isoformat() if caso.fecha_limite else None,
        },
        'evidencia_fotografica': {
            'ruta_archivo': evidencia.ruta_archivo,
            'hash_sha256': evidencia.hash_sha256,
            'tamano_bytes': evidencia.tamano_bytes,
        },
    }

    nombre_json = f'inspeccion_{inspeccion.id_inspeccion:04d}_caso_{caso.id_caso:04d}.json'
    ruta_json = os.path.join(bitacora_dir, nombre_json)
    with open(ruta_json, 'w', encoding='utf-8') as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)

    return f'bitacora_json/{nombre_json}'


@transaction.atomic
def registrar_inspeccion_completa(
    usuario: Usuario,
    local_id: int,
    area_protocolo: str,
    temperatura: float,
    observaciones: str,
    archivo_foto,
) -> tuple[Inspeccion, Caso, EvidenciaFoto, str]:
    if usuario.rol not in ['INSPECTOR', 'ADMIN']:
        raise ErrorValidacionInspeccion(
            'Solo un Inspector o Administrador puede registrar inspecciones.'
        )

    if not archivo_foto:
        raise ErrorValidacionInspeccion(
            'La fotografía de evidencia es obligatoria para registrar la medición.'
        )

    local = Local.objects.filter(pk=local_id, activo=True).first()
    if not local:
        raise ErrorValidacionInspeccion('El local seleccionado no existe o está inactivo.')

    regla = evaluar_matriz_riesgo(area_protocolo, temperatura)
    ruta_archivo, hash_sha256, tamano_bytes = validar_y_guardar_foto(archivo_foto)

    inspeccion = Inspeccion.objects.create(
        local=local,
        usuario=usuario,
        temperatura=temperatura,
        area_protocolo=area_protocolo,
        observaciones=(observaciones or '').strip(),
    )

    evidencia = EvidenciaFoto.objects.create(
        inspeccion=inspeccion,
        ruta_archivo=ruta_archivo,
        hash_sha256=hash_sha256,
        tamano_bytes=tamano_bytes,
    )

    if regla.severidad == 'CONFORME':
        estado_inicial = 'CERRADO_OK'
        fecha_limite = None
    else:
        estado_inicial = 'CON_DESVIACION'
        fecha_limite = timezone.now() + timedelta(hours=regla.plazo_horas)

    caso = Caso.objects.create(
        inspeccion=inspeccion,
        matriz=regla,
        estado_actual=estado_inicial,
        fecha_limite=fecha_limite,
    )

    HistorialEstado.objects.create(
        caso=caso,
        usuario=usuario,
        estado_anterior='REGISTRADO',
        estado_nuevo=estado_inicial,
    )

    LogAuditoria.objects.create(
        usuario=usuario,
        accion=f'REGISTRO_INSPECCION_{inspeccion.id_inspeccion}',
        justificacion=(
            f'Inspección #{inspeccion.id_inspeccion} en {local.nombre_local} '
            f'({temperatura}°C -> {regla.severidad}, estado {estado_inicial}).'
        ),
    )

    ruta_json = escribir_bitacora_json(inspeccion, caso, evidencia)
    return inspeccion, caso, evidencia, ruta_json


@transaction.atomic
def cambiar_estado_caso(
    caso: Caso,
    usuario: Usuario,
    nuevo_estado: str,
    justificacion: str,
) -> Caso:
    if usuario.rol == 'SECRETARIA':
        raise ErrorValidacionInspeccion('El perfil Secretaría opera en modo de solo lectura.')

    texto_justificacion = (justificacion or '').strip()
    if len(texto_justificacion) < 5:
        raise ErrorValidacionInspeccion(
            'Debes ingresar una acción correctiva o justificación de al menos 5 caracteres para auditoría.'
        )

    if usuario.rol == 'JEFE_LOCAL':
        if not usuario.local_asignado or caso.inspeccion.local_id != usuario.local_asignado.id_local:
            raise ErrorValidacionInspeccion('No puedes modificar casos de otro local.')

    permitidos_rol = TRANSICIONES_POR_ROL.get(usuario.rol, {})
    estados_destino = permitidos_rol.get(caso.estado_actual, [])
    if nuevo_estado not in estados_destino:
        raise ErrorValidacionInspeccion(
            f'El rol {usuario.rol} no puede pasar un caso de "{caso.estado_actual}" a "{nuevo_estado}".'
        )

    estado_anterior = caso.estado_actual
    caso.estado_actual = nuevo_estado
    caso.save(update_fields=['estado_actual'])

    HistorialEstado.objects.create(
        caso=caso,
        usuario=usuario,
        estado_anterior=estado_anterior,
        estado_nuevo=nuevo_estado,
    )

    LogAuditoria.objects.create(
        usuario=usuario,
        accion=f'CAMBIO_ESTADO_CASO_{caso.id_caso}',
        justificacion=(
            f'Caso #{caso.id_caso} ({estado_anterior} -> {nuevo_estado}) '
            f'por {usuario.nombre} [{usuario.rol}]: {texto_justificacion}'
        ),
    )

    return caso


@transaction.atomic
def registrar_reinspeccion_caso(
    caso: Caso,
    usuario: Usuario,
    temperatura_segunda: float,
    observaciones: str,
    archivo_foto=None,
) -> Caso:
    if usuario.rol not in ['INSPECTOR', 'ADMIN']:
        raise ErrorValidacionInspeccion(
            'Solo un Inspector (2da visita) o Administrador puede registrar reinspección.'
        )

    if caso.estado_actual != 'EN_CORRECCION':
        raise ErrorValidacionInspeccion(
            f'La reinspección solo aplica cuando el caso está en EN_CORRECCION (estado actual: {caso.estado_actual}).'
        )

    if not archivo_foto:
        raise ErrorValidacionInspeccion(
            'La fotografía de evidencia es obligatoria para registrar la reinspección.'
        )

    texto_obs = (observaciones or '').strip()
    if len(texto_obs) < 5:
        raise ErrorValidacionInspeccion('Debes ingresar observaciones de la 2da visita (mínimo 5 caracteres).')

    ruta_foto, hash_foto, tamano_foto = validar_y_guardar_foto(archivo_foto)
    detalle_foto = f' | Foto 2da visita: {ruta_foto} (SHA-256: {hash_foto[:16]}...)'

    inspeccion = caso.inspeccion
    temperatura_anterior = inspeccion.temperatura
    inspeccion.temperatura = temperatura_segunda
    inspeccion.save(update_fields=['temperatura'])

    evidencia = getattr(inspeccion, 'evidencia_foto', None)
    if evidencia:
        evidencia.ruta_archivo = ruta_foto
        evidencia.hash_sha256 = hash_foto
        evidencia.tamano_bytes = tamano_foto
        evidencia.save(update_fields=['ruta_archivo', 'hash_sha256', 'tamano_bytes'])
    else:
        EvidenciaFoto.objects.create(
            inspeccion=inspeccion,
            ruta_archivo=ruta_foto,
            hash_sha256=hash_foto,
            tamano_bytes=tamano_foto,
        )

    regla_segunda = evaluar_matriz_riesgo(inspeccion.area_protocolo, temperatura_segunda)
    severidad_anterior = caso.matriz.severidad
    estado_anterior = caso.estado_actual

    HistorialEstado.objects.create(
        caso=caso,
        usuario=usuario,
        estado_anterior=estado_anterior,
        estado_nuevo='REINSPECCION',
    )

    if regla_segunda.severidad == 'CONFORME':
        estado_final = 'CERRADO_EXITOSO'
    else:
        estado_final = 'ESCALADO_SEREMI'

    caso.matriz = regla_segunda
    caso.estado_actual = estado_final
    caso.save(update_fields=['matriz', 'estado_actual'])

    HistorialEstado.objects.create(
        caso=caso,
        usuario=usuario,
        estado_anterior='REINSPECCION',
        estado_nuevo=estado_final,
    )

    LogAuditoria.objects.create(
        usuario=usuario,
        accion=f'REINSPECCION_CASO_{caso.id_caso}',
        justificacion=(
            f'2da visita Caso #{caso.id_caso}: {temperatura_anterior}°C -> {temperatura_segunda}°C '
            f'({severidad_anterior} -> {regla_segunda.severidad} | '
            f'{estado_anterior} -> REINSPECCION -> {estado_final}). '
            f'Obs: {texto_obs}{detalle_foto}'
        ),
    )

    return caso
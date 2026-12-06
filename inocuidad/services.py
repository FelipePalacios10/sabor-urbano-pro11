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

MAX_FOTO_BYTES = 25 * 1024 * 1024  # 25 MB
EXTENSIONES_PERMITIDAS = {'.jpg', '.jpeg', '.png', '.webp'}


class ErrorValidacionInspeccion(Exception):
    pass


def evaluar_matriz_riesgo(area_protocolo: str, temperatura: float) -> MatrizRiesgo:
    regla = MatrizRiesgo.objects.filter(
        area_protocolo=area_protocolo,
        temp_min__lte=temperatura,
        temp_max__gte=temperatura,
    ).first()

    if not regla:
        if temperatura <= -12.0:
            regla = MatrizRiesgo.objects.filter(
                area_protocolo=area_protocolo, severidad='CONFORME'
            ).first()
        elif temperatura <= -5.0:
            regla = MatrizRiesgo.objects.filter(
                area_protocolo=area_protocolo, severidad='FALLA_LEVE'
            ).first()
        else:
            regla = MatrizRiesgo.objects.filter(
                area_protocolo=area_protocolo, severidad='FALLA_CRITICA'
            ).first()

    if not regla:
        raise ErrorValidacionInspeccion(
            f'No existe una regla en la Matriz de Riesgo para el área "{area_protocolo}".'
        )
    return regla


def validar_y_guardar_foto(archivo_foto) -> tuple[str, str, int]:
    if not archivo_foto:
        raise ErrorValidacionInspeccion('Debes adjuntar una fotografía de evidencia.')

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
    local = Local.objects.filter(pk=local_id).first()
    if not local:
        raise ErrorValidacionInspeccion('El local seleccionado no existe.')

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
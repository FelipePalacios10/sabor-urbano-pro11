from pathlib import Path
from django.conf import settings
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from inocuidad.models import Local, Caso, MatrizRiesgo, HistorialEstado, LogAuditoria
from inocuidad.auth_utils import (
    SESSION_USER_ID_KEY,
    autenticar_usuario,
    obtener_usuario_actual,
    login_requerido_rbac,
)
from inocuidad.services import (
    ErrorValidacionInspeccion,
    TRANSICIONES_POR_ROL,
    registrar_inspeccion_completa,
    cambiar_estado_caso,
    registrar_reinspeccion_caso,
)


def vista_login(request):
    if obtener_usuario_actual(request):
        return redirect('panel')

    if request.method == 'POST':
        email = request.POST.get('email', '')
        password = request.POST.get('password', '')
        usuario, error_msg = autenticar_usuario(email, password)

        if usuario:
            request.session[SESSION_USER_ID_KEY] = usuario.id_usuario
            request.session.set_expiry(28800)
            messages.success(request, f'Bienvenido, {usuario.nombre} ({usuario.get_rol_display()}).')
            return redirect('panel')

        messages.error(request, error_msg or 'Credenciales inválidas o usuario inactivo.')

    return render(request, 'inocuidad/login.html')


def vista_logout(request):
    request.session.pop(SESSION_USER_ID_KEY, None)
    request.session.flush()
    messages.info(request, 'Sesión cerrada correctamente.')
    return redirect('login')


@login_requerido_rbac()
def vista_panel(request):
    usuario = request.usuario_actual

    if usuario.rol == 'JEFE_LOCAL':
        if usuario.local_asignado:
            locales = Local.objects.filter(pk=usuario.local_asignado.pk)
            casos = (
                Caso.objects.select_related(
                    'inspeccion__local',
                    'inspeccion__usuario',
                    'inspeccion__evidencia_foto',
                    'matriz',
                )
                .filter(inspeccion__local=usuario.local_asignado)
                .order_by('-id_caso')
            )
        else:
            locales = Local.objects.none()
            casos = Caso.objects.none()
    else:
        locales = Local.objects.all()
        casos = (
            Caso.objects.select_related(
                'inspeccion__local',
                'inspeccion__usuario',
                'inspeccion__evidencia_foto',
                'matriz',
            )
            .all()
            .order_by('-id_caso')
        )

    permisos_por_rol = {
        'INSPECTOR': ['Registrar inspecciones', 'Subir evidencia fotográfica', 'Consultar casos'],
        'SECRETARIA': ['Consultar bitácoras JSON y auditoría', 'Revisar trazabilidad de casos'],
        'JEFE_LOCAL': ['Gestionar correcciones de su local asignado', 'Ver casos de su local'],
        'SUPERVISOR': ['Aprobar cierres, rechazar o escalar casos', 'Supervisar todos los locales'],
        'ADMIN': ['Acceso total del sistema', 'Gestionar casos, auditoría y parámetros'],
    }

    contexto = {
        'usuario': usuario,
        'total_locales': locales.count(),
        'total_casos': casos.count(),
        'casos_activos': casos.exclude(estado_actual__in=['CERRADO_OK', 'CERRADO_EXITOSO', 'ESCALADO_SEREMI']).count(),
        'casos': casos[:25],
        'puede_inspeccionar': usuario.rol in ['INSPECTOR', 'SUPERVISOR', 'ADMIN'],
        'puede_ver_auditoria': usuario.rol in ['SECRETARIA', 'SUPERVISOR', 'ADMIN'],
        'permisos': permisos_por_rol.get(usuario.rol, []),
    }
    return render(request, 'inocuidad/panel.html', contexto)


@login_requerido_rbac(roles_permitidos=['INSPECTOR', 'SUPERVISOR', 'ADMIN'])
def vista_nueva_inspeccion(request):
    usuario = request.usuario_actual
    locales = Local.objects.all().order_by('id_local')
    areas = (
        MatrizRiesgo.objects.values_list('area_protocolo', flat=True)
        .distinct()
        .order_by('area_protocolo')
    )
    reglas = MatrizRiesgo.objects.all().order_by('area_protocolo', 'temp_min')

    if request.method == 'POST':
        try:
            local_id = int(request.POST.get('local_id', 0))
            area_protocolo = request.POST.get('area_protocolo', '').strip()
            temperatura = float(request.POST.get('temperatura', '').replace(',', '.'))
            observaciones = request.POST.get('observaciones', '')
            archivo_foto = request.FILES.get('evidencia_foto')

            inspeccion, caso, evidencia, ruta_json = registrar_inspeccion_completa(
                usuario=usuario,
                local_id=local_id,
                area_protocolo=area_protocolo,
                temperatura=temperatura,
                observaciones=observaciones,
                archivo_foto=archivo_foto,
            )

            messages.success(
                request,
                f'Inspección #{inspeccion.id_inspeccion} registrada. '
                f'Severidad: {caso.matriz.get_severidad_display()} | '
                f'Estado Caso #{caso.id_caso}: {caso.get_estado_actual_display()} | '
                f'SHA-256: {evidencia.hash_sha256[:16]}... | '
                f'Bitácora: {ruta_json}',
            )
            return redirect('panel')

        except ValueError:
            messages.error(request, 'Debes ingresar una temperatura numérica válida (ej: -14.5 o -2.0).')
        except ErrorValidacionInspeccion as err:
            messages.error(request, str(err))

    contexto = {
        'usuario': usuario,
        'locales': locales,
        'areas': areas,
        'reglas': reglas,
    }
    return render(request, 'inocuidad/nueva_inspeccion.html', contexto)


@login_requerido_rbac()
def vista_detalle_caso(request, caso_id: int):
    usuario = request.usuario_actual
    caso = get_object_or_404(
        Caso.objects.select_related(
            'inspeccion__local',
            'inspeccion__usuario',
            'inspeccion__evidencia_foto',
            'matriz',
        ),
        pk=caso_id,
    )

    if usuario.rol == 'JEFE_LOCAL':
        if not usuario.local_asignado or caso.inspeccion.local_id != usuario.local_asignado.id_local:
            messages.error(request, 'Acceso denegado: este caso pertenece a otro local.')
            return redirect('panel')

    if request.method == 'POST':
        tipo_accion = request.POST.get('tipo_accion', 'cambio_estado').strip()
        try:
            if tipo_accion == 'reinspeccion':
                temp_2da = float(request.POST.get('temperatura_segunda', '').replace(',', '.'))
                obs_2da = request.POST.get('observaciones_2da', '')
                foto_2da = request.FILES.get('foto_2da')
                registrar_reinspeccion_caso(
                    caso=caso,
                    usuario=usuario,
                    temperatura_segunda=temp_2da,
                    observaciones=obs_2da,
                    archivo_foto=foto_2da,
                )
                messages.success(
                    request,
                    f'2da visita registrada en Caso #{caso.id_caso}. Nuevo estado: {caso.get_estado_actual_display()}.',
                )
            else:
                nuevo_estado = request.POST.get('nuevo_estado', '').strip()
                justificacion = request.POST.get('justificacion', '').strip()
                cambiar_estado_caso(caso, usuario, nuevo_estado, justificacion)
                messages.success(request, f'Caso #{caso.id_caso} actualizado a {caso.get_estado_actual_display()}.')
            return redirect('detalle_caso', caso_id=caso.id_caso)
        except ValueError:
            messages.error(request, 'Debes ingresar una temperatura numérica válida para la 2da visita.')
        except ErrorValidacionInspeccion as err:
            messages.error(request, str(err))

    LogAuditoria.objects.create(
        usuario=usuario,
        accion=f'CONSULTA_CASO_{caso.id_caso}',
        justificacion=f'Consulta de detalle e historial del Caso #{caso.id_caso} por {usuario.nombre} [{usuario.rol}].',
    )

    transiciones_disponibles = TRANSICIONES_POR_ROL.get(usuario.rol, {}).get(caso.estado_actual, [])
    puede_reinspeccionar = (
        usuario.rol in ['INSPECTOR', 'SUPERVISOR', 'ADMIN']
        and caso.estado_actual == 'EN_CORRECCION'
    )
    historial = HistorialEstado.objects.select_related('usuario').filter(caso=caso).order_by('-fecha_cambio')

    contexto = {
        'usuario': usuario,
        'caso': caso,
        'historial': historial,
        'transiciones_disponibles': transiciones_disponibles,
        'puede_gestionar_caso': usuario.rol in ['JEFE_LOCAL', 'SUPERVISOR', 'ADMIN'] and bool(transiciones_disponibles),
        'puede_reinspeccionar': puede_reinspeccionar,
    }
    return render(request, 'inocuidad/detalle_caso.html', contexto)


@login_requerido_rbac(roles_permitidos=['SECRETARIA', 'SUPERVISOR', 'ADMIN'])
def vista_auditoria_bitacoras(request):
    usuario = request.usuario_actual
    logs = LogAuditoria.objects.select_related('usuario').order_by('-fecha_hora')[:50]

    bitacora_dir = Path(settings.BASE_DIR) / 'bitacora_json'
    archivos_json = []
    if bitacora_dir.exists():
        for ruta in sorted(bitacora_dir.glob('*.json'), reverse=True)[:30]:
            archivos_json.append({
                'nombre': ruta.name,
                'tamano_kb': round(ruta.stat().st_size / 1024, 2),
            })

    LogAuditoria.objects.create(
        usuario=usuario,
        accion='CONSULTA_AUDITORIA_BITACORAS',
        justificacion=f'Lectura de bitácora JSON y log de auditoría por {usuario.nombre} [{usuario.rol}].',
    )

    return render(
        request,
        'inocuidad/auditoria_bitacoras.html',
        {
            'usuario': usuario,
            'logs': logs,
            'archivos_json': archivos_json,
        },
    )
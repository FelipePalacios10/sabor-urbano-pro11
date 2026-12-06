from pathlib import Path
import bcrypt
from django.conf import settings
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib import messages
from inocuidad.models import Local, Usuario, Caso, MatrizRiesgo, HistorialEstado, LogAuditoria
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
        'puede_parametrizar_matriz': usuario.rol in ['ADMIN', 'SUPERVISOR'],
        'puede_gestionar_usuarios': usuario.rol == 'ADMIN',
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


@login_requerido_rbac(roles_permitidos=['ADMIN', 'SUPERVISOR'])
def vista_matriz_riesgo(request):
    usuario = request.usuario_actual
    reglas = MatrizRiesgo.objects.all().order_by('area_protocolo', 'temp_min')

    if request.method == 'POST':
        regla_id = request.POST.get('regla_id')
        regla = get_object_or_404(MatrizRiesgo, pk=regla_id)
        try:
            temp_min = float(request.POST.get('temp_min', '').replace(',', '.'))
            temp_max = float(request.POST.get('temp_max', '').replace(',', '.'))
            plazo_horas = int(request.POST.get('plazo_horas', '0'))

            if temp_min > temp_max:
                messages.error(request, 'La temperatura mínima no puede ser mayor que la temperatura máxima.')
                return redirect('matriz_riesgo')

            if regla.severidad != 'CONFORME' and plazo_horas <= 0:
                messages.error(request, 'El plazo en horas debe ser mayor a 0 para reglas con desviación.')
                return redirect('matriz_riesgo')

            anterior = f'[{regla.temp_min}°C a {regla.temp_max}°C, plazo={regla.plazo_horas}h]'
            regla.temp_min = temp_min
            regla.temp_max = temp_max
            regla.plazo_horas = max(0, plazo_horas)
            regla.save(update_fields=['temp_min', 'temp_max', 'plazo_horas'])

            LogAuditoria.objects.create(
                usuario=usuario,
                accion=f'PARAMETRIZACION_MATRIZ_{regla.pk}',
                justificacion=(
                    f'Matriz actualizada ({regla.area_protocolo} - {regla.severidad}): '
                    f'{anterior} -> [{temp_min}°C a {temp_max}°C, plazo={regla.plazo_horas}h] '
                    f'por {usuario.nombre} [{usuario.rol}].'
                ),
            )
            messages.success(
                request,
                f'Regla "{regla.area_protocolo} - {regla.get_severidad_display()}" actualizada y auditada.',
            )
            return redirect('matriz_riesgo')
        except ValueError:
            messages.error(request, 'Ingresa valores numéricos válidos para temperaturas y plazo en horas.')

    return render(
        request,
        'inocuidad/matriz_riesgo.html',
        {
            'usuario': usuario,
            'reglas': reglas,
        },
    )


@login_requerido_rbac(roles_permitidos=['ADMIN'])
def vista_usuarios(request):
    usuario_actual = request.usuario_actual
    locales = Local.objects.all().order_by('id_local')
    usuarios = Usuario.objects.select_related('local_asignado').all().order_by('id_usuario')

    if request.method == 'POST':
        accion_form = request.POST.get('accion_form', 'crear').strip()

        if accion_form == 'toggle_activo':
            target_id = request.POST.get('usuario_id')
            target_user = get_object_or_404(Usuario, pk=target_id)
            if target_user.pk == usuario_actual.pk:
                messages.error(request, 'No puedes desactivar tu propia cuenta activa.')
                return redirect('gestion_usuarios')

            target_user.activo = not target_user.activo
            target_user.save(update_fields=['activo'])
            estado_txt = 'ACTIVADO' if target_user.activo else 'DESACTIVADO (BAJA)'

            LogAuditoria.objects.create(
                usuario=usuario_actual,
                accion=f'RF07_USUARIO_{estado_txt}_{target_user.pk}',
                justificacion=(
                    f'RF07: Usuario {target_user.email} ({target_user.rol}) marcado como {estado_txt} '
                    f'por {usuario_actual.nombre} [{usuario_actual.rol}].'
                ),
            )
            messages.success(request, f'Usuario {target_user.email} ahora está {estado_txt}.')
            return redirect('gestion_usuarios')

        nombre = request.POST.get('nombre', '').strip()
        email = request.POST.get('email', '').strip().lower()
        password_plano = request.POST.get('password', '')
        rol = request.POST.get('rol', 'INSPECTOR').strip()
        local_id = request.POST.get('local_id', '').strip()

        if len(nombre) < 3 or '@' not in email or len(password_plano) < 6:
            messages.error(request, 'Completa nombre (mín. 3), correo válido y contraseña (mín. 6 caracteres).')
            return redirect('gestion_usuarios')

        if Usuario.objects.filter(email__iexact=email).exists():
            messages.error(request, f'Ya existe un usuario registrado con el correo {email}.')
            return redirect('gestion_usuarios')

        local_obj = None
        if rol == 'JEFE_LOCAL':
            if not local_id:
                messages.error(request, 'Debes asignar un local para el rol JEFE_LOCAL.')
                return redirect('gestion_usuarios')
            local_obj = get_object_or_404(Local, pk=int(local_id))

        hash_bcrypt = bcrypt.hashpw(
            password_plano.encode('utf-8'),
            bcrypt.gensalt(rounds=12),
        ).decode('utf-8')

        nuevo_usuario = Usuario.objects.create(
            nombre=nombre,
            email=email,
            password_hash=hash_bcrypt,
            rol=rol,
            local_asignado=local_obj,
            activo=True,
        )

        LogAuditoria.objects.create(
            usuario=usuario_actual,
            accion=f'RF07_ALTA_USUARIO_{nuevo_usuario.pk}',
            justificacion=(
                f'RF07: Alta de usuario {nuevo_usuario.email} con rol {nuevo_usuario.rol}'
                f'{f" en {local_obj.nombre_local}" if local_obj else ""} '
                f'por {usuario_actual.nombre} [{usuario_actual.rol}].'
            ),
        )
        messages.success(request, f'Usuario "{nuevo_usuario.nombre}" ({nuevo_usuario.rol}) creado correctamente.')
        return redirect('gestion_usuarios')

    return render(
        request,
        'inocuidad/usuarios.html',
        {
            'usuario': usuario_actual,
            'usuarios': usuarios,
            'locales': locales,
        },
    )
from django.shortcuts import render, redirect
from django.contrib import messages
from inocuidad.models import Local, Caso, MatrizRiesgo
from inocuidad.auth_utils import (
    SESSION_USER_ID_KEY,
    autenticar_usuario,
    obtener_usuario_actual,
    login_requerido_rbac,
)
from inocuidad.services import (
    ErrorValidacionInspeccion,
    registrar_inspeccion_completa,
)


def vista_login(request):
    if obtener_usuario_actual(request):
        return redirect('panel')

    if request.method == 'POST':
        email = request.POST.get('email', '')
        password = request.POST.get('password', '')
        usuario = autenticar_usuario(email, password)

        if usuario:
            request.session[SESSION_USER_ID_KEY] = usuario.id_usuario
            request.session.set_expiry(28800)
            messages.success(request, f'Bienvenido, {usuario.nombre} ({usuario.get_rol_display()}).')
            return redirect('panel')

        messages.error(request, 'Credenciales inválidas o usuario inactivo.')

    return render(request, 'inocuidad/login.html')


def vista_logout(request):
    request.session.pop(SESSION_USER_ID_KEY, None)
    request.session.flush()
    messages.info(request, 'Sesión cerrada correctamente.')
    return redirect('login')


@login_requerido_rbac()
def vista_panel(request):
    usuario = request.usuario_actual

    if usuario.rol == 'JEFE_LOCAL' and usuario.local_asignado:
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
        'INSPECTOR': ['Registrar inspecciones', 'Subir evidencia fotográfica', 'Ver casos de locales'],
        'SECRETARIA': ['Gestionar documentación y bitácoras', 'Consultar casos y locales'],
        'JEFE_LOCAL': ['Ver inspecciones y casos de su local asignado', 'Gestionar correcciones de su local'],
        'SUPERVISOR': ['Revisar desviaciones y escalamientos', 'Supervisar todos los locales'],
        'ADMIN': ['Acceso total del sistema', 'Gestionar usuarios, locales y matriz de riesgo'],
    }

    contexto = {
        'usuario': usuario,
        'total_locales': locales.count(),
        'total_casos': casos.count(),
        'casos_activos': casos.exclude(estado_actual__in=['CERRADO_OK', 'CERRADO_EXITOSO']).count(),
        'casos': casos[:20],
        'puede_inspeccionar': usuario.rol in ['INSPECTOR', 'SUPERVISOR', 'ADMIN'],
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
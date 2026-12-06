from django.shortcuts import render, redirect
from django.contrib import messages
from inocuidad.models import Usuario, Local, Caso
from inocuidad.auth_utils import (
    SESSION_USER_ID_KEY,
    autenticar_usuario,
    obtener_usuario_actual,
    login_requerido_rbac,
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
            request.session.set_expiry(28800)  # 8 horas de sesión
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
        casos = Caso.objects.select_related('inspeccion__local', 'matriz').filter(
            inspeccion__local=usuario.local_asignado
        )
    else:
        locales = Local.objects.all()
        casos = Caso.objects.select_related('inspeccion__local', 'matriz').all()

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
        'permisos': permisos_por_rol.get(usuario.rol, []),
        'roles_sistema': Usuario.ROLES,
    }
    return render(request, 'inocuidad/panel.html', contexto)
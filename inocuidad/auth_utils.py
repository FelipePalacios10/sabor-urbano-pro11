from functools import wraps
import bcrypt
from django.shortcuts import redirect
from django.contrib import messages
from django.utils import timezone
from inocuidad.models import Usuario, LogAuditoria


SESSION_USER_ID_KEY = 'sabor_urbano_user_id'
MAX_INTENTOS_FALLIDOS = 5
MINUTOS_BLOQUEO = 15


def verificar_password_bcrypt(password_plano: str, password_hash: str) -> bool:
    if not password_plano or not password_hash:
        return False
    try:
        return bcrypt.checkpw(
            password_plano.encode('utf-8'),
            password_hash.encode('utf-8'),
        )
    except (ValueError, TypeError):
        return False


def autenticar_usuario(email: str, password_plano: str) -> tuple[Usuario | None, str | None]:
    correo_limpio = (email or '').strip().lower()
    usuario = Usuario.objects.select_related('local_asignado').filter(
        email__iexact=correo_limpio,
        activo=True,
    ).first()

    if not usuario:
        return None, 'Credenciales inválidas o usuario inactivo.'

    ahora = timezone.now()
    bloqueo_hasta = getattr(usuario, 'bloqueado_hasta', None)
    if bloqueo_hasta and bloqueo_hasta > ahora:
        restante = int((bloqueo_hasta - ahora).total_seconds() // 60) + 1
        return None, f'Cuenta bloqueada temporalmente por intentos fallidos. Intenta en {restante} min.'

    if verificar_password_bcrypt(password_plano, usuario.password_hash):
        if hasattr(usuario, 'intentos_fallidos') and usuario.intentos_fallidos:
            usuario.intentos_fallidos = 0
            usuario.bloqueado_hasta = None
            usuario.save(update_fields=['intentos_fallidos', 'bloqueado_hasta'])
        return usuario, None

    if hasattr(usuario, 'intentos_fallidos'):
        usuario.intentos_fallidos = (usuario.intentos_fallidos or 0) + 1
        if usuario.intentos_fallidos >= MAX_INTENTOS_FALLIDOS:
            usuario.bloqueado_hasta = ahora + timezone.timedelta(minutes=MINUTOS_BLOQUEO)
            usuario.intentos_fallidos = 0
            usuario.save(update_fields=['intentos_fallidos', 'bloqueado_hasta'])
            LogAuditoria.objects.create(
                usuario=usuario,
                accion='BLOQUEO_LOGIN',
                justificacion=f'Bloqueo por {MAX_INTENTOS_FALLIDOS} intentos fallidos de sesión ({usuario.email}).',
            )
            return None, f'Has superado el límite de intentos. Cuenta bloqueada por {MINUTOS_BLOQUEO} minutos.'
        usuario.save(update_fields=['intentos_fallidos'])

    return None, 'Credenciales inválidas o usuario inactivo.'


def obtener_usuario_actual(request) -> Usuario | None:
    user_id = request.session.get(SESSION_USER_ID_KEY)
    if not user_id:
        return None
    return Usuario.objects.select_related('local_asignado').filter(
        pk=user_id,
        activo=True,
    ).first()


def login_requerido_rbac(roles_permitidos: list[str] | None = None):
    def decorador(vista_func):
        @wraps(vista_func)
        def _wrapped(request, *args, **kwargs):
            usuario = obtener_usuario_actual(request)
            if not usuario:
                messages.warning(request, 'Debes iniciar sesión para acceder al sistema.')
                return redirect('login')

            if roles_permitidos and usuario.rol not in roles_permitidos:
                messages.error(
                    request,
                    f'Acceso denegado: tu rol ({usuario.get_rol_display()}) no tiene permisos para esta acción.',
                )
                return redirect('panel')

            request.usuario_actual = usuario
            return vista_func(request, *args, **kwargs)
        return _wrapped
    return decorador
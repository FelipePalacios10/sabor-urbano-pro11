from functools import wraps
import bcrypt
from django.shortcuts import redirect
from django.contrib import messages
from inocuidad.models import Usuario


SESSION_USER_ID_KEY = 'sabor_urbano_user_id'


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


def autenticar_usuario(email: str, password_plano: str) -> Usuario | None:
    correo_limpio = (email or '').strip().lower()
    usuario = Usuario.objects.select_related('local_asignado').filter(
        email__iexact=correo_limpio,
        activo=True,
    ).first()
    if not usuario:
        return None
    if verificar_password_bcrypt(password_plano, usuario.password_hash):
        return usuario
    return None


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
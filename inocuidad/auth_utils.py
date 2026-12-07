from datetime import timedelta
from functools import wraps
import bcrypt
from django.contrib import messages
from django.core.signing import Signer
from django.shortcuts import redirect
from django.utils import timezone
from inocuidad.models import LogAuditoria, Usuario

SESSION_USER_ID_KEY = 'usuario_id'
MAX_INTENTOS_LOGIN = 3
MINUTOS_BLOQUEO = 15

_firmador_sesion = Signer(salt='sabor-urbano-sesion-v1')


def generar_token_sesion(usuario: Usuario) -> str:
    return _firmador_sesion.sign(f'{usuario.id_usuario}:{usuario.rol}')


def autenticar_usuario(email: str, password: str) -> tuple[Usuario | None, str | None]:
    correo = (email or '').strip().lower()
    clave = password or ''

    if not correo or not clave:
        return None, 'Debes ingresar correo y contraseña.'

    usuario = Usuario.objects.filter(email__iexact=correo).first()
    if not usuario:
        return None, 'Credenciales inválidas.'

    if not usuario.activo:
        return None, 'Usuario inactivo o dado de baja. Contacta al administrador.'

    ahora = timezone.now()
    if usuario.bloqueado_hasta and usuario.bloqueado_hasta > ahora:
        minutos_restantes = max(1, int((usuario.bloqueado_hasta - ahora).total_seconds() // 60) + 1)
        return None, f'Cuenta bloqueada temporalmente. Intenta nuevamente en {minutos_restantes} minuto(s).'

    if usuario.bloqueado_hasta and usuario.bloqueado_hasta <= ahora:
        usuario.intentos_fallidos = 0
        usuario.bloqueado_hasta = None
        usuario.save(update_fields=['intentos_fallidos', 'bloqueado_hasta'])

    password_ok = False
    try:
        password_ok = bcrypt.checkpw(
            clave.encode('utf-8'),
            usuario.password_hash.encode('utf-8'),
        )
    except ValueError:
        password_ok = False

    if not password_ok:
        usuario.intentos_fallidos += 1
        if usuario.intentos_fallidos >= MAX_INTENTOS_LOGIN:
            usuario.bloqueado_hasta = ahora + timedelta(minutes=MINUTOS_BLOQUEO)
            usuario.save(update_fields=['intentos_fallidos', 'bloqueado_hasta'])
            LogAuditoria.objects.create(
                usuario=usuario,
                accion='BLOQUEO_LOGIN',
                justificacion=(
                    f'Cuenta {usuario.email} bloqueada por {MINUTOS_BLOQUEO} minutos '
                    f'tras {usuario.intentos_fallidos} intentos fallidos.'
                ),
            )
            return None, (
                f'Cuenta bloqueada temporalmente por {MINUTOS_BLOQUEO} minutos '
                f'tras {MAX_INTENTOS_LOGIN} intentos fallidos.'
            )

        usuario.save(update_fields=['intentos_fallidos'])
        restantes = MAX_INTENTOS_LOGIN - usuario.intentos_fallidos
        return None, f'Credenciales inválidas. Intentos restantes antes del bloqueo: {restantes}.'

    if usuario.intentos_fallidos > 0 or usuario.bloqueado_hasta is not None:
        usuario.intentos_fallidos = 0
        usuario.bloqueado_hasta = None
        usuario.save(update_fields=['intentos_fallidos', 'bloqueado_hasta'])

    return usuario, None


def obtener_usuario_actual(request) -> Usuario | None:
    user_id = request.session.get(SESSION_USER_ID_KEY)
    if not user_id:
        return None
    usuario = Usuario.objects.select_related('local_asignado').filter(pk=user_id, activo=True).first()
    if not usuario:
        request.session.pop(SESSION_USER_ID_KEY, None)
        return None
    return usuario


def login_requerido_rbac(roles_permitidos: list[str] | None = None):
    def decorator(view_func):
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            usuario = obtener_usuario_actual(request)
            if not usuario:
                messages.error(request, 'Debes iniciar sesión para acceder.')
                return redirect('login')

            if roles_permitidos and usuario.rol not in roles_permitidos:
                LogAuditoria.objects.create(
                    usuario=usuario,
                    accion='ACCESO_DENEGADO_RBAC',
                    justificacion=(
                        f'Intento de acceso no autorizado a {request.path} '
                        f'por {usuario.nombre} [{usuario.rol}].'
                    ),
                )
                messages.error(request, 'Acceso denegado: tu rol no tiene permisos para esta vista.')
                return redirect('panel', token_sesion=generar_token_sesion(usuario))

            request.usuario_actual = usuario
            request.token_sesion = generar_token_sesion(usuario)
            return view_func(request, *args, **kwargs)

        return _wrapped

    return decorator

def hashear_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12)).decode('utf-8')
import hashlib
import json
import mimetypes
from pathlib import Path
from django.conf import settings
from django.contrib import messages
from django.core.signing import BadSignature, Signer
from django.db.models.deletion import ProtectedError
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect, render

from inocuidad.auth_utils import (
    autenticar_usuario,
    generar_token_sesion,
    hashear_password,
    login_requerido_rbac,
)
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
from inocuidad.services import (
    ErrorValidacionInspeccion,
    cambiar_estado_caso,
    registrar_inspeccion_completa,
    registrar_reinspeccion_caso,
)

PERMISOS_POR_ROL = {
    'INSPECTOR': [
        'Registrar mediciones de temperatura y evidencia fotográfica (RF02/RNF05)',
        'Registrar segunda visita / reinspección en terreno (RF04)',
    ],
    'JEFE_LOCAL': [
        'Consultar desviaciones, evidencia fotográfica y plazos exclusivamente de su local asignado (RF01/RF03)',
        'Declarar medida correctiva y pasar caso a En Corrección (RF04)',
    ],
    'SUPERVISOR': [
        'Supervisar casos globales y visualizar evidencia fotográfica auditada (RF01)',
        'Autorizar correcciones y escalar casos con registro obligatorio en LOG_AUDITORIA (RF05)',
        'Parametrizar rangos y plazos de la Matriz de Riesgo (RF03 / CAL-04)',
    ],
    'SECRETARIA': [
        'Modo lectura exclusivo: consulta centralizada de inspecciones, evidencia fotográfica y bitácoras sin edición (RF01/RF06)',
    ],
    'ADMIN': [
        'Acceso consolidado total a locales, casos, evidencia fotográfica y bitácoras (RF06)',
        'Parametrizar Matriz de Riesgo (RF03)',
        'Administración de cuentas y roles de usuario (RF07)',
    ],
}

_firmador_caso = Signer(salt='sabor-urbano-caso-v1')
_firmador_sesion = Signer(salt='sabor-urbano-sesion-v1')


def generar_token_caso(id_caso: int) -> str:
    return _firmador_caso.sign(str(id_caso))


def resolver_token_caso(token: str) -> int:
    try:
        valor_original = _firmador_caso.unsign(token)
        return int(valor_original)
    except (BadSignature, ValueError) as exc:
        raise Http404('Identificador de caso no válido o alterado.') from exc


def validar_token_sesion(token_sesion: str, usuario: Usuario) -> bool:
    try:
        valor = _firmador_sesion.unsign(token_sesion)
        return valor == f'{usuario.id_usuario}:{usuario.rol}'
    except BadSignature:
        return False


def obtener_usuario_sesion(request):
    usuario_id = request.session.get('usuario_id')
    if not usuario_id:
        return None
    return Usuario.objects.filter(pk=usuario_id, activo=True).select_related('local_asignado').first()


def vista_login(request):
    usuario_actual = obtener_usuario_sesion(request)
    if usuario_actual:
        return redirect('panel', token_sesion=generar_token_sesion(usuario_actual))

    if request.method == 'POST':
        email = request.POST.get('email', '').strip()
        password = request.POST.get('password', '')

        usuario, error = autenticar_usuario(email, password)
        if error:
            messages.error(request, error)
            return render(request, 'inocuidad/login.html', {'email': email})

        request.session.cycle_key()
        request.session['usuario_id'] = usuario.id_usuario
        request.session['usuario_rol'] = usuario.rol
        request.session.set_expiry(28800)

        LogAuditoria.objects.create(
            usuario=usuario,
            accion='LOGIN_EXITOSO',
            justificacion=f'Inicio de sesión exitoso de {usuario.nombre} [{usuario.rol}]',
        )
        return redirect('panel', token_sesion=generar_token_sesion(usuario))

    return render(request, 'inocuidad/login.html')


def vista_logout(request):
    usuario_actual = obtener_usuario_sesion(request)
    if usuario_actual:
        LogAuditoria.objects.create(
            usuario=usuario_actual,
            accion='LOGOUT',
            justificacion=f'Cierre de sesión de {usuario_actual.nombre} [{usuario_actual.rol}]',
        )
    request.session.flush()
    messages.success(request, 'Sesión cerrada correctamente.')
    return redirect('login')


@login_requerido_rbac()
def vista_panel(request, token_sesion: str):
    usuario = request.usuario_actual

    if not validar_token_sesion(token_sesion, usuario):
        return redirect('panel', token_sesion=request.token_sesion)

    if usuario.rol == 'JEFE_LOCAL':
        locales_base = Local.objects.filter(pk=usuario.local_asignado_id, activo=True)
        casos_base = (
            Caso.objects.filter(inspeccion__local_id=usuario.local_asignado_id)
            .select_related('inspeccion__local', 'inspeccion__usuario', 'inspeccion__evidencia_foto', 'matriz')
            .order_by('-id_caso')
        )
    else:
        locales_base = Local.objects.filter(activo=True).order_by('nombre_local')
        casos_base = (
            Caso.objects.all()
            .select_related('inspeccion__local', 'inspeccion__usuario', 'inspeccion__evidencia_foto', 'matriz')
            .order_by('-id_caso')
        )

    local_filtro_id = request.GET.get('local_id', '').strip()
    casos_filtrados = casos_base
    if local_filtro_id.isdigit():
        casos_filtrados = casos_filtrados.filter(inspeccion__local_id=int(local_filtro_id))

    total_casos = casos_base.count()
    casos_cerrados_ok = casos_base.filter(
        estado_actual__in=['CERRADO_OK', 'CERRADO_EXITOSO']
    ).count()
    cumplimiento_pct = round((casos_cerrados_ok / total_casos) * 100, 1) if total_casos > 0 else 100.0

    casos_criticos_abiertos = casos_base.filter(
        matriz__severidad='FALLA_CRITICA'
    ).exclude(
        estado_actual__in=['CERRADO_OK', 'CERRADO_EXITOSO']
    ).count()

    casos_escalados_seremi = casos_base.filter(estado_actual='ESCALADO_SEREMI').count()
    tasa_escalamiento_seremi_pct = round((casos_escalados_seremi / total_casos) * 100, 1) if total_casos > 0 else 0.0

    casos_lista = list(casos_filtrados[:25])
    for c in casos_lista:
        c.token_url = generar_token_caso(c.id_caso)

    es_secretaria = usuario.rol == 'SECRETARIA'

    contexto = {
        'usuario': usuario,
        'token_sesion': request.token_sesion,
        'permisos': PERMISOS_POR_ROL.get(usuario.rol, []),
        'locales': locales_base,
        'locales_filtro': locales_base,
        'local_filtro_id': local_filtro_id,
        'casos': casos_lista,
        'total_locales': locales_base.count(),
        'total_casos': total_casos,
        'casos_activos': casos_base.exclude(estado_actual__in=['CERRADO_OK', 'CERRADO_EXITOSO']).count(),
        'cumplimiento_pct': cumplimiento_pct,
        'casos_criticos_abiertos': casos_criticos_abiertos,
        'tasa_escalamiento_seremi_pct': tasa_escalamiento_seremi_pct,
        'es_secretaria': es_secretaria,
        'puede_inspeccionar': (not es_secretaria) and (usuario.rol in ['INSPECTOR', 'ADMIN']),
        'puede_ver_auditoria': usuario.rol in ['ADMIN', 'SUPERVISOR', 'SECRETARIA'],
        'puede_parametrizar_matriz': (not es_secretaria) and (usuario.rol in ['ADMIN', 'SUPERVISOR']),
        'puede_gestionar_usuarios': (not es_secretaria) and (usuario.rol == 'ADMIN'),
    }
    return render(request, 'inocuidad/panel.html', contexto)


@login_requerido_rbac(roles_permitidos=['INSPECTOR', 'ADMIN'])
def vista_nueva_inspeccion(request):
    usuario = request.usuario_actual
    locales = Local.objects.filter(activo=True).order_by('nombre_local')
    areas = MatrizRiesgo.objects.values_list('area_protocolo', flat=True).distinct()
    reglas = MatrizRiesgo.objects.all().order_by('area_protocolo', 'id_matriz')

    if request.method == 'POST':
        local_id_raw = request.POST.get('local_id', '').strip()
        area_protocolo = request.POST.get('area_protocolo', '').strip()
        temperatura_raw = request.POST.get('temperatura', '').strip().replace(',', '.')
        observaciones = request.POST.get('observaciones', '').strip()
        archivo_foto = request.FILES.get('foto_evidencia') or request.FILES.get('evidencia_foto')

        try:
            if not local_id_raw:
                raise ErrorValidacionInspeccion('Debes seleccionar un local válido.')
            local = Local.objects.get(pk=int(local_id_raw), activo=True)

            if not area_protocolo:
                raise ErrorValidacionInspeccion('Debes seleccionar un área o protocolo.')
            if not temperatura_raw:
                raise ErrorValidacionInspeccion('Debes ingresar una temperatura numérica.')

            temperatura = float(temperatura_raw)

            _, caso, _, _ = registrar_inspeccion_completa(
                usuario=usuario,
                local_id=local.id_local,
                area_protocolo=area_protocolo,
                temperatura=temperatura,
                observaciones=observaciones,
                archivo_foto=archivo_foto,
            )
            messages.success(
                request,
                f'Inspección registrada. Caso #{caso.id_caso} en estado {caso.get_estado_actual_display()} '
                f'({caso.matriz.get_severidad_display()}).',
            )
            return redirect('detalle_caso', token=generar_token_caso(caso.id_caso))
        except ValueError:
            messages.error(request, 'Error: El valor de temperatura debe ser numérico (Ej: -15.5).')
        except ErrorValidacionInspeccion as exc:
            messages.error(request, str(exc))
        except Local.DoesNotExist:
            messages.error(request, 'Debes seleccionar un local válido.')

    return render(
        request,
        'inocuidad/nueva_inspeccion.html',
        {
            'usuario': usuario,
            'token_sesion': request.token_sesion,
            'locales': locales,
            'areas': areas,
            'reglas': reglas,
        },
    )


@login_requerido_rbac()
def vista_detalle_caso(request, token: str):
    caso_id = resolver_token_caso(token)
    usuario = request.usuario_actual
    caso = get_object_or_404(
        Caso.objects.select_related('inspeccion__local', 'inspeccion__usuario', 'inspeccion__evidencia_foto', 'matriz'),
        pk=caso_id,
    )
    caso.token_url = generar_token_caso(caso.id_caso)

    if usuario.rol == 'JEFE_LOCAL' and caso.inspeccion.local_id != usuario.local_asignado_id:
        messages.error(request, 'No tienes permiso para ver casos de otro local.')
        return redirect('panel', token_sesion=request.token_sesion)

    if request.method == 'POST':
        if usuario.rol == 'SECRETARIA':
            messages.error(request, 'El perfil Secretaría opera en modo de solo lectura.')
            return redirect('detalle_caso', token=caso.token_url)

        tipo_accion = request.POST.get('tipo_accion', '').strip()
        try:
            if tipo_accion == 'cambiar_estado':
                if usuario.rol not in ['JEFE_LOCAL', 'SUPERVISOR', 'ADMIN']:
                    raise ErrorValidacionInspeccion('Tu rol no tiene permisos para cambiar el estado del caso.')
                nuevo_estado = request.POST.get('nuevo_estado', '').strip()
                justificacion = request.POST.get('justificacion', '').strip()
                cambiar_estado_caso(
                    caso=caso,
                    usuario=usuario,
                    nuevo_estado=nuevo_estado,
                    justificacion=justificacion,
                )
                messages.success(request, f'Estado actualizado a {caso.get_estado_actual_display()}.')
                return redirect('detalle_caso', token=caso.token_url)

            if tipo_accion == 'reinspeccion':
                if usuario.rol not in ['INSPECTOR', 'ADMIN']:
                    raise ErrorValidacionInspeccion('Tu rol no tiene permisos para registrar reinspecciones.')
                temp_2da_raw = request.POST.get('temperatura_reinspeccion', '').strip().replace(',', '.')
                obs_2da = request.POST.get('observaciones_reinspeccion', '').strip()
                foto_2da = request.FILES.get('foto_reinspeccion')

                if not temp_2da_raw:
                    raise ErrorValidacionInspeccion('Debes ingresar la temperatura de la 2da visita.')
                temperatura_segunda = float(temp_2da_raw)

                caso_actualizado = registrar_reinspeccion_caso(
                    caso=caso,
                    usuario=usuario,
                    temperatura_segunda=temperatura_segunda,
                    observaciones=obs_2da,
                    archivo_foto=foto_2da,
                )
                messages.success(
                    request,
                    f'Reinspección registrada. Nuevo estado del caso: {caso_actualizado.get_estado_actual_display()}.',
                )
                return redirect('detalle_caso', token=caso.token_url)

        except ValueError:
            messages.error(request, 'Error: La temperatura de reinspección debe ser numérica.')
        except ErrorValidacionInspeccion as exc:
            messages.error(request, str(exc))

    historial = caso.historial_estados.select_related('usuario').order_by('-fecha_cambio')
    logs = LogAuditoria.objects.filter(accion__icontains=f'_{caso.id_caso}').select_related('usuario').order_by('-fecha_hora')

    puede_gestionar_estado = (
        usuario.rol in ['JEFE_LOCAL', 'SUPERVISOR', 'ADMIN']
        and caso.estado_actual in ['CON_DESVIACION', 'EN_CORRECCION']
    )
    puede_reinspeccionar = (
        usuario.rol in ['INSPECTOR', 'ADMIN']
        and caso.estado_actual == 'EN_CORRECCION'
    )
    puede_ver_evidencia = (
        usuario.rol in ['ADMIN', 'SUPERVISOR', 'SECRETARIA']
        or (usuario.rol == 'JEFE_LOCAL' and caso.inspeccion.local_id == usuario.local_asignado_id)
    )

    return render(
        request,
        'inocuidad/detalle_caso.html',
        {
            'usuario': usuario,
            'token_sesion': request.token_sesion,
            'caso': caso,
            'historial': historial,
            'logs': logs,
            'puede_gestionar_estado': puede_gestionar_estado,
            'puede_reinspeccionar': puede_reinspeccionar,
            'puede_ver_evidencia': puede_ver_evidencia,
        },
    )


@login_requerido_rbac(roles_permitidos=['ADMIN', 'JEFE_LOCAL', 'SUPERVISOR', 'SECRETARIA'])
def vista_ver_evidencia(request, token: str):
    caso_id = resolver_token_caso(token)
    usuario = request.usuario_actual
    caso = get_object_or_404(
        Caso.objects.select_related('inspeccion__local', 'inspeccion__usuario', 'inspeccion__evidencia_foto'),
        pk=caso_id,
    )

    if usuario.rol == 'JEFE_LOCAL' and caso.inspeccion.local_id != usuario.local_asignado_id:
        LogAuditoria.objects.create(
            usuario=usuario,
            accion=f'ACCESO_EVIDENCIA_DENEGADO_{caso.id_caso}',
            justificacion=(
                f'Intento de acceso a evidencia del Caso #{caso.id_caso} perteneciente a otro local '
                f'por {usuario.nombre} [{usuario.rol}].'
            ),
        )
        messages.error(request, 'Solo puedes visualizar la evidencia de casos pertenecientes a tu local.')
        return redirect('panel', token_sesion=request.token_sesion)

    evidencia = getattr(caso.inspeccion, 'evidencia_foto', None)
    if not evidencia:
        raise Http404('Este caso no tiene evidencia fotográfica asociada.')

    ruta_fisica = Path(settings.BASE_DIR) / evidencia.ruta_archivo
    if not ruta_fisica.exists():
        raise Http404('El archivo físico de evidencia no existe en el servidor.')

    sha256_actual = hashlib.sha256(ruta_fisica.read_bytes()).hexdigest()
    integridad_ok = (sha256_actual == evidencia.hash_sha256)

    LogAuditoria.objects.create(
        usuario=usuario,
        accion=f'VISUALIZACION_EVIDENCIA_CASO_{caso.id_caso}',
        justificacion=(
            f'Visualización de evidencia {evidencia.ruta_archivo} '
            f'(Integridad SHA-256: {"OK" if integridad_ok else "ALTERADA"}) '
            f'por {usuario.nombre} [{usuario.rol}].'
        ),
    )

    tipo_mime, _ = mimetypes.guess_type(str(ruta_fisica))
    return FileResponse(open(ruta_fisica, 'rb'), content_type=tipo_mime or 'application/octet-stream')


@login_requerido_rbac(roles_permitidos=['ADMIN', 'SUPERVISOR', 'SECRETARIA'])
def vista_auditoria_bitacoras(request):
    usuario = request.usuario_actual
    logs = LogAuditoria.objects.select_related('usuario').order_by('-fecha_hora')[:60]

    carpeta_json = Path(settings.BASE_DIR) / 'bitacora_json'
    bitacoras = []
    archivos_json = []
    if carpeta_json.exists():
        for archivo in sorted(carpeta_json.glob('*.json'), reverse=True)[:25]:
            archivos_json.append({
                'nombre': archivo.name,
                'tamano_kb': round(archivo.stat().st_size / 1024, 1),
            })
            try:
                contenido = json.loads(archivo.read_text(encoding='utf-8'))
            except Exception:
                contenido = {'error': 'No se pudo leer el archivo JSON'}
            bitacoras.append({
                'nombre': archivo.name,
                'contenido': json.dumps(contenido, ensure_ascii=False, indent=2),
            })

    LogAuditoria.objects.create(
        usuario=usuario,
        accion='CONSULTA_AUDITORIA',
        justificacion=f'Consulta de bitácoras JSON y logs por {usuario.nombre} [{usuario.rol}]',
    )

    return render(
        request,
        'inocuidad/auditoria_bitacoras.html',
        {
            'usuario': usuario,
            'token_sesion': request.token_sesion,
            'logs': logs,
            'bitacoras': bitacoras,
            'archivos_json': archivos_json,
        },
    )


@login_requerido_rbac(roles_permitidos=['ADMIN', 'SUPERVISOR'])
def vista_matriz_riesgo(request):
    usuario = request.usuario_actual

    if request.method == 'POST':
        regla_id = request.POST.get('regla_id', '').strip()
        temp_min_raw = request.POST.get('temp_min', '').strip().replace(',', '.')
        temp_max_raw = request.POST.get('temp_max', '').strip().replace(',', '.')
        plazo_raw = request.POST.get('plazo_horas', '').strip()
        motivo = request.POST.get('motivo', '').strip()

        try:
            regla = get_object_or_404(MatrizRiesgo, pk=int(regla_id))
            temp_min = float(temp_min_raw)
            temp_max = float(temp_max_raw)
            plazo_horas = int(plazo_raw)

            if temp_min >= temp_max:
                raise ErrorValidacionInspeccion('La temperatura mínima debe ser menor que la temperatura máxima.')
            if plazo_horas < 0 or plazo_horas > 720:
                raise ErrorValidacionInspeccion('El plazo en horas debe estar entre 0 y 720.')
            if len(motivo) < 5:
                raise ErrorValidacionInspeccion('Debes ingresar un motivo de al menos 5 caracteres para auditar el cambio.')

            anterior = f'[{regla.temp_min} a {regla.temp_max} °C, plazo {regla.plazo_horas}h]'
            regla.temp_min = temp_min
            regla.temp_max = temp_max
            regla.plazo_horas = plazo_horas
            regla.save(update_fields=['temp_min', 'temp_max', 'plazo_horas'])

            nuevo = f'[{regla.temp_min} a {regla.temp_max} °C, plazo {regla.plazo_horas}h]'
            LogAuditoria.objects.create(
                usuario=usuario,
                accion=f'PARAMETRIZACION_MATRIZ_{regla.id_matriz}',
                justificacion=(
                    f'Regla {regla.area_protocolo} ({regla.severidad}) modificada por {usuario.nombre} '
                    f'[{usuario.rol}]: {anterior} -> {nuevo}. Motivo: {motivo}'
                ),
            )
            messages.success(request, f'Regla "{regla.area_protocolo} - {regla.get_severidad_display()}" actualizada y auditada.')
            return redirect('matriz_riesgo')
        except (ValueError, ErrorValidacionInspeccion) as exc:
            messages.error(request, str(exc))

    reglas = MatrizRiesgo.objects.all().order_by('area_protocolo', 'id_matriz')
    return render(
        request,
        'inocuidad/matriz_riesgo.html',
        {
            'usuario': usuario,
            'token_sesion': request.token_sesion,
            'reglas': reglas,
        },
    )


@login_requerido_rbac(roles_permitidos=['ADMIN'])
def vista_usuarios(request):
    usuario = request.usuario_actual
    usuario_editar = None
    editar_id_get = request.GET.get('editar', '').strip()
    if editar_id_get.isdigit():
        usuario_editar = Usuario.objects.filter(pk=int(editar_id_get)).first()

    if request.method == 'POST':
        accion_form = request.POST.get('accion_form', '').strip()

        try:
            if accion_form == 'crear_usuario':
                nombre = request.POST.get('nombre', '').strip()
                email = request.POST.get('email', '').strip().lower()
                password = request.POST.get('password', '')
                rol = request.POST.get('rol', '').strip()
                local_id = request.POST.get('local_id', '').strip()

                roles_validos = [r[0] for r in Usuario.ROLES]
                if len(nombre) < 3:
                    raise ErrorValidacionInspeccion('El nombre debe tener al menos 3 caracteres.')
                if '@' not in email or Usuario.objects.filter(email__iexact=email).exists():
                    raise ErrorValidacionInspeccion('Correo inválido o ya registrado en el sistema.')
                if len(password) < 6:
                    raise ErrorValidacionInspeccion('La contraseña inicial debe tener al menos 6 caracteres.')
                if rol not in roles_validos:
                    raise ErrorValidacionInspeccion('Rol seleccionado no válido.')

                local_asignado = None
                if rol == 'JEFE_LOCAL':
                    if not local_id:
                        raise ErrorValidacionInspeccion('Un Jefe de Local debe tener un local asignado.')
                    local_asignado = get_object_or_404(Local, pk=int(local_id), activo=True)
                elif local_id:
                    local_asignado = Local.objects.filter(pk=int(local_id), activo=True).first()

                nuevo_u = Usuario.objects.create(
                    nombre=nombre,
                    email=email,
                    password_hash=hashear_password(password),
                    rol=rol,
                    local_asignado=local_asignado,
                    activo=True,
                )
                LogAuditoria.objects.create(
                    usuario=usuario,
                    accion=f'ALTA_USUARIO_{nuevo_u.id_usuario}',
                    justificacion=(
                        f'Usuario creado: {nuevo_u.nombre} ({nuevo_u.email}) con rol {nuevo_u.rol} '
                        f'por {usuario.nombre} [ADMIN].'
                    ),
                )
                messages.success(request, f'Usuario {nuevo_u.nombre} creado correctamente.')
                return redirect('gestion_usuarios')

            if accion_form == 'editar_usuario':
                target_id = int(request.POST.get('usuario_id', '0'))
                target = get_object_or_404(Usuario, pk=target_id)

                nombre = request.POST.get('nombre', '').strip()
                email = request.POST.get('email', '').strip().lower()
                password = request.POST.get('password', '')
                rol = request.POST.get('rol', '').strip()
                local_id = request.POST.get('local_id', '').strip()

                roles_validos = [r[0] for r in Usuario.ROLES]
                if len(nombre) < 3:
                    raise ErrorValidacionInspeccion('El nombre debe tener al menos 3 caracteres.')
                if '@' not in email or Usuario.objects.filter(email__iexact=email).exclude(pk=target.pk).exists():
                    raise ErrorValidacionInspeccion('Correo inválido o ya registrado en otra cuenta.')
                if password and len(password) < 6:
                    raise ErrorValidacionInspeccion('Si cambias la contraseña, debe tener al menos 6 caracteres.')
                if rol not in roles_validos:
                    raise ErrorValidacionInspeccion('Rol seleccionado no válido.')

                local_asignado = None
                if rol == 'JEFE_LOCAL':
                    if not local_id:
                        raise ErrorValidacionInspeccion('Un Jefe de Local debe tener un local asignado.')
                    local_asignado = get_object_or_404(Local, pk=int(local_id), activo=True)
                elif local_id:
                    local_asignado = Local.objects.filter(pk=int(local_id), activo=True).first()

                campos_update = ['nombre', 'email', 'rol', 'local_asignado']
                target.nombre = nombre
                target.email = email
                target.rol = rol
                target.local_asignado = local_asignado

                cambio_clave = False
                if password:
                    target.password_hash = hashear_password(password)
                    campos_update.append('password_hash')
                    cambio_clave = True

                target.save(update_fields=campos_update)

                LogAuditoria.objects.create(
                    usuario=usuario,
                    accion=f'EDICION_USUARIO_{target.id_usuario}',
                    justificacion=(
                        f'Usuario #{target.id_usuario} editado: {target.nombre} ({target.email}) '
                        f'rol={target.rol}, local={local_asignado.nombre_local if local_asignado else "N/A"}'
                        f'{" [clave actualizada]" if cambio_clave else ""} por {usuario.nombre} [ADMIN].'
                    ),
                )
                messages.success(request, f'Usuario {target.nombre} actualizado correctamente.')
                return redirect('gestion_usuarios')

            if accion_form == 'eliminar_usuario':
                target_id = int(request.POST.get('usuario_id', '0'))
                target = get_object_or_404(Usuario, pk=target_id)
                if target.id_usuario == usuario.id_usuario:
                    raise ErrorValidacionInspeccion('No puedes eliminar tu propia cuenta de Administrador activa.')

                datos_eliminado = f'{target.nombre} ({target.email}) [{target.rol}]'
                eliminado_id = target.id_usuario
                try:
                    target.delete()
                except ProtectedError as exc:
                    raise ErrorValidacionInspeccion(
                        'No se puede eliminar este usuario porque tiene inspecciones o historiales asociados.'
                    ) from exc

                LogAuditoria.objects.create(
                    usuario=usuario,
                    accion=f'ELIMINACION_USUARIO_{eliminado_id}',
                    justificacion=f'Usuario eliminado: {datos_eliminado} por {usuario.nombre} [ADMIN].',
                )
                messages.success(request, f'Usuario {datos_eliminado} eliminado correctamente.')
                return redirect('gestion_usuarios')

        except (ValueError, ErrorValidacionInspeccion) as exc:
            messages.error(request, str(exc))

    usuarios = Usuario.objects.select_related('local_asignado').order_by('id_usuario')
    locales = Local.objects.filter(activo=True).order_by('nombre_local')
    return render(
        request,
        'inocuidad/usuarios.html',
        {
            'usuario': usuario,
            'token_sesion': request.token_sesion,
            'usuarios': usuarios,
            'locales': locales,
            'roles': Usuario.ROLES,
            'usuario_editar': usuario_editar,
        },
    )
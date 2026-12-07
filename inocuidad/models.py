from django.db import models
from django.utils import timezone

class Local(models.Model):
    id_local = models.AutoField(primary_key=True)
    nombre_local = models.CharField(max_length=120)
    direccion = models.CharField(max_length=200)
    comuna = models.CharField(max_length=80, default='Santiago')
    activo = models.BooleanField(default=True)

    class Meta:
        db_table = 'local'
        verbose_name = 'Local'
        verbose_name_plural = 'Locales'

    def __str__(self) -> str:
        return self.nombre_local


class Usuario(models.Model):
    ROLES = [
        ('INSPECTOR', 'Inspector'),
        ('JEFE_LOCAL', 'Jefe de Local'),
        ('SUPERVISOR', 'Supervisor'),
        ('SECRETARIA', 'Secretaria'),
        ('ADMIN', 'Administrador'),
    ]

    id_usuario = models.AutoField(primary_key=True)
    nombre = models.CharField(max_length=120)
    email = models.EmailField(unique=True, max_length=150)
    password_hash = models.CharField(max_length=60)
    rol = models.CharField(max_length=20, choices=ROLES, default='INSPECTOR')
    local_asignado = models.ForeignKey(
        Local,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='usuarios',
    )
    activo = models.BooleanField(default=True)
    intentos_fallidos = models.PositiveIntegerField(default=0)
    bloqueado_hasta = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = 'usuario'
        verbose_name = 'Usuario'
        verbose_name_plural = 'Usuarios'

    def __str__(self) -> str:
        return f'{self.nombre} ({self.rol})'


class MatrizRiesgo(models.Model):
    SEVERIDADES = [
        ('CONFORME', 'Conforme'),
        ('FALLA_LEVE', 'Falla Leve'),
        ('FALLA_CRITICA', 'Falla Crítica'),
    ]

    id_matriz = models.AutoField(primary_key=True)
    area_protocolo = models.CharField(max_length=100)
    severidad = models.CharField(max_length=20, choices=SEVERIDADES)
    temp_min = models.FloatField()
    temp_max = models.FloatField()
    plazo_horas = models.PositiveIntegerField(default=0)

    class Meta:
        db_table = 'matriz_riesgo'
        verbose_name = 'Regla Matriz de Riesgo'
        verbose_name_plural = 'Matriz de Riesgo'

    def __str__(self) -> str:
        return f'{self.area_protocolo} - {self.get_severidad_display()}'


class Inspeccion(models.Model):
    id_inspeccion = models.AutoField(primary_key=True)
    local = models.ForeignKey(Local, on_delete=models.PROTECT, related_name='inspecciones')
    usuario = models.ForeignKey(Usuario, on_delete=models.PROTECT, related_name='inspecciones')
    fecha_hora = models.DateTimeField(auto_now_add=True)
    area_protocolo = models.CharField(max_length=100)
    temperatura = models.FloatField()
    observaciones = models.TextField(blank=True, default='')

    class Meta:
        db_table = 'inspeccion'
        verbose_name = 'Inspección'
        verbose_name_plural = 'Inspecciones'

    def __str__(self) -> str:
        return f'Inspección #{self.id_inspeccion} - {self.local.nombre_local}'


class EvidenciaFoto(models.Model):
    id_evidencia = models.AutoField(primary_key=True)
    inspeccion = models.OneToOneField(
        Inspeccion,
        on_delete=models.CASCADE,
        related_name='evidencia_foto',
    )
    ruta_archivo = models.CharField(max_length=255)
    hash_sha256 = models.CharField(max_length=64)
    tamano_bytes = models.PositiveIntegerField()
    fecha_subida = models.DateTimeField(default=timezone.now)

    class Meta:
        db_table = 'evidencia_foto'
        verbose_name = 'Evidencia Fotográfica'
        verbose_name_plural = 'Evidencias Fotográficas'

    def __str__(self) -> str:
        return f'Evidencia #{self.id_evidencia} ({self.hash_sha256[:12]}...)'


class Caso(models.Model):
    ESTADOS = [
        ('CON_DESVIACION', 'Con Desviación'),
        ('EN_CORRECCION', 'En Corrección'),
        ('REINSPECCION', 'En Reinspección'),
        ('CERRADO_OK', 'Cerrado OK'),
        ('CERRADO_EXITOSO', 'Cerrado Exitoso'),
        ('ESCALADO_SEREMI', 'Escalado SEREMI'),
    ]

    id_caso = models.AutoField(primary_key=True)
    inspeccion = models.OneToOneField(
        Inspeccion,
        on_delete=models.CASCADE,
        related_name='caso',
    )
    matriz = models.ForeignKey(MatrizRiesgo, on_delete=models.PROTECT, related_name='casos')
    estado_actual = models.CharField(max_length=25, choices=ESTADOS, default='CON_DESVIACION')
    fecha_creacion = models.DateTimeField(default=timezone.now)
    fecha_limite = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = 'caso'
        verbose_name = 'Caso'
        verbose_name_plural = 'Casos'

    def __str__(self) -> str:
        return f'Caso #{self.id_caso} ({self.get_estado_actual_display()})'


class HistorialEstado(models.Model):
    id_historial = models.AutoField(primary_key=True)
    caso = models.ForeignKey(Caso, on_delete=models.CASCADE, related_name='historial_estados')
    usuario = models.ForeignKey(Usuario, on_delete=models.PROTECT, related_name='cambios_estado')
    estado_anterior = models.CharField(max_length=25)
    estado_nuevo = models.CharField(max_length=25)
    fecha_cambio = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'historial_estado'
        verbose_name = 'Historial de Estado'
        verbose_name_plural = 'Historiales de Estado'

    def __str__(self) -> str:
        return f'Caso #{self.caso_id}: {self.estado_anterior} -> {self.estado_nuevo}'


class LogAuditoria(models.Model):
    id_log = models.AutoField(primary_key=True)
    usuario = models.ForeignKey(
        Usuario,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='logs_auditoria',
    )
    accion = models.CharField(max_length=80)
    justificacion = models.TextField()
    fecha_hora = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'log_auditoria'
        verbose_name = 'Log de Auditoría'
        verbose_name_plural = 'Logs de Auditoría'

    def __str__(self) -> str:
        return f'[{self.fecha_hora:%Y-%m-%d %H:%M}] {self.accion}'
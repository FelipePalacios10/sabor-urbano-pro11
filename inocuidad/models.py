from django.db import models


class Usuario(models.Model):
    ROLES = [
        ('INSPECTOR', 'Inspector de Calidad'),
        ('SECRETARIA', 'Secretaria Administrativa'),
        ('JEFE_LOCAL', 'Jefe de Local'),
        ('SUPERVISOR', 'Supervisor'),
        ('ADMIN', 'Administrador Corporativo'),
    ]
    id_usuario = models.AutoField(primary_key=True)
    nombre = models.CharField(max_length=120)
    email = models.EmailField(unique=True)
    password_hash = models.CharField(max_length=255)
    rol = models.CharField(max_length=20, choices=ROLES)
    local_asignado = models.ForeignKey(
        'Local', on_delete=models.SET_NULL, null=True, blank=True, related_name='usuarios'
    )
    activo = models.BooleanField(default=True)

    class Meta:
        db_table = 'USUARIO'

    def __str__(self):
        return f'{self.nombre} ({self.rol})'


class Local(models.Model):
    id_local = models.AutoField(primary_key=True)
    nombre_local = models.CharField(max_length=120)
    direccion = models.CharField(max_length=200)

    class Meta:
        db_table = 'LOCAL'

    def __str__(self):
        return self.nombre_local


class MatrizRiesgo(models.Model):
    SEVERIDADES = [
        ('CONFORME', 'Conforme'),
        ('FALLA_LEVE', 'Falla Leve'),
        ('FALLA_CRITICA', 'Falla Crítica'),
    ]
    id_matriz = models.AutoField(primary_key=True)
    area_protocolo = models.CharField(max_length=120, default='Cámaras de Congelados')
    temp_min = models.FloatField()
    temp_max = models.FloatField()
    severidad = models.CharField(max_length=20, choices=SEVERIDADES)
    plazo_horas = models.IntegerField(default=0)

    class Meta:
        db_table = 'MATRIZ_RIESGO'

    def __str__(self):
        return f'{self.area_protocolo} - {self.severidad} ({self.plazo_horas}h)'


class Inspeccion(models.Model):
    id_inspeccion = models.AutoField(primary_key=True)
    local = models.ForeignKey(Local, on_delete=models.PROTECT, related_name='inspecciones')
    usuario = models.ForeignKey(Usuario, on_delete=models.PROTECT, related_name='inspecciones')
    temperatura = models.FloatField()
    area_protocolo = models.CharField(max_length=120)
    observaciones = models.TextField(blank=True, default='')
    fecha_hora = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'INSPECCION'

    def __str__(self):
        return f'Inspección #{self.id_inspeccion} - {self.local.nombre_local} ({self.temperatura}°C)'


class EvidenciaFoto(models.Model):
    id_foto = models.AutoField(primary_key=True)
    inspeccion = models.OneToOneField(
        Inspeccion, on_delete=models.CASCADE, related_name='evidencia_foto'
    )
    ruta_archivo = models.CharField(max_length=300)
    hash_sha256 = models.CharField(max_length=64)
    tamano_bytes = models.IntegerField()

    class Meta:
        db_table = 'EVIDENCIA_FOTO'

    def __str__(self):
        return f'Foto #{self.id_foto} ({self.hash_sha256[:12]}...)'


class Caso(models.Model):
    ESTADOS = [
        ('REGISTRADO', 'Registrado'),
        ('CON_DESVIACION', 'Con Desviación'),
        ('EN_CORRECCION', 'En Corrección'),
        ('REINSPECCION', 'Reinspección'),
        ('CERRADO_OK', 'Cerrado OK'),
        ('CERRADO_EXITOSO', 'Cerrado Exitoso'),
        ('ESCALADO_SEREMI', 'Escalado a Seremi'),
    ]
    id_caso = models.AutoField(primary_key=True)
    inspeccion = models.OneToOneField(Inspeccion, on_delete=models.CASCADE, related_name='caso')
    matriz = models.ForeignKey(MatrizRiesgo, on_delete=models.PROTECT, related_name='casos')
    estado_actual = models.CharField(max_length=25, choices=ESTADOS, default='REGISTRADO')
    fecha_limite = models.DateTimeField(null=True, blank=True)

    class Meta:
        db_table = 'CASO'

    def __str__(self):
        return f'Caso #{self.id_caso} - {self.estado_actual}'


class HistorialEstado(models.Model):
    id_historial = models.AutoField(primary_key=True)
    caso = models.ForeignKey(Caso, on_delete=models.CASCADE, related_name='historial_estados')
    usuario = models.ForeignKey(Usuario, on_delete=models.PROTECT, related_name='cambios_estado')
    estado_anterior = models.CharField(max_length=25)
    estado_nuevo = models.CharField(max_length=25)
    fecha_cambio = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'HISTORIAL_ESTADO'

    def __str__(self):
        return f'Caso #{self.caso.id_caso}: {self.estado_anterior} -> {self.estado_nuevo}'


class LogAuditoria(models.Model):
    id_log = models.AutoField(primary_key=True)
    usuario = models.ForeignKey(Usuario, on_delete=models.PROTECT, related_name='logs_auditoria')
    accion = models.CharField(max_length=120)
    justificacion = models.TextField()
    fecha_hora = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = 'LOG_AUDITORIA'

    def __str__(self):
        return f'Log #{self.id_log} - {self.accion}'
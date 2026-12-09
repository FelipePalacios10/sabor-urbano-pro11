import bcrypt
from inocuidad.models import Local, MatrizRiesgo, Usuario


def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')


def run():
    locales_data = [
        ('Local 01 - Las Condes', 'Av. Apoquindo 4500, Las Condes'),
        ('Local 02 - Providencia', 'Av. Providencia 1850, Providencia'),
        ('Local 03 - Ñuñoa', 'Av. Irarrázaval 2740, Ñuñoa'),
        ('Local 04 - Santiago Centro', 'Ahumada 310, Santiago Centro'),
        ('Local 05 - Maipú', 'Av. Pajaritos 1920, Maipú'),
        ('Local 06 - La Florida', 'Av. Vicuña Mackenna Oriente 6800, La Florida'),
        ('Local 07 - Vitacura', 'Av. Vitacura 3900, Vitacura'),
        ('Local 08 - Lo Barnechea', 'Av. La Dehesa 1200, Lo Barnechea'),
        ('Local 09 - Macul', 'Av. Macul 4100, Macul'),
        ('Local 10 - Peñalolén', 'Av. Grecia 8200, Peñalolén'),
        ('Local 11 - San Miguel', 'Gran Avenida José Miguel Carrera 4800, San Miguel'),
        ('Local 12 - Estación Central', 'Av. Libertador Bernardo O’Higgins 3650, Estación Central'),
        ('Local 13 - Quilicura', 'Av. Américo Vespucio Norte 1200, Quilicura'),
        ('Local 14 - Recoleta', 'Av. Recoleta 950, Recoleta'),
        ('Local 15 - Independencia', 'Av. Independencia 1420, Independencia'),
    ]

    locales_creados = {}
    for nombre, direccion in locales_data:
        obj, _ = Local.objects.get_or_create(
            nombre_local=nombre,
            defaults={'direccion': direccion},
        )
        locales_creados[nombre] = obj

    reglas_matriz = [
        ('Cámaras de Congelados', -25, -18, 'CONFORME', 0),
        ('Cámaras de Congelados', -17, -12, 'FALLA_LEVE', 24),
        ('Cámaras de Congelados', -11, 30, 'FALLA_CRITICA', 4),
        ('Cámaras de Refrigeración', 0, 5, 'CONFORME', 0),
        ('Cámaras de Refrigeración', 6, 8, 'FALLA_LEVE', 24),
        ('Cámaras de Refrigeración', 9, 30, 'FALLA_CRITICA', 4),
    ]

    for area, t_min, t_max, sev, plazo in reglas_matriz:
        regla, creada = MatrizRiesgo.objects.get_or_create(
            area_protocolo=area,
            severidad=sev,
            defaults={
                'temp_min': t_min,
                'temp_max': t_max,
                'plazo_horas': plazo,
            },
        )
        if not creada and (
            regla.temp_min != t_min or regla.temp_max != t_max or regla.plazo_horas != plazo
        ):
            regla.temp_min = t_min
            regla.temp_max = t_max
            regla.plazo_horas = plazo
            regla.save(update_fields=['temp_min', 'temp_max', 'plazo_horas'])

    clave_hash = hash_password('1234')
    usuarios_data = [
        ('Felipe Palacios', 'fpalacios@sabor.cl', 'INSPECTOR', locales_creados['Local 04 - Santiago Centro']),
        ('Ana María Rossi', 'arossi@sabor.cl', 'SECRETARIA', None),
        ('Juan Pérez', 'jperez@sabor.cl', 'JEFE_LOCAL', locales_creados['Local 04 - Santiago Centro']),
        ('Edgar López', 'elopez@sabor.cl', 'SUPERVISOR', None),
        ('Admin Corporativo', 'admin@sabor.cl', 'ADMIN', None),
    ]

    for nombre, email, rol, local in usuarios_data:
        Usuario.objects.get_or_create(
            email=email,
            defaults={
                'nombre': nombre,
                'password_hash': clave_hash,
                'rol': rol,
                'local_asignado': local,
                'activo': True,
            },
        )

    print('Seed ejecutado correctamente: 15 locales, matriz de riesgo y 5 usuarios base.')
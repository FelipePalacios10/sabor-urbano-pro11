from django.contrib import admin
from django.urls import path
from inocuidad import views

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', views.vista_login, name='login'),
    path('login/', views.vista_login, name='login'),
    path('logout/', views.vista_logout, name='logout'),
    path('inicio/<str:token_sesion>/', views.vista_panel, name='panel'),
    path('inspecciones/nueva/', views.vista_nueva_inspeccion, name='nueva_inspeccion'),
    path('casos/<str:token>/', views.vista_detalle_caso, name='detalle_caso'),
    path('casos/<str:token>/evidencia/', views.vista_ver_evidencia, name='ver_evidencia'),
    path('auditoria-bitacoras/', views.vista_auditoria_bitacoras, name='auditoria_bitacoras'),
    path('matriz-riesgo/', views.vista_matriz_riesgo, name='matriz_riesgo'),
    path('usuarios/', views.vista_usuarios, name='gestion_usuarios'),
]
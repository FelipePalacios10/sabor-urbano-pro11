from django.contrib import admin
from django.urls import path
from inocuidad import views

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', views.vista_login, name='login'),
    path('login/', views.vista_login, name='login'),
    path('logout/', views.vista_logout, name='logout'),
    path('panel/', views.vista_panel, name='panel'),
    path('inspecciones/nueva/', views.vista_nueva_inspeccion, name='nueva_inspeccion'),
    path('casos/<int:caso_id>/', views.vista_detalle_caso, name='detalle_caso'),
    path('auditoria-bitacoras/', views.vista_auditoria_bitacoras, name='auditoria_bitacoras'),
    path('matriz-riesgo/', views.vista_matriz_riesgo, name='matriz_riesgo'),
    path('usuarios/', views.vista_usuarios, name='gestion_usuarios'),
]
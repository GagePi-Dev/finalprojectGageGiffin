# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
    path("demo/", views.demo, name="demo"),
    path("demo/start/", views.demo_start, name="demo_start"),
    path("demo/assets/<int:pk>/", views.demo_detail, name="demo_detail"),
    path("assets/", views.asset_list, name="asset_list"),
    path("assets/new/", views.asset_create, name="asset_create"),
    path("assets/<int:pk>/", views.asset_detail, name="asset_detail"),
    path("assets/<int:pk>/edit/", views.asset_edit, name="asset_edit"),
    path("assets/<int:pk>/delete/", views.asset_delete, name="asset_delete"),
    path("assets/<int:pk>/check/", views.asset_check, name="asset_check"),
    path("assets/<int:pk>/verify/", views.asset_verify, name="asset_verify"),
    path("assets/<int:pk>/verify-ip/", views.ip_verify_start, name="ip_verify_start"),
    path("verify/", views.ip_callback, name="ip_callback"),
]

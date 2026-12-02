# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.urls import path

from . import api, views

urlpatterns = [
    path("docs/", views.api_docs, name="api_docs"),
    path("assets/", api.asset_list, name="api_asset_list"),
    path("assets/<int:pk>/", api.asset_detail, name="api_asset_detail"),
    path("assets/<int:pk>/snapshots/", api.asset_snapshots, name="api_snapshots"),
    path("assets/<int:pk>/changes/", api.asset_changes, name="api_changes"),
    path("assets/<int:pk>/check/", api.asset_check, name="api_check"),
    path("findings/", api.finding_list, name="api_findings"),
]

# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.urls import path

from . import views

urlpatterns = [
    path("", views.home, name="home"),
]

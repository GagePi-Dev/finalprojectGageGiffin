# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.shortcuts import render


def home(request):
    return render(request, "exposure/home.html")

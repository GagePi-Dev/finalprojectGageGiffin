# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

"""
ASGI config for attacksurface project.

It exposes the ASGI callable as a module-level variable named ``application``.

For more information on this file, see
https://docs.djangoproject.com/en/6.1/howto/deployment/asgi/
"""

import os

from django.core.asgi import get_asgi_application

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'attacksurface.settings')

application = get_asgi_application()

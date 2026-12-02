# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

"""
WSGI config for attacksurface project.

It exposes the WSGI callable as a module-level variable named ``application``.

For more information on this file, see
https://docs.djangoproject.com/en/6.1/howto/deployment/wsgi/
"""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'attacksurface.settings')

application = get_wsgi_application()

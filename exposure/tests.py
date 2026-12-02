# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.test import TestCase
from django.urls import reverse


class HomePageTests(TestCase):
    def test_home_page_loads(self):
        response = self.client.get(reverse("home"))
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, "exposure/home.html")
        self.assertContains(response, "Attack Surface Monitor")

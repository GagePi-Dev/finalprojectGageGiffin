# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

from django.contrib import admin

from .models import CVE, Asset, Finding, Snapshot


@admin.register(Asset)
class AssetAdmin(admin.ModelAdmin):
    list_display = ("value", "kind", "label", "owner", "verified_at", "created_at")
    list_filter = ("kind",)
    search_fields = ("value", "label", "owner__username")

    def get_readonly_fields(self, request, obj=None):
        # Verification and snapshots belong to this owner and address, so
        # they can be chosen for a new asset but not changed later
        if obj:
            return ("owner", "kind", "value")
        return ()


@admin.register(Snapshot)
class SnapshotAdmin(admin.ModelAdmin):
    list_display = ("asset", "taken_at")
    search_fields = ("asset__value",)


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("value", "kind", "ip", "snapshot")
    list_filter = ("kind",)
    search_fields = ("value", "ip")


@admin.register(CVE)
class CVEAdmin(admin.ModelAdmin):
    list_display = ("cve_id", "in_kev", "name", "date_added", "due_date")
    list_filter = ("in_kev",)
    search_fields = ("cve_id", "name")

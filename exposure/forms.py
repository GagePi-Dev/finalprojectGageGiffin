# INF601 - Advanced Programming in Python
# Gage Giffin
# Final Project

import ipaddress

from django import forms
from django.core.validators import DomainNameValidator

from accounts.forms import BootstrapFormMixin

from .models import Asset
from .verification import TXT_PREFIX, is_public

validate_domain = DomainNameValidator(accept_idna=False)


class TextCheckMixin:
    """Refuses broken Unicode, which the database can't store."""

    def check_text(self, value):
        try:
            value.encode()
        except UnicodeEncodeError as error:
            raise forms.ValidationError("This text has invalid characters.") from error
        return value

    def clean_label(self):
        return self.check_text(self.cleaned_data["label"])

    def clean_notes(self):
        return self.check_text(self.cleaned_data["notes"])


class AssetForm(TextCheckMixin, BootstrapFormMixin, forms.ModelForm):
    """Adds an asset. The kind is worked out from the address."""

    class Meta:
        model = Asset
        # owner is set by the view and kind by clean_value, never by the user
        fields = ["value", "label", "notes"]
        labels = {"value": "IP address or domain"}
        widgets = {"notes": forms.Textarea(attrs={"rows": 3})}
        help_texts = {"value": "A public IPv4 address or a domain that you own."}

    def __init__(self, *args, owner, **kwargs):
        super().__init__(*args, **kwargs)
        self.owner = owner

    def clean_value(self):
        value = self.cleaned_data["value"].lower().removesuffix(".")
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            # Not an IP address, so it has to be a domain
            validate_domain(value)
            # A real domain's last part never starts with a digit (127.0.0.0x1 means 127.0.0.1)
            last_part = value.split(".")[-1]
            if not last_part or last_part[0].isdigit():
                raise forms.ValidationError("Enter a valid domain name.")
            # Leave room for the TXT record's name (253 is the DNS limit)
            if len(f"{TXT_PREFIX}.{value}") > 253:
                raise forms.ValidationError("This domain name is too long to verify.")
            self.instance.kind = Asset.Kind.DOMAIN
        else:
            if ip.version != 4 or not is_public(ip):
                raise forms.ValidationError("Enter a public IPv4 address.")
            self.instance.kind = Asset.Kind.IP

        # owner isn't a form field, so Django skips the unique check on its own
        if Asset.objects.filter(owner=self.owner, value__iexact=value).exists():
            raise forms.ValidationError("You already added this asset.")
        return value


class AssetEditForm(TextCheckMixin, BootstrapFormMixin, forms.ModelForm):
    """Edits an asset. The address can't be changed, only the label and notes."""

    class Meta:
        model = Asset
        fields = ["label", "notes"]
        widgets = {"notes": forms.Textarea(attrs={"rows": 3})}

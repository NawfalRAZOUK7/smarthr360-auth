from django.core.management import call_command
from django.test import TestCase

from accounts.models import User


class SeedDemoTests(TestCase):
    def test_seed_demo_is_idempotent(self):
        call_command("seed_demo")
        first = User.objects.count()
        call_command("seed_demo")
        self.assertEqual(User.objects.count(), first)
        self.assertEqual(User.objects.get(pk=28).email, "guest@demo.smarthr360.dev")
        self.assertTrue(User.objects.get(pk=28).groups.filter(name="AUDITOR").exists())

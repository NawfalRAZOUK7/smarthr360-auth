from django.contrib.auth.models import Group
from django.core.management.base import BaseCommand
from django.db import transaction

from accounts.models import User


PASSWORD = "Demo#2026!hr360"
ROSTER = (
    (1, "admin@demo.smarthr360.dev", "Amine", "Admin", User.Role.ADMIN, ()),
    (2, "hr@demo.smarthr360.dev", "Hind", "Haddad", User.Role.HR, ()),
    (3, "manager@demo.smarthr360.dev", "Nora", "Manager", User.Role.MANAGER, ()),
    (4, "employee@demo.smarthr360.dev", "Youssef", "Employee", User.Role.EMPLOYEE, ()),
    (7, "yasmine.alaoui@demo.smarthr360.dev", "Yasmine", "Alaoui", User.Role.EMPLOYEE, ()),
    (8, "karim.bennis@demo.smarthr360.dev", "Karim", "Bennis", User.Role.EMPLOYEE, ()),
    (27, "auditor@demo.smarthr360.dev", "Aya", "Auditor", User.Role.EMPLOYEE, ("AUDITOR",)),
    (28, "guest@demo.smarthr360.dev", "Guest", "Viewer", User.Role.EMPLOYEE, ("AUDITOR",)),
)


class Command(BaseCommand):
    help = "Seed the fixed cross-service demo identity roster."

    @transaction.atomic
    def handle(self, *args, **options):
        for user_id, email, first_name, last_name, role, extra_groups in ROSTER:
            existing = User.objects.filter(email__iexact=email).first()
            if existing and existing.pk != user_id:
                raise RuntimeError(f"{email} already exists with id={existing.pk}, expected {user_id}")
            occupant = User.objects.filter(pk=user_id).exclude(email__iexact=email).first()
            if occupant:
                raise RuntimeError(f"user id {user_id} belongs to {occupant.email}; refusing destructive reassignment")
            user, _ = User.objects.update_or_create(
                pk=user_id,
                defaults={
                    "email": email,
                    "username": email,
                    "first_name": first_name,
                    "last_name": last_name,
                    "role": role,
                    "is_active": True,
                    "is_staff": role == User.Role.ADMIN,
                    "is_superuser": role == User.Role.ADMIN,
                    "is_email_verified": True,
                },
            )
            user.set_password(PASSWORD)
            user.save(update_fields=["password"])
            desired = {*extra_groups}
            if role != User.Role.ADMIN:
                desired.add(role)
            groups = [Group.objects.get_or_create(name=name)[0] for name in desired]
            user.groups.set(groups)

        self.stdout.write("\nDemo credentials (fixed cross-service user IDs)")
        self.stdout.write("ID  EMAIL                                      ROLE/GROUPS       PASSWORD")
        for user_id, email, _first, _last, role, groups in ROSTER:
            access = ",".join((role, *groups))
            self.stdout.write(f"{user_id:<3} {email:<42} {access:<17} {PASSWORD}")
        self.stdout.write(self.style.SUCCESS("Demo identity roster ready."))

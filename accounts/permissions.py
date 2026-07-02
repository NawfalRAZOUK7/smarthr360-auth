from rest_framework.permissions import SAFE_METHODS, BasePermission

from .access import (
    has_hr_access,
    has_manager_access,
    is_admin,
    is_auditor,
    is_security_admin,
    is_support,
)


class IsAdminRole(BasePermission):
    """
    Allow access only to users with role ADMIN.
    """

    def has_permission(self, request, view):
        return is_admin(request.user)


class IsHRRole(BasePermission):
    """
    Allow access to HR and ADMIN users.
    """

    def has_permission(self, request, view):
        return has_hr_access(request.user)


class IsManagerOrAbove(BasePermission):
    """
    Allow access to MANAGER, HR, ADMIN.
    """

    def has_permission(self, request, view):
        return has_manager_access(request.user)


class ReadOnlyOrAdmin(BasePermission):
    """
    Allow read-only (GET, HEAD, OPTIONS) to authenticated users,
    but write operations only to ADMIN role.
    """

    def has_permission(self, request, view):
        user = request.user

        if not (user and user.is_authenticated):
            return False

        if request.method in SAFE_METHODS:
            return True

        # write methods
        return is_admin(user)

# NOTE: EmployeeProfileAccessPermission moved to smarthr360-core-hr —
# it is an HR-domain object permission and does not belong to the
# identity service.


class IsAuditorReadOnly(BasePermission):
    """
    Allow read-only access for auditors or admins.
    """

    def has_permission(self, request, view):
        if request.method not in SAFE_METHODS:
            return False
        return is_auditor(request.user)


class IsSecurityAdmin(BasePermission):
    """
    Allow access to security admins or global admins.
    """

    def has_permission(self, request, view):
        return is_security_admin(request.user)


class IsSupport(BasePermission):
    """
    Allow access to support group or global admins.
    """

    def has_permission(self, request, view):
        return is_support(request.user)


class IsHROrAuditorReadOnly(BasePermission):
    """
    Allow HR/Admin to write, and auditors to read-only.
    """

    def has_permission(self, request, view):
        user = request.user
        if request.method in SAFE_METHODS:
            return has_hr_access(user) or is_auditor(user)
        return has_hr_access(user)


class IsManagerOrAuditorReadOnly(BasePermission):
    """
    Allow Manager/HR/Admin to write, and auditors to read-only.
    """

    def has_permission(self, request, view):
        user = request.user
        if request.method in SAFE_METHODS:
            return has_manager_access(user) or is_auditor(user)
        return has_manager_access(user)


class IsHRRoleOrSupport(BasePermission):
    """
    Allow HR/Admin or Support access.
    """

    def has_permission(self, request, view):
        user = request.user
        return has_hr_access(user) or is_support(user)

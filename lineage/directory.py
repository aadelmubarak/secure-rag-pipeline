"""Demo users. Roles come from this directory, never from the request body."""

from .models import User

USERS: dict[str, User] = {
    u.user_id: u
    for u in (
        User.of("alex", "employee", name="Alex Chen", title="Account Manager"),
        User.of("jordan", "employee", name="Jordan Lee", title="Product Designer"),
        User.of("priya", "employee", "soc", name="Priya Natarajan", title="SOC Analyst"),
        User.of("tom", "employee", "soc", name="Tom Okafor", title="SOC Analyst (night shift)"),
        User.of("maria", "employee", "hr", name="Maria Lopez", title="HR Business Partner"),
        User.of("sam", "employee", "soc", "hr", "admin", name="Sam Rivera", title="Security Admin"),
    )
}

ROLE_DESCRIPTIONS = {
    "employee": "All staff: handbook, IT guides, benefits",
    "soc": "Security operations: runbooks, incident reports",
    "hr": "People team: salary bands, employee records",
    "admin": "Platform admins: deploy runbooks and secrets",
}

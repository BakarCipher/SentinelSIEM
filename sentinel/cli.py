import argparse

from .admin import cleanup
from .auth import audit
from .db import Session
from .rules import install_defaults
from .seed import seed_admin


def bootstrap():
    with Session.begin() as db:
        created = seed_admin(db)
        install_defaults(db)
    print(
        "Administrator provisioned. Change the temporary password after signing in."
        if created
        else "Administrator already exists or no initial password is configured."
    )


def main():
    parser = argparse.ArgumentParser(description="SentinelSIEM maintenance")
    parser.add_argument("command", choices=["bootstrap-admin", "cleanup"])
    options = parser.parse_args()
    if options.command == "bootstrap-admin":
        bootstrap()
    else:
        with Session.begin() as db:
            count = cleanup(db)
            audit(db, "maintenance", "retention.cleanup", count)
        print(f"Removed {count} expired events.")


if __name__ == "__main__":
    main()

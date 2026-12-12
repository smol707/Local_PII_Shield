"""Recovery tool for local accounts (use if every Privacy Officer is locked out or forgets a password).

    python manage_users.py list
    python manage_users.py add <username> <recruiter|privacy_officer>
    python manage_users.py reset <username>
    python manage_users.py enable <username>

Passwords are typed at a hidden prompt and never shown or stored in plain text.
"""
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))
from pii_shield.auth import create_user, list_users, reset_password, set_active  # noqa: E402


def ask_password() -> str:
    first = getpass.getpass("New password: ")
    if first != getpass.getpass("Confirm password: "):
        sys.exit("Passwords do not match.")
    return first


def main(argv):
    if not argv or argv[0] not in {"list", "add", "reset", "enable"}:
        sys.exit(__doc__)
    try:
        if argv[0] == "list":
            for row in list_users():
                print(row)
        elif argv[0] == "add" and len(argv) == 3:
            create_user(argv[1], ask_password(), argv[2]); print("User created.")
        elif argv[0] == "reset" and len(argv) == 2:
            reset_password(argv[1], ask_password()); print("Password reset and account unlocked.")
        elif argv[0] == "enable" and len(argv) == 2:
            set_active(argv[1], True); print("Account enabled and unlocked.")
        else:
            sys.exit(__doc__)
    except ValueError as exc:
        sys.exit(str(exc))


if __name__ == "__main__":
    main(sys.argv[1:])

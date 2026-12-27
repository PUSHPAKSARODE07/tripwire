"""Load the simulated data, the default policy and the staff accounts.

    python -m scripts.seed

Passwords come from SEED_ADMIN_PASSWORD, SEED_ANALYST_PASSWORD, SEED_REVIEWER_PASSWORD and
SEED_VIEWER_PASSWORD. For any that is missing, a random password is generated and shown once.
"""

from __future__ import annotations

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.services.seed import seed_reference_data, seed_users


def main() -> None:
    with SessionLocal() as db:
        seed_reference_data(db)
        generated = seed_users(db)
    print("Reference data is loaded.")
    if generated and get_settings().environment == "production":
        # Deployment logs are kept by the host, so passwords must not be printed there.
        print(
            f"Created {len(generated)} account(s) with random passwords that are not shown. "
            "Set the SEED_*_PASSWORD variables before the first deployment if you need to sign in as staff."
        )
    elif generated:
        print("\nStaff accounts (shown once, store them now):")
        for username, role, password in generated:
            print(f"  {username:<10} {role:<8} {password}")


if __name__ == "__main__":
    main()

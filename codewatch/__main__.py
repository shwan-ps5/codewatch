"""`python -m codewatch`: Django's manage.py, which an installed package doesn't have."""
import os
import sys


def main():
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "codewatch.settings")
    from django.core.management import execute_from_command_line

    execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()

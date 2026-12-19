#!/usr/bin/env python
# DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
import os
import sys


def main():
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "vuln_django.settings")
    from django.core.management import execute_from_command_line
    execute_from_command_line(sys.argv)


if __name__ == "__main__":
    main()

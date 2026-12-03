"""sudoerslint: offline sudoers risk checker (standard library only)."""

from .core import Finding, audit_file, audit_text, parse_sudoers

__all__ = ["Finding", "audit_file", "audit_text", "parse_sudoers"]
__version__ = "0.1.0"

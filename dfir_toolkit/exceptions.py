
"""Project-wide exception hierarchy."""


class DFIRError(Exception):
    """Base class for all expected, user-facing toolkit errors."""


class ConfigError(DFIRError):
    """Raised for invalid configuration or logging setup."""

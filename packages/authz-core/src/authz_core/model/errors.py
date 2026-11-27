"""Domain errors raised by the pure core."""


class DomainValidationError(ValueError):
    """A value is well-formed JSON but violates a domain rule; ``path`` is a dotted field path."""

    def __init__(self, path: str, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message

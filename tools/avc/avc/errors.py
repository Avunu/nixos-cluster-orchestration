class AvcError(Exception):
    """An expected failure: printed as a message, without a traceback."""


class CommandFailed(AvcError):
    """A command run for the operator failed, and said why itself: `avc` exits with its status."""

    def __init__(self, status: int) -> None:
        super().__init__(f"exit status {status}")
        self.status = status


class Aborted(AvcError):
    """The operator backed out of a prompt (Ctrl-C or Esc)."""

    def __init__(self) -> None:
        super().__init__("aborted")

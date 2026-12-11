"""Error type for MaxMind DB validation failures."""


class MMDBError(Exception):
    """A malformed / hostile .mmdb file was rejected.

    Always carries the byte ``offset`` at which the problem was detected and
    a human readable ``reason`` so callers can report exactly where and why
    the file was refused.
    """

    def __init__(self, offset: int, reason: str):
        self.offset = int(offset)
        self.reason = str(reason)
        super().__init__(f"invalid MaxMind DB at byte offset {self.offset}: {self.reason}")

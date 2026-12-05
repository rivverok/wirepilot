"""Protocol stacks that run over any Connection."""


class ProtocolError(RuntimeError):
    """Base class for anticipated protocol failures (no reply, error response, bad checksum).
    Tools turn these into readable error messages for the caller."""

class TSPClientError(Exception):
    """Base class for tsp-client errors."""


class InvalidInput(TSPClientError):
    pass


class TSPClientSigningError(TSPClientError):
    pass


class TSPClientNetworkError(TSPClientSigningError):
    """The timestamp request failed. The original exception is available as ``__cause__``."""


class TSPClientVerifyingError(TSPClientError):
    pass


class InvalidTimeStampToken(TSPClientVerifyingError):
    pass


class NonceMismatchError(InvalidTimeStampToken):
    pass


class DigestMismatchError(InvalidTimeStampToken):
    pass

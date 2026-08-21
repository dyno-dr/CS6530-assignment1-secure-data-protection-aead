class AEADError(Exception):
    pass


class AuthenticationError(AEADError):
    pass


class ReplayError(AEADError):
    pass


class NonceExhaustedError(AEADError):
    pass

import os
class Config:
    LOG_LEVEL = os.getenv('LOG_LEVEL', 'INFO').upper()
    REGIONS_TO_SCAN = os.getenv("REGIONS_TO_SCAN", "")
    DEPLOYMENT_TYPE = os.getenv("DEPLOYMENT_TYPE", "local")
    # When 'y', resolve friendly account names from AWS Organizations so the
    # dashboard can show names alongside/instead of raw 12-digit account numbers.
    RESOLVE_ACCOUNT_NAMES = os.getenv("RESOLVE_ACCOUNT_NAMES", "n")
